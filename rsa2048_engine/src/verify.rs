//! Viiden kriittisen murtumakohdan verifiointi, rajasyötetestit (0, 1, p-1, q-1, n-1),
//! 1 bitin virheinjektio sekä soak-suorituskykyajo.

use std::time::Instant;

use crate::crt::{
    mod_pow_public_2048, rsa_crt_decrypt_with_options, rsa_crt_decrypt_with_trace, FaultTarget,
};
use crate::gate::{validate_and_couple, validate_ciphertext_bounds, GateCheckItem, RawHexParams, ValidatedRsaContext};
use crate::report::{BreakpointResult, CheckDetail, SoakMetrics, VerificationReport, WelchTimingMetrics};
use crate::words::{
    add_n, bytes_be_to_words, ct_eq, hex_to_words, mod_reduce_wide, sub_mod_ct_traced, sub_mod_p_ct,
    sub_n, words_to_bytes_be, words_to_hex, Words1024, Words2048,
};

/// Testiajon ohjausasetukset.
#[derive(Debug, Clone)]
pub struct RunConfig {
    pub profile_title: String,
    pub groups: Vec<u8>,
    pub iterations: usize,
    pub fault_target: FaultTarget,
    pub fault_bit: usize,
    pub enable_blinding: bool,
}

/// Suorittaa valitut murtumakohdat (1–5) ja soak-ajon sekä palauttaa jäsennetyn raportin.
pub fn run_verification(
    raw: &RawHexParams,
    expected_m_hex: Option<&str>,
    cfg: &RunConfig,
) -> Result<VerificationReport, String> {
    let total_start = Instant::now();
    let (ctx, gate_checks) = validate_and_couple(raw).map_err(|e| e.to_string())?;

    let mut breakpoints = Vec::new();
    for &g in &cfg.groups {
        match g {
            1 => breakpoints.push(run_breakpoint_1(&ctx, raw, &gate_checks)),
            2 => breakpoints.push(run_breakpoint_2(&ctx)),
            3 => breakpoints.push(run_breakpoint_3(&ctx)),
            4 => breakpoints.push(run_breakpoint_4(&ctx)),
            5 => breakpoints.push(run_breakpoint_5(
                &ctx,
                expected_m_hex,
                cfg.fault_target,
                cfg.fault_bit,
                cfg.enable_blinding,
            )),
            other => return Err(format!("Tuntematon testiryhmä: {} (sallitut 1..5)", other)),
        }
    }

    let soak = run_soak(&ctx, cfg.iterations, cfg.enable_blinding);
    let welch = run_welch_timing_test(&ctx, 1000);

    let mut total_tests = 0usize;
    let mut passed_tests = 0usize;
    for bp in &breakpoints {
        for c in &bp.checks {
            total_tests += 1;
            if c.passed {
                passed_tests += 1;
            }
        }
    }
    let failed_tests = total_tests.saturating_sub(passed_tests);

    Ok(VerificationReport {
        profile_title: cfg.profile_title.clone(),
        blinding_enabled: cfg.enable_blinding,
        groups_run: cfg.groups.clone(),
        gate_checks,
        breakpoints,
        soak,
        welch,
        total_tests,
        passed_tests,
        failed_tests,
        total_duration_ms: total_start.elapsed().as_secs_f64() * 1000.0,
    })
}

/// Murtumakohta 1: Kehä–parametri-kytkentä (dp, dq, q_inv, rajat).
fn run_breakpoint_1(
    ctx: &ValidatedRsaContext,
    raw: &RawHexParams,
    gate_checks: &[GateCheckItem],
) -> BreakpointResult {
    let t0 = Instant::now();
    let mut checks: Vec<CheckDetail> = gate_checks
        .iter()
        .map(|g| CheckDetail {
            name: g.label.to_string(),
            passed: g.passed,
            observation: g.detail.clone(),
        })
        .collect();

    // Negatiivinen testi: c = n tulee hylätä kehärajatarkistuksessa
    let n_out_of_bounds = !validate_ciphertext_bounds(&ctx.n, &ctx.n);
    checks.push(CheckDetail {
        name: "Ylärajan c = n torjunta (0 <= c < n)".to_string(),
        passed: n_out_of_bounds,
        observation: if n_out_of_bounds {
            "Syöte c = n torjuttiin oikein kehärajatarkistuksessa".to_string()
        } else {
            "Virhe: syötettä c = n ei torjuttu".to_string()
        },
    });

    // Negatiivinen testi: turmeltunut q_inv (1 bitin muutos) tulee hylätä
    let mut corrupted = raw.clone();
    if let Ok(mut qinv_w) = hex_to_words::<16>(&raw.q_inv_hex) {
        qinv_w[0] ^= 1;
        corrupted.q_inv_hex = words_to_hex(&qinv_w);
    }
    let rejected_bad_qinv = validate_and_couple(&corrupted).is_err();
    checks.push(CheckDetail {
        name: "Virheellisen q_inv-parametrin hylkäys kytkentäportissa".to_string(),
        passed: rejected_bad_qinv,
        observation: if rejected_bad_qinv {
            "Turmeltunut q_inv havaittiin ja estettiin ennen laskentaa".to_string()
        } else {
            "Virhe: turmeltunut q_inv läpäisi portin".to_string()
        },
    });

    let passed = checks.iter().all(|c| c.passed);
    BreakpointResult {
        id: 1,
        title: "Kehä–parametri-kytkentä (dp, dq, q_inv, rajat)",
        passed,
        checks,
        duration_us: t0.elapsed().as_secs_f64() * 1_000_000.0,
    }
}

/// Murtumakohta 2: Negatiivinen erotus ("tyhjiö") ja vakioaikainen +p-täyttö.
fn run_breakpoint_2(ctx: &ValidatedRsaContext) -> BreakpointResult {
    let t0 = Instant::now();
    let mut checks = Vec::new();

    let mut zero = [0u64; 16];
    let mut one = [0u64; 16];
    one[0] = 1;
    let (p_minus_1, _) = sub_n(&ctx.p, &one);

    // Tapaus A: m1 = 1 < m2 = p - 1 -> borrow = 1, mask = ALL ONES, tulos = 2
    let (res_vac, _, borrow_vac, mask_vac) = sub_mod_ct_traced(&one, &p_minus_1, &ctx.p);
    let mut two = [0u64; 16];
    two[0] = 2;
    let vac_ok = borrow_vac == 1 && mask_vac == u64::MAX && ct_eq(&res_vac, &two) == 1;
    checks.push(CheckDetail {
        name: "Tyhjiöpolku m1 = 1 < m2 = p-1 (borrow = 1 -> +p)".to_string(),
        passed: vac_ok,
        observation: format!(
            "borrow={}, mask=0x{:016x}, tulos==2: {}",
            borrow_vac, mask_vac, ct_eq(&res_vac, &two) == 1
        ),
    });

    // Tapaus B: m1 = p - 1 >= m2 = 1 -> borrow = 0, mask = 0, tulos = p - 2
    let (p_minus_2, _) = sub_n(&p_minus_1, &one);
    let (res_pos, _, borrow_pos, mask_pos) = sub_mod_ct_traced(&p_minus_1, &one, &ctx.p);
    let pos_ok = borrow_pos == 0 && mask_pos == 0 && ct_eq(&res_pos, &p_minus_2) == 1;
    checks.push(CheckDetail {
        name: "Ei-negatiivinen polku m1 = p-1 >= m2 = 1 (borrow = 0)".to_string(),
        passed: pos_ok,
        observation: format!(
            "borrow={}, mask=0x{:016x}, tulos==p-2: {}",
            borrow_pos, mask_pos, ct_eq(&res_pos, &p_minus_2) == 1
        ),
    });

    // Tapaus C: m1 == m2 == 0 -> borrow = 0, tulos = 0
    zero[0] = 0;
    let (res_zero, _, borrow_z, mask_z) = sub_mod_ct_traced(&zero, &zero, &ctx.p);
    let zero_ok = borrow_z == 0 && mask_z == 0 && ct_eq(&res_zero, &zero) == 1;
    checks.push(CheckDetail {
        name: "Identtinen rajasyöte m1 = m2 = 0".to_string(),
        passed: zero_ok,
        observation: format!("borrow={}, mask=0x{:016x}", borrow_z, mask_z),
    });

    let passed = checks.iter().all(|c| c.passed);
    BreakpointResult {
        id: 2,
        title: "Negatiivinen erotus (tyhjiö) ja vakioaikainen +p-täyttö",
        passed,
        checks,
        duration_us: t0.elapsed().as_secs_f64() * 1_000_000.0,
    }
}

/// Murtumakohta 3: Montgomery-redusointi, R-vakio ja Montgomery Ladder.
fn run_breakpoint_3(ctx: &ValidatedRsaContext) -> BreakpointResult {
    let t0 = Instant::now();
    let mut checks = Vec::new();

    // 1. Varmistetaan p:n ja q:n Montgomery-vakiot (m[0] * n0_inv ≡ -1 mod 2^64)
    let p_ok = ctx.ring_p.verify_constants();
    let q_ok = ctx.ring_q.verify_constants();
    let n_ok = ctx.ring_n.verify_constants();
    checks.push(CheckDetail {
        name: "Montgomery-vakioiden ja n0_inv-eheys (Z/pZ, Z/qZ, Z/nZ)".to_string(),
        passed: p_ok && q_ok && n_ok,
        observation: format!(
            "n0_inv(p)=0x{:016x}, n0_inv(q)=0x{:016x}, R-roundtrip ok",
            ctx.ring_p.n0_inv, ctx.ring_q.n0_inv
        ),
    });

    // 2. REDC-kertolaskupari: to_mont(a) * to_mont(b) -> from_mont == (a * b) mod p
    let mut a = [0u64; 16];
    let mut b = [0u64; 16];
    a[0] = 0xdead_beef_cafe_babe;
    a[7] = 0x1122_3344_5566_7788;
    b[0] = 0x0123_4567_89ab_cdef;
    b[5] = 0x9988_7766_5544_3322;

    let a_red = mod_reduce_wide::<16, 16>(&a, &ctx.p);
    let b_red = mod_reduce_wide::<16, 16>(&b, &ctx.p);
    let mont_prod = ctx.ring_p.from_mont(
        &ctx.ring_p.mont_mul(&ctx.ring_p.to_mont(&a_red), &ctx.ring_p.to_mont(&b_red)),
    );
    let wide_prod = crate::words::mul_wide::<16, 32>(&a_red, &b_red);
    let ref_prod = mod_reduce_wide::<32, 16>(&wide_prod, &ctx.p);
    let mul_ok = ct_eq(&mont_prod, &ref_prod) == 1;
    checks.push(CheckDetail {
        name: "CIOS REDC -kertolaskuekvivalenssi (a * b mod p)".to_string(),
        passed: mul_ok,
        observation: format!("Montgomery-tulo == referenssitulo: {}", mul_ok),
    });

    // 3. Fermat'n pieni lause Montgomery Ladderilla: 7^(p-1) mod p == 1
    let mut seven = [0u64; 16];
    seven[0] = 7;
    let mut one = [0u64; 16];
    one[0] = 1;
    let (p_minus_1, _) = sub_n(&ctx.p, &one);
    let fermat = ctx.ring_p.mont_pow_ladder(&seven, &p_minus_1);
    let fermat_ok = ct_eq(&fermat, &one) == 1;
    checks.push(CheckDetail {
        name: "Vakioaikainen Montgomery Ladder: 7^(p-1) mod p == 1".to_string(),
        passed: fermat_ok,
        observation: format!("Tulos[0] = 0x{:016x}, ok = {}", fermat[0], fermat_ok),
    });

    let passed = checks.iter().all(|c| c.passed);
    BreakpointResult {
        id: 3,
        title: "Montgomery-redusointi, R-vakio ja Montgomery Ladder",
        passed,
        checks,
        duration_us: t0.elapsed().as_secs_f64() * 1_000_000.0,
    }
}

/// Murtumakohta 4: u64-sanaketjut, kantobitit ja big-endian/little-endian-muunnos.
fn run_breakpoint_4(ctx: &ValidatedRsaContext) -> BreakpointResult {
    let t0 = Instant::now();
    let mut checks = Vec::new();

    // 1. 1024-bit ja 2048-bit round-trip (words -> BE bytes -> HEX -> words)
    let p_bytes = words_to_bytes_be(&ctx.p);
    let p_from_bytes: Words1024 = bytes_be_to_words(&p_bytes).expect("128B purku");
    let p_hex = words_to_hex(&ctx.p);
    let p_from_hex: Words1024 = hex_to_words(&p_hex).expect("256-merkkinen HEX purku");
    let rt1024_ok = ct_eq(&ctx.p, &p_from_bytes) == 1 && ct_eq(&ctx.p, &p_from_hex) == 1;
    checks.push(CheckDetail {
        name: "1024-bit (128B) BE-puskuri <-> [u64; 16] round-trip".to_string(),
        passed: rt1024_ok,
        observation: format!(
            "Tavupuskurin viimeinen tavu 0x{:02x} == sana[0] LSB 0x{:02x}",
            p_bytes[127],
            (ctx.p[0] & 0xff) as u8
        ),
    });

    let n_bytes = words_to_bytes_be(&ctx.n);
    let n_from_bytes: Words2048 = bytes_be_to_words(&n_bytes).expect("256B purku");
    let n_hex = words_to_hex(&ctx.n);
    let n_from_hex: Words2048 = hex_to_words(&n_hex).expect("512-merkkinen HEX purku");
    let rt2048_ok = ct_eq(&ctx.n, &n_from_bytes) == 1 && ct_eq(&ctx.n, &n_from_hex) == 1;
    checks.push(CheckDetail {
        name: "2048-bit (256B) BE-puskuri <-> [u64; 32] round-trip".to_string(),
        passed: rt2048_ok,
        observation: format!("n_bytes.len()={}, round-trip ok={}", n_bytes.len(), rt2048_ok),
    });

    // 2. Täysi 32-sanan kantoketju ja lainaketju
    let mut all_max = [u64::MAX; 32];
    all_max[31] = 0;
    let mut one = [0u64; 32];
    one[0] = 1;
    let (carried, carry_out) = add_n(&all_max, &one);
    let (borrowed, borrow_out) = sub_n(&carried, &one);
    let carry_ok = carry_out == 0
        && carried[31] == 1
        && carried[0] == 0
        && borrow_out == 0
        && ct_eq(&borrowed, &all_max) == 1;
    checks.push(CheckDetail {
        name: "Täysi 31-sanan kanto- ja lainaketju (overflowing_add/sub)".to_string(),
        passed: carry_ok,
        observation: format!("carry_out={}, borrow_out={}, ketju palautui identtiseksi: {}", carry_out, borrow_out, carry_ok),
    });

    let passed = checks.iter().all(|c| c.passed);
    BreakpointResult {
        id: 4,
        title: "u64-sanaketjut, kantobitit ja endianness-muunnos",
        passed,
        checks,
        duration_us: t0.elapsed().as_secs_f64() * 1_000_000.0,
    }
}

/// Murtumakohta 5: CRT-yhdistäminen, takaisinvarmistus (m^e mod n), rajasyötteet ja 1 bitin virheinjektio.
fn run_breakpoint_5(
    ctx: &ValidatedRsaContext,
    expected_m_hex: Option<&str>,
    fault_target: FaultTarget,
    fault_bit: usize,
    enable_blinding: bool,
) -> BreakpointResult {
    let t0 = Instant::now();
    let mut checks = Vec::new();

    // 1. Pääsyötteen c puhdas CRT-laskenta (valinnaisella RSA-sokaistuksella) ja takaisinvarmistus
    match rsa_crt_decrypt_with_options(
        ctx,
        &ctx.c,
        FaultTarget::None,
        0,
        enable_blinding,
        Some(0x55aa_0001_cafe_babe),
    ) {
        Ok(trace) => {
            let expected_ok = match expected_m_hex {
                Some(h) => hex_to_words::<32>(h)
                    .map(|exp| ct_eq(&trace.m, &exp) == 1)
                    .unwrap_or(false),
                None => true,
            };
            checks.push(CheckDetail {
                name: if enable_blinding {
                    "Sokaistu CRT-purku (c*r^e mod n) ja takaisinvarmistus".to_string()
                } else {
                    "Puhdas CRT-purku ja takaisinvarmistus (m^e mod n == c)".to_string()
                },
                passed: trace.forward_ok && expected_ok,
                observation: format!(
                    "forward_ok={}, blinding={}, borrow={}, mask=0x{:016x}, odotettu m={}",
                    trace.forward_ok, trace.blinding_enabled, trace.borrow, trace.mask, expected_ok
                ),
            });
        }
        Err(e) => checks.push(CheckDetail {
            name: "Puhdas CRT-purku ja takaisinvarmistus".to_string(),
            passed: false,
            observation: format!("Virhe: {}", e),
        }),
    }

    // 2. Rajasyötteet: 0, 1, p-1, q-1, n-1
    let mut one32 = [0u64; 32];
    one32[0] = 1;
    let zero32 = [0u64; 32];
    let mut p_ext = [0u64; 32];
    p_ext[..16].copy_from_slice(&ctx.p);
    let mut q_ext = [0u64; 32];
    q_ext[..16].copy_from_slice(&ctx.q);
    let (p_m1_32, _) = sub_n(&p_ext, &one32);
    let (q_m1_32, _) = sub_n(&q_ext, &one32);
    let (n_m1_32, _) = sub_n(&ctx.n, &one32);

    let boundary_cases = [
        ("0", zero32),
        ("1", one32),
        ("p - 1", p_m1_32),
        ("q - 1", q_m1_32),
        ("n - 1", n_m1_32),
    ];

    let mut all_boundaries_ok = true;
    for (label, m_bound) in &boundary_cases {
        let c_bound = mod_pow_public_2048(ctx, m_bound);
        let ok = match rsa_crt_decrypt_with_trace(ctx, &c_bound, FaultTarget::None, 0) {
            Ok(tr) => tr.forward_ok && ct_eq(&tr.m, m_bound) == 1,
            Err(_) => false,
        };
        if !ok {
            all_boundaries_ok = false;
        }
        checks.push(CheckDetail {
            name: format!("Rajasyöte m = {} (CRT + takaisinvarmistus)", label),
            passed: ok,
            observation: if ok {
                format!("m = {} läpäisi purun ja m^e mod n -varmistuksen", label)
            } else {
                format!("Rajasyöte m = {} epäonnistui", label)
            },
        });
    }
    let _ = all_boundaries_ok;

    // 3. Hallittu 1 bitin virheinjektio haaraan m1 tai m2 (oletuksena m1 bitti 0 jos fault_target == None)
    let active_target = if fault_target == FaultTarget::None {
        FaultTarget::BranchM1
    } else {
        fault_target
    };
    match rsa_crt_decrypt_with_trace(ctx, &ctx.c, active_target, fault_bit) {
        Ok(faulted) => {
            let detected = !faulted.forward_ok;
            checks.push(CheckDetail {
                name: format!(
                    "1 bitin virheinjektio (haara {}, bitti {}) havaittu",
                    active_target.as_str(),
                    fault_bit
                ),
                passed: detected,
                observation: if detected {
                    "Takaisinvarmistus m^e mod n != c havaitsi 1 bitin vian luotettavasti".to_string()
                } else {
                    "Kriittinen virhe: injektoitu 1 bitin vika jäi huomaamatta!".to_string()
                },
            });
        }
        Err(e) => checks.push(CheckDetail {
            name: "1 bitin virheinjektio".to_string(),
            passed: false,
            observation: format!("Virheinjektioajon virhe: {}", e),
        }),
    }

    let passed = checks.iter().all(|c| c.passed);
    BreakpointResult {
        id: 5,
        title: "CRT-yhdistäminen, takaisinvarmistus (m^e mod n) ja 1 bitin virheinjektio",
        passed,
        checks,
        duration_us: t0.elapsed().as_secs_f64() * 1_000_000.0,
    }
}

/// Suorittaa N iteraation toisto-/soak-mittauksen täydelle CRT-ketjulle.
fn run_soak(ctx: &ValidatedRsaContext, iterations: usize, enable_blinding: bool) -> SoakMetrics {
    let iters = iterations.max(1);
    let mut samples_us = Vec::with_capacity(iters);
    let mut anomalies = 0usize;
    let start_all = Instant::now();

    for idx in 0..iters {
        let t = Instant::now();
        let res = if enable_blinding {
            rsa_crt_decrypt_with_options(
                ctx,
                &ctx.c,
                FaultTarget::None,
                0,
                true,
                Some(0x9e37_79b9_0000_0001u64.wrapping_add(idx as u64)),
            )
        } else {
            rsa_crt_decrypt_with_trace(ctx, &ctx.c, FaultTarget::None, 0)
        };
        match res {
            Ok(tr) => {
                if !tr.forward_ok {
                    anomalies += 1;
                }
            }
            Err(_) => anomalies += 1,
        }
        samples_us.push(t.elapsed().as_secs_f64() * 1_000_000.0);
    }

    let total_ms = start_all.elapsed().as_secs_f64() * 1000.0;
    samples_us.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));

    let sum: f64 = samples_us.iter().sum();
    let mean_us = sum / (samples_us.len() as f64);
    let median_us = if samples_us.len() % 2 == 1 {
        samples_us[samples_us.len() / 2]
    } else {
        (samples_us[samples_us.len() / 2 - 1] + samples_us[samples_us.len() / 2]) / 2.0
    };
    let p95_idx = ((samples_us.len() as f64) * 0.95).ceil() as usize;
    let p95_us = samples_us[p95_idx.min(samples_us.len()).saturating_sub(1)];

    SoakMetrics {
        iterations: iters,
        total_ms,
        mean_us,
        median_us,
        p95_us,
        min_us: *samples_us.first().unwrap_or(&0.0),
        max_us: *samples_us.last().unwrap_or(&0.0),
        anomalies,
    }
}

/// Dudect-tyylinen Welch t -testi vakioaikaiselle `sub_mod_p_ct`-erotustäytölle:
/// vertaa lomitetusti tyhjiöpolkua (m1 < m2) ja normaalia polkua (m1 >= m2).
fn run_welch_timing_test(ctx: &ValidatedRsaContext, samples_per_class: usize) -> WelchTimingMetrics {
    let mut one = [0u64; 16];
    one[0] = 1;
    let (p_m1, _) = sub_n(&ctx.p, &one);

    let mut vac_times = Vec::with_capacity(samples_per_class);
    let mut norm_times = Vec::with_capacity(samples_per_class);

    for i in 0..samples_per_class {
        if i % 2 == 0 {
            let t0 = Instant::now();
            let res = std::hint::black_box(sub_mod_p_ct(
                std::hint::black_box(&one),
                std::hint::black_box(&p_m1),
                std::hint::black_box(&ctx.p),
            ));
            let _ = std::hint::black_box(res);
            vac_times.push(t0.elapsed().as_nanos() as f64);

            let t1 = Instant::now();
            let res2 = std::hint::black_box(sub_mod_p_ct(
                std::hint::black_box(&p_m1),
                std::hint::black_box(&one),
                std::hint::black_box(&ctx.p),
            ));
            let _ = std::hint::black_box(res2);
            norm_times.push(t1.elapsed().as_nanos() as f64);
        } else {
            let t1 = Instant::now();
            let res2 = std::hint::black_box(sub_mod_p_ct(
                std::hint::black_box(&p_m1),
                std::hint::black_box(&one),
                std::hint::black_box(&ctx.p),
            ));
            let _ = std::hint::black_box(res2);
            norm_times.push(t1.elapsed().as_nanos() as f64);

            let t0 = Instant::now();
            let res = std::hint::black_box(sub_mod_p_ct(
                std::hint::black_box(&one),
                std::hint::black_box(&p_m1),
                std::hint::black_box(&ctx.p),
            ));
            let _ = std::hint::black_box(res);
            vac_times.push(t0.elapsed().as_nanos() as f64);
        }
    }

    let (mean_v, var_v) = mean_and_var(&vac_times);
    let (mean_n, var_n) = mean_and_var(&norm_times);
    let n = samples_per_class as f64;
    let denom = ((var_v / n) + (var_n / n)).sqrt();
    let t_statistic = if denom > 1e-12 {
        (mean_v - mean_n) / denom
    } else {
        0.0
    };

    WelchTimingMetrics {
        samples_per_class,
        mean_vacuum_ns: mean_v,
        mean_normal_ns: mean_n,
        t_statistic,
        constant_time_ok: t_statistic.abs() < 4.5,
    }
}

fn mean_and_var(samples: &[f64]) -> (f64, f64) {
    if samples.is_empty() {
        return (0.0, 0.0);
    }
    let n = samples.len() as f64;
    let mean = samples.iter().sum::<f64>() / n;
    if samples.len() < 2 {
        return (mean, 0.0);
    }
    let var = samples.iter().map(|x| (x - mean) * (x - mean)).sum::<f64>() / (n - 1.0);
    (mean, var)
}
