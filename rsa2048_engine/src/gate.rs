//! Kehä–parametri-kytkentä (Ring–Parameter Coupling Gate):
//! Validoi avainparametrit (n, e, d, p, q, dp, dq, q_inv), syötelohkon kehärajat (0 <= c < n)
//! sekä esilaskee ja verifioi Montgomery-vakiot ennen kriittistä CRT-laskentaa.

use core::fmt;

use crate::montgomery::MontgomeryRing;
use crate::words::{
    ct_eq, ct_is_zero, ct_lt, hex_to_words, mod_reduce_wide, mul_1024_to_2048, mul_wide, sub_n,
    WordError, Words1024, Words2048,
};

/// Raaka HEX-syötepaketti avain- ja syöteparametreille (big-endian).
#[derive(Debug, Clone)]
pub struct RawHexParams {
    pub n_hex: String,
    pub e_hex: String,
    pub d_hex: String,
    pub p_hex: String,
    pub q_hex: String,
    pub dp_hex: String,
    pub dq_hex: String,
    pub q_inv_hex: String,
    pub c_hex: String,
}

/// Yksittäisen kytkentätarkistuksen tulos raportointia varten.
#[derive(Debug, Clone)]
pub struct GateCheckItem {
    pub id: &'static str,
    pub label: &'static str,
    pub passed: bool,
    pub detail: String,
}

/// Vahvistusportin virhetyypit.
#[derive(Debug, Clone)]
pub enum GateError {
    CodecError(WordError),
    ValidationFailed {
        reason: String,
        checks: Vec<GateCheckItem>,
    },
}

impl fmt::Display for GateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GateError::CodecError(e) => write!(f, "Koodekkivirhe parametrimuunnoksessa: {}", e),
            GateError::ValidationFailed { reason, .. } => {
                write!(f, "Kehä–parametri-kytkentä hylkäsi syötteen: {}", reason)
            }
        }
    }
}

impl std::error::Error for GateError {}

impl From<WordError> for GateError {
    fn from(value: WordError) -> Self {
        GateError::CodecError(value)
    }
}

/// Validoitu RSA-2048 CRT -laskentakonteksti, jossa kaikki kehät ja vakiot on lukittu.
#[derive(Debug, Clone)]
pub struct ValidatedRsaContext {
    pub n: Words2048,
    pub e: Words2048,
    pub d: Words2048,
    pub c: Words2048,
    pub p: Words1024,
    pub q: Words1024,
    pub dp: Words1024,
    pub dq: Words1024,
    pub q_inv: Words1024,
    pub ring_p: MontgomeryRing<16>,
    pub ring_q: MontgomeryRing<16>,
    pub ring_n: MontgomeryRing<32>,
}

/// Validoi syötelohkon `c` olevan pääkehän rajoissa `0 <= c < n`.
pub fn validate_ciphertext_bounds(c: &Words2048, n: &Words2048) -> bool {
    ct_lt(c, n) == 1
}

/// Kehä–parametri-kytkentäportti: muuntaa HEX-syötteet kiinteiksi sanaketjuiksi,
/// tarkistaa kaikki matemaattiset invariantit ja alustaa Montgomery-kehät.
pub fn validate_and_couple(
    raw: &RawHexParams,
) -> Result<(ValidatedRsaContext, Vec<GateCheckItem>), GateError> {
    let n: Words2048 = hex_to_words(&raw.n_hex)?;
    let e: Words2048 = hex_to_words(&raw.e_hex)?;
    let d: Words2048 = hex_to_words(&raw.d_hex)?;
    let c: Words2048 = hex_to_words(&raw.c_hex)?;

    let p: Words1024 = hex_to_words(&raw.p_hex)?;
    let q: Words1024 = hex_to_words(&raw.q_hex)?;
    let dp: Words1024 = hex_to_words(&raw.dp_hex)?;
    let dq: Words1024 = hex_to_words(&raw.dq_hex)?;
    let q_inv: Words1024 = hex_to_words(&raw.q_inv_hex)?;

    let mut checks = Vec::new();

    // 1. Parittomuus ja nollasta eroavuus (p, q, n, e)
    let p_odd = (p[0] & 1) == 1 && ct_is_zero(&p) == 0;
    let q_odd = (q[0] & 1) == 1 && ct_is_zero(&q) == 0;
    let pq_distinct = ct_eq(&p, &q) == 0;
    checks.push(GateCheckItem {
        id: "prime_parity",
        label: "Alikehien p ja q parittomuus sekä erillisyys (p != q)",
        passed: p_odd && q_odd && pq_distinct,
        detail: if p_odd && q_odd && pq_distinct {
            "p ja q ovat parittomia 1024-bittisiä lukuja ja p != q".to_string()
        } else {
            "Alikehät p tai q ovat parillisia, nollia tai identtisiä".to_string()
        },
    });

    // 2. Pääkehän tulo p * q == n
    let pq = mul_1024_to_2048(&p, &q);
    let pq_matches_n = ct_eq(&pq, &n) == 1;
    let n_msb_set = (n[31] >> 63) == 1;
    checks.push(GateCheckItem {
        id: "modulus_product",
        label: "Pääkehän tulo-invariantti (p * q == n, 2048 bittiä)",
        passed: pq_matches_n,
        detail: format!(
            "p * q == n: {}, ylin bitti (2048-bit): {}",
            pq_matches_n, n_msb_set
        ),
    });

    // 3. Julkisen eksponentin ja käänteisparametrien tarkistus:
    // e * dp ≡ 1 (mod p - 1) ja e * dq ≡ 1 (mod q - 1)
    let mut one16 = [0u64; 16];
    one16[0] = 1;
    let (p_minus_1, _) = sub_n(&p, &one16);
    let (q_minus_1, _) = sub_n(&q, &one16);
    let e_mod_pm1 = mod_reduce_wide::<32, 16>(&e, &p_minus_1);
    let e_mod_qm1 = mod_reduce_wide::<32, 16>(&e, &q_minus_1);

    let e_dp_wide = mul_wide::<16, 32>(&e_mod_pm1, &dp);
    let e_dq_wide = mul_wide::<16, 32>(&e_mod_qm1, &dq);
    let e_dp_rem = mod_reduce_wide::<32, 16>(&e_dp_wide, &p_minus_1);
    let e_dq_rem = mod_reduce_wide::<32, 16>(&e_dq_wide, &q_minus_1);

    let dp_valid = ct_eq(&e_dp_rem, &one16) == 1;
    let dq_valid = ct_eq(&e_dq_rem, &one16) == 1;
    checks.push(GateCheckItem {
        id: "crt_exponents",
        label: "CRT-eksponenttien eheys (e*dp ≡ 1 mod p-1, e*dq ≡ 1 mod q-1)",
        passed: dp_valid && dq_valid,
        detail: format!("dp kelvollinen: {}, dq kelvollinen: {}", dp_valid, dq_valid),
    });

    // 4. Garnerin käänteisluku: (q * q_inv) ≡ 1 (mod p)
    let q_qinv_wide = mul_wide::<16, 32>(&q, &q_inv);
    let q_qinv_rem = mod_reduce_wide::<32, 16>(&q_qinv_wide, &p);
    let qinv_valid = ct_eq(&q_qinv_rem, &one16) == 1;
    checks.push(GateCheckItem {
        id: "garner_qinv",
        label: "Garnerin käänteisluku (q * q_inv ≡ 1 mod p)",
        passed: qinv_valid,
        detail: if qinv_valid {
            "q * q_inv mod p == 1".to_string()
        } else {
            "q_inv ei ole q:n modulaarinen käänteisluku kehässä Z/pZ".to_string()
        },
    });

    // 5. Syötelohkon kehäraja: 0 <= c < n
    let c_in_bounds = validate_ciphertext_bounds(&c, &n);
    checks.push(GateCheckItem {
        id: "ciphertext_bounds",
        label: "Syötelohkon kehäraja (0 <= c < n)",
        passed: c_in_bounds,
        detail: if c_in_bounds {
            "Syöte c on tiukasti pääkehän Z/nZ sisällä".to_string()
        } else {
            "Syöte c ylittää tai saavuttaa modulin n (c >= n)".to_string()
        },
    });

    // 6. Montgomery-vakiot alikehille (p, q) ja pääkehälle (n)
    let ring_p = MontgomeryRing::new(p);
    let ring_q = MontgomeryRing::new(q);
    let ring_n = MontgomeryRing::new(n);

    let mont_ok = match (&ring_p, &ring_q, &ring_n) {
        (Some(rp), Some(rq), Some(rn)) => {
            rp.verify_constants() && rq.verify_constants() && rn.verify_constants()
        }
        _ => false,
    };
    checks.push(GateCheckItem {
        id: "montgomery_constants",
        label: "Montgomery-vakiot (R mod m, R^2 mod m, -m[0]^(-1) mod 2^64)",
        passed: mont_ok,
        detail: if mont_ok {
            "Alikehät Z/pZ, Z/qZ ja pääkehä Z/nZ läpäisivät REDC-vakioverifioinnin".to_string()
        } else {
            "Montgomery-vakioiden alustus tai käänteisparametri epäonnistui".to_string()
        },
    });

    if checks.iter().any(|item| !item.passed) {
        let failed_labels: Vec<&str> = checks
            .iter()
            .filter(|i| !i.passed)
            .map(|i| i.label)
            .collect();
        return Err(GateError::ValidationFailed {
            reason: failed_labels.join("; "),
            checks,
        });
    }

    let ctx = ValidatedRsaContext {
        n,
        e,
        d,
        c,
        p,
        q,
        dp,
        dq,
        q_inv,
        ring_p: ring_p.unwrap(),
        ring_q: ring_q.unwrap(),
        ring_n: ring_n.unwrap(),
    };

    Ok((ctx, checks))
}
