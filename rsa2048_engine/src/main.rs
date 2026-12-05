//! Termux / ARM64 CLI-ajuri RSA-2048 Fixed-Path & Verification Engine -moottorille.

use std::env;
use std::process;

use rsa2048_engine::crt::FaultTarget;
use rsa2048_engine::vectors::{get_profile, ProfileId};
use rsa2048_engine::verify::{run_verification, RunConfig};

fn print_help() {
    println!(
        r#"RSA-2048 Fixed-Path & Verification Engine (Termux / ARM64 CLI)

KÄYTTÖ:
  rsa2048_engine [ASETUKSET]

ASETUKSET:
  --profile <normal|vacuum|reverse>  Valitse sisäänrakennettu RSA-2048-testiprofiili (oletus: vacuum)
  --group <1..5|all>                 Valitse testiryhmä (oletus: all)
  --iterations <N>                   Soak-toistojen määrä (oletus: 25)
  --fault <none|m1|m2>               1 bitin virheinjektion kohdehaara (oletus: m1)
  --fault-bit <0..1023>              Käännettävä bitti-indeksi (oletus: 0)
  --blinding                         Aktivoi RSA-sokaistus (c' = c*r^e mod n)
  --format <text|json>               Raportin tulostusmuoto (oletus: text)
  --c <HEX>                          Korvaa syötelohko c omalla 256-tavuisella HEX-syötteellä
  --n <HEX> --e <HEX> --d <HEX>      Omat pääkehän parametrit (HEX)
  --p <HEX> --q <HEX> --dp <HEX>     Omat CRT-alikehän parametrit (HEX)
  --dq <HEX> --q-inv <HEX>           Omat CRT-alikehän parametrit (HEX)
  --help                             Näytä tämä ohje
"#
    );
}

fn parse_groups(spec: &str) -> Result<Vec<u8>, String> {
    if spec.eq_ignore_ascii_case("all") {
        return Ok(vec![1, 2, 3, 4, 5]);
    }
    let mut out = Vec::new();
    for part in spec.split(',') {
        let num: u8 = part
            .trim()
            .parse()
            .map_err(|_| format!("Virheellinen ryhmänumero: '{}'", part))?;
        if !(1..=5).contains(&num) {
            return Err(format!("Testiryhmän tulee olla välillä 1..5, saatiin {}", num));
        }
        out.push(num);
    }
    if out.is_empty() {
        return Err("Testiryhmälista ei voi olla tyhjä".to_string());
    }
    Ok(out)
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();

    let mut profile = ProfileId::VacuumTrigger;
    let mut groups = vec![1, 2, 3, 4, 5];
    let mut iterations: usize = 25;
    let mut fault_target = FaultTarget::BranchM1;
    let mut fault_bit: usize = 0;
    let mut enable_blinding = false;
    let mut format = "text".to_string();

    let mut custom_c: Option<String> = None;
    let mut custom_n: Option<String> = None;
    let mut custom_e: Option<String> = None;
    let mut custom_d: Option<String> = None;
    let mut custom_p: Option<String> = None;
    let mut custom_q: Option<String> = None;
    let mut custom_dp: Option<String> = None;
    let mut custom_dq: Option<String> = None;
    let mut custom_qinv: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        let next_val = |idx: usize| -> String {
            args.get(idx + 1).cloned().unwrap_or_else(|| {
                eprintln!("Virhe: argumentti {} vaatii arvon", flag);
                process::exit(2);
            })
        };

        match flag {
            "--help" | "-h" => {
                print_help();
                return;
            }
            "--profile" => {
                let v = next_val(i);
                profile = ProfileId::from_str(&v).unwrap_or_else(|| {
                    eprintln!("Tuntematon profiili: {} (käytä: normal, vacuum, reverse)", v);
                    process::exit(2);
                });
                i += 2;
            }
            "--group" => {
                let v = next_val(i);
                groups = parse_groups(&v).unwrap_or_else(|e| {
                    eprintln!("Virhe: {}", e);
                    process::exit(2);
                });
                i += 2;
            }
            "--iterations" => {
                let v = next_val(i);
                iterations = v.parse().unwrap_or_else(|_| {
                    eprintln!("Virheellinen iteraatiomäärä: {}", v);
                    process::exit(2);
                });
                i += 2;
            }
            "--fault" => {
                let v = next_val(i);
                fault_target = match v.to_lowercase().as_str() {
                    "none" => FaultTarget::None,
                    "m1" => FaultTarget::BranchM1,
                    "m2" => FaultTarget::BranchM2,
                    _ => {
                        eprintln!("Tuntematon virhekohde: {} (käytä: none, m1, m2)", v);
                        process::exit(2);
                    }
                };
                i += 2;
            }
            "--fault-bit" => {
                let v = next_val(i);
                fault_bit = v.parse().unwrap_or_else(|_| {
                    eprintln!("Virheellinen bitti-indeksi: {}", v);
                    process::exit(2);
                });
                i += 2;
            }
            "--blinding" => {
                enable_blinding = true;
                i += 1;
            }
            "--format" => {
                format = next_val(i).to_lowercase();
                i += 2;
            }
            "--c" => {
                custom_c = Some(next_val(i));
                i += 2;
            }
            "--n" => {
                custom_n = Some(next_val(i));
                i += 2;
            }
            "--e" => {
                custom_e = Some(next_val(i));
                i += 2;
            }
            "--d" => {
                custom_d = Some(next_val(i));
                i += 2;
            }
            "--p" => {
                custom_p = Some(next_val(i));
                i += 2;
            }
            "--q" => {
                custom_q = Some(next_val(i));
                i += 2;
            }
            "--dp" => {
                custom_dp = Some(next_val(i));
                i += 2;
            }
            "--dq" => {
                custom_dq = Some(next_val(i));
                i += 2;
            }
            "--q-inv" => {
                custom_qinv = Some(next_val(i));
                i += 2;
            }
            other => {
                eprintln!("Tuntematon lippu: {} (katso --help)", other);
                process::exit(2);
            }
        }
    }

    let (mut raw, default_expected_m) = get_profile(profile);
    let mut expected_m_opt = Some(default_expected_m);
    let mut title = profile.title().to_string();

    if custom_c.is_some()
        || custom_n.is_some()
        || custom_p.is_some()
        || custom_q.is_some()
    {
        expected_m_opt = None;
        title = "Oma HEX-syöte".to_string();
    }

    if let Some(v) = custom_c {
        raw.c_hex = v;
    }
    if let Some(v) = custom_n {
        raw.n_hex = v;
    }
    if let Some(v) = custom_e {
        raw.e_hex = v;
    }
    if let Some(v) = custom_d {
        raw.d_hex = v;
    }
    if let Some(v) = custom_p {
        raw.p_hex = v;
    }
    if let Some(v) = custom_q {
        raw.q_hex = v;
    }
    if let Some(v) = custom_dp {
        raw.dp_hex = v;
    }
    if let Some(v) = custom_dq {
        raw.dq_hex = v;
    }
    if let Some(v) = custom_qinv {
        raw.q_inv_hex = v;
    }

    let cfg = RunConfig {
        profile_title: title,
        groups,
        iterations,
        fault_target,
        fault_bit,
        enable_blinding,
    };

    match run_verification(&raw, expected_m_opt, &cfg) {
        Ok(report) => {
            if format == "json" {
                println!("{}", report.to_json());
            } else {
                println!("{}", report.to_finnish_text());
            }
            if report.failed_tests > 0 || report.soak.anomalies > 0 {
                process::exit(1);
            }
        }
        Err(err) => {
            eprintln!("VERIFIOINTI KESKEYTETTIIN (Vahvistusportti): {}", err);
            process::exit(1);
        }
    }
}
