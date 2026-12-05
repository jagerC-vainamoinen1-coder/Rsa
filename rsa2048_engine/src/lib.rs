//! RSA-2048 Fixed-Path & Verification Engine
//!
//! Natiivi, riippuvuudeton Rust-kirjasto ja verifiointityökalu kiinteän
//! 64-bittisen sanaketjun (`[u64; 16]` ja `[u64; 32]`) RSA-2048 CRT -laskentaan,
//! vakioaikaiseen Montgomery Ladder -potenssiinkorotukseen ja 5-kohtaiseen
//! murtumakohtatestaukseen.

pub mod blinding;
pub mod crt;
pub mod gate;
pub mod montgomery;
pub mod report;
pub mod vectors;
pub mod verify;
pub mod words;

#[cfg(test)]
mod integration_tests {
    use crate::crt::FaultTarget;
    use crate::vectors::{get_profile, ProfileId};
    use crate::verify::{run_verification, RunConfig};

    #[test]
    fn test_all_five_breakpoints_on_vacuum_profile() {
        let (raw, expected_m) = get_profile(ProfileId::VacuumTrigger);
        let cfg = RunConfig {
            profile_title: ProfileId::VacuumTrigger.title().to_string(),
            groups: vec![1, 2, 3, 4, 5],
            iterations: 2,
            fault_target: FaultTarget::BranchM1,
            fault_bit: 7,
            enable_blinding: true,
        };
        let report = run_verification(&raw, Some(expected_m), &cfg)
            .expect("Tyhjiöprofiilin verifiointi epäonnistui");
        assert_eq!(report.failed_tests, 0);
        assert_eq!(report.soak.anomalies, 0);
    }

    #[test]
    fn test_all_five_breakpoints_on_reverse_pq_profile() {
        let (raw, expected_m) = get_profile(ProfileId::ReversePQ);
        let cfg = RunConfig {
            profile_title: ProfileId::ReversePQ.title().to_string(),
            groups: vec![1, 2, 3, 4, 5],
            iterations: 2,
            fault_target: FaultTarget::BranchM2,
            fault_bit: 128,
            enable_blinding: false,
        };
        let report = run_verification(&raw, Some(expected_m), &cfg)
            .expect("p < q -profiilin verifiointi epäonnistui");
        assert_eq!(report.failed_tests, 0);
        assert_eq!(report.soak.anomalies, 0);
    }
}
