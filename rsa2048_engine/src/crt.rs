//! Garnerin CRT-yhdistäminen, hallittu 1 bitin virheinjektio sekä
//! takaisinvarmistus pääkehässä (m^e mod n == c).

use core::fmt;

use crate::gate::{validate_ciphertext_bounds, ValidatedRsaContext};
use crate::words::{
    add_n, ct_eq, get_bit, mod_reduce_wide, mul_1024_to_2048, sub_mod_ct_traced, Words1024,
    Words2048,
};

/// Hallitun 1 bitin virheinjektion kohdehaara.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultTarget {
    None,
    BranchM1,
    BranchM2,
}

impl FaultTarget {
    pub fn as_str(&self) -> &'static str {
        match self {
            FaultTarget::None => "none",
            FaultTarget::BranchM1 => "m1",
            FaultTarget::BranchM2 => "m2",
        }
    }
}

/// CRT-ajon täydellinen diagnostiikkajälki.
#[derive(Debug, Clone)]
pub struct CrtExecutionTrace {
    pub c_mod_p: Words1024,
    pub c_mod_q: Words1024,
    pub m1_clean: Words1024,
    pub m2_clean: Words1024,
    pub m1_effective: Words1024,
    pub m2_effective: Words1024,
    pub fault_target: FaultTarget,
    pub fault_bit: usize,
    pub diff_raw: Words1024,
    pub borrow: u64,
    pub mask: u64,
    pub diff_filled: Words1024,
    pub h: Words1024,
    pub m: Words2048,
    pub forward_check_c: Words2048,
    pub forward_ok: bool,
    pub blinding_enabled: bool,
    pub blinded_c: Option<Words2048>,
}

/// CRT-suorituksen virhetyypit.
#[derive(Debug, Clone)]
pub enum CrtError {
    InputOutOfRingBounds,
    FaultBitOutOfRange(usize),
    BlindingSetupFailed,
}

impl fmt::Display for CrtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CrtError::InputOutOfRingBounds => {
                write!(f, "Syötelohko c on pääkehän Z/nZ ulkopuolella (c >= n)")
            }
            CrtError::FaultBitOutOfRange(bit) => {
                write!(f, "Virheinjektion bitti-indeksi {} ylittää 1023", bit)
            }
            CrtError::BlindingSetupFailed => {
                write!(f, "RSA-sokaistusparin generointi epäonnistui")
            }
        }
    }
}

impl std::error::Error for CrtError {}

/// Kääntää yhden bitin 1024-bittisessä sanaketjussa (käytetään vain murtumakohdan 5 virheinjektiotestissä).
pub fn flip_bit_1024(words: &Words1024, bit_idx: usize) -> Result<Words1024, CrtError> {
    if bit_idx >= 1024 {
        return Err(CrtError::FaultBitOutOfRange(bit_idx));
    }
    let mut out = *words;
    out[bit_idx / 64] ^= 1u64 << (bit_idx % 64);
    Ok(out)
}

/// Julkisen eksponentin `e` potenssiinkorotus pääkehän Montgomery-avaruudessa.
/// Koska `e` on julkinen parametri (tyypillisesti 65537), johtavat nollabitit voidaan ohittaa.
pub fn mod_pow_public_2048(ctx: &ValidatedRsaContext, base: &Words2048) -> Words2048 {
    let mut top_bit: isize = -1;
    for bit_idx in (0..2048).rev() {
        if get_bit(&ctx.e, bit_idx) == 1 {
            top_bit = bit_idx as isize;
            break;
        }
    }
    if top_bit < 0 {
        let mut one = [0u64; 32];
        one[0] = 1;
        return one;
    }

    let base_mont = ctx.ring_n.to_mont(base);
    let mut acc = ctx.ring_n.r_mod_m;

    for bit_idx in (0..=top_bit as usize).rev() {
        acc = ctx.ring_n.mont_mul(&acc, &acc);
        if get_bit(&ctx.e, bit_idx) == 1 {
            acc = ctx.ring_n.mont_mul(&acc, &base_mont);
        }
    }

    ctx.ring_n.from_mont(&acc)
}

/// Suorittaa koko kiinteän polun RSA-2048 CRT -laskennan sekä takaisinvarmistuksen (`m^e mod n == c`).
pub fn rsa_crt_decrypt_with_trace(
    ctx: &ValidatedRsaContext,
    c: &Words2048,
    fault_target: FaultTarget,
    fault_bit: usize,
) -> Result<CrtExecutionTrace, CrtError> {
    rsa_crt_decrypt_with_options(ctx, c, fault_target, fault_bit, false, None)
}

/// Suorittaa RSA-2048 CRT -laskennan valinnaisella RSA-sokaistuksella (`c' = c*r^e mod n`).
pub fn rsa_crt_decrypt_with_options(
    ctx: &ValidatedRsaContext,
    c: &Words2048,
    fault_target: FaultTarget,
    fault_bit: usize,
    enable_blinding: bool,
    blinding_seed: Option<u64>,
) -> Result<CrtExecutionTrace, CrtError> {
    if !validate_ciphertext_bounds(c, &ctx.n) {
        return Err(CrtError::InputOutOfRingBounds);
    }
    if fault_target != FaultTarget::None && fault_bit >= 1024 {
        return Err(CrtError::FaultBitOutOfRange(fault_bit));
    }

    let blinding_pair = if enable_blinding {
        Some(
            crate::blinding::generate_blinding_pair(ctx, blinding_seed)
                .ok_or(CrtError::BlindingSetupFailed)?,
        )
    } else {
        None
    };

    let (effective_c, blinded_c) = match &blinding_pair {
        Some(pair) => {
            let bc = crate::blinding::blind_ciphertext(ctx, c, pair);
            (bc, Some(bc))
        }
        None => (*c, None),
    };

    // 1. Redusoidaan syötelohko CRT-alikehiin Z/pZ ja Z/qZ
    let c_mod_p = mod_reduce_wide::<32, 16>(&effective_c, &ctx.p);
    let c_mod_q = mod_reduce_wide::<32, 16>(&effective_c, &ctx.q);

    // 2. Vakioaikainen haaralaskenta Montgomery Ladderilla
    let m1_clean = ctx.ring_p.mont_pow_ladder(&c_mod_p, &ctx.dp);
    let m2_clean = ctx.ring_q.mont_pow_ladder(&c_mod_q, &ctx.dq);

    // 3. Mahdollinen hallittu 1 bitin virheinjektio
    let (m1_effective, m2_effective) = match fault_target {
        FaultTarget::None => (m1_clean, m2_clean),
        FaultTarget::BranchM1 => (flip_bit_1024(&m1_clean, fault_bit)?, m2_clean),
        FaultTarget::BranchM2 => (m1_clean, flip_bit_1024(&m2_clean, fault_bit)?),
    };

    // 4. Vakioaikainen "tyhjiön" täyttö: diff_filled = (m1 - m2) mod p
    let m2_mod_p = mod_reduce_wide::<16, 16>(&m2_effective, &ctx.p);
    let (diff_filled, diff_raw, borrow, mask) =
        sub_mod_ct_traced(&m1_effective, &m2_mod_p, &ctx.p);

    // 5. Käänteisluvulla kertominen Montgomery-avaruudessa: h = (q_inv * diff_filled) mod p
    let q_inv_mont = ctx.ring_p.to_mont(&ctx.q_inv);
    let diff_mont = ctx.ring_p.to_mont(&diff_filled);
    let h_mont = ctx.ring_p.mont_mul(&q_inv_mont, &diff_mont);
    let h = ctx.ring_p.from_mont(&h_mont);

    // 6. Garnerin yhdistäminen pääkehään Z/nZ: m' = m2 + h * q
    let hq = mul_1024_to_2048(&h, &ctx.q);
    let mut m2_ext = [0u64; 32];
    m2_ext[..16].copy_from_slice(&m2_effective);
    let (m_raw, _carry) = add_n(&m2_ext, &hq);

    // 7. Sokaistuksen purku jos aktiivinen: m = (m' * r^(-1)) mod n
    let m = match &blinding_pair {
        Some(pair) => crate::blinding::unblind_plaintext(ctx, &m_raw, pair),
        None => m_raw,
    };

    // 8. Takaisinvarmistus: m^e mod n == c
    let forward_check_c = mod_pow_public_2048(ctx, &m);
    let forward_ok = ct_eq(&forward_check_c, c) == 1;

    Ok(CrtExecutionTrace {
        c_mod_p,
        c_mod_q,
        m1_clean,
        m2_clean,
        m1_effective,
        m2_effective,
        fault_target,
        fault_bit,
        diff_raw,
        borrow,
        mask,
        diff_filled,
        h,
        m,
        forward_check_c,
        forward_ok,
        blinding_enabled: enable_blinding,
        blinded_c,
    })
}
