//! RSA-sokaistusmekaniikka (RSA Blinding) sivukanavasuojaukseen:
//!   c' = (c * r^e) mod n
//!   m  = (m' * r^(-1)) mod n
//! Laskee käänteisluvun r^(-1) mod n puhtaasti [u64; 32] -sanaketjuilla
//! ilman ulkoisia riippuvuuksia (binäärinen laajennettu Eukleideen algoritmi).

use std::time::{SystemTime, UNIX_EPOCH};

use crate::crt::mod_pow_public_2048;
use crate::gate::ValidatedRsaContext;
use crate::words::{
    add_n, ct_eq, ct_ge, ct_is_zero, mod_reduce_wide, sub_mod_ct_traced, sub_n, Words2048,
};

/// Sokaistuspari pääkehässä Z/nZ.
#[derive(Debug, Clone)]
pub struct RsaBlindingPair {
    pub r: Words2048,
    pub r_inv: Words2048,
    pub r_pow_e: Words2048,
}

/// Siirtää 2048-bittistä sanaa oikealle 1 bitillä tuoden ylimmän ylivuotobitin (2049. bitti).
#[inline]
fn shr1_with_carry(a: &Words2048, top_carry: u64) -> Words2048 {
    let mut out = [0u64; 32];
    let mut carry = top_carry & 1;
    for i in (0..32).rev() {
        let next = a[i] & 1;
        out[i] = (a[i] >> 1) | (carry << 63);
        carry = next;
    }
    out
}

/// Laskee modulaarisen käänteisluvun `a^(-1) mod n` parittomalle 2048-bittiselle modulille `n`.
/// Palauttaa `None`, jos `gcd(a, n) != 1` tai `a == 0`.
pub fn mod_inverse_odd_2048(a: &Words2048, n: &Words2048) -> Option<Words2048> {
    if (n[0] & 1) == 0 || ct_is_zero(a) == 1 {
        return None;
    }

    let mut u = mod_reduce_wide::<32, 32>(a, n);
    if ct_is_zero(&u) == 1 {
        return None;
    }
    let mut v = *n;

    let mut x1 = [0u64; 32];
    x1[0] = 1;
    let mut x2 = [0u64; 32];

    let mut one = [0u64; 32];
    one[0] = 1;

    while ct_is_zero(&u) == 0 && ct_is_zero(&v) == 0 {
        while (u[0] & 1) == 0 {
            u = shr1_with_carry(&u, 0);
            if (x1[0] & 1) == 0 {
                x1 = shr1_with_carry(&x1, 0);
            } else {
                let (sum, carry) = add_n(&x1, n);
                x1 = shr1_with_carry(&sum, carry);
            }
        }
        while (v[0] & 1) == 0 {
            v = shr1_with_carry(&v, 0);
            if (x2[0] & 1) == 0 {
                x2 = shr1_with_carry(&x2, 0);
            } else {
                let (sum, carry) = add_n(&x2, n);
                x2 = shr1_with_carry(&sum, carry);
            }
        }

        if ct_ge(&u, &v) == 1 {
            u = sub_n(&u, &v).0;
            x1 = sub_mod_ct_traced(&x1, &x2, n).0;
        } else {
            v = sub_n(&v, &u).0;
            x2 = sub_mod_ct_traced(&x2, &x1, n).0;
        }
    }

    if ct_eq(&u, &one) == 1 {
        Some(x1)
    } else if ct_eq(&v, &one) == 1 {
        Some(x2)
    } else {
        None
    }
}

/// Kevyt SplitMix64-sekvenssi deterministiseen tai aikasiemennettyyn sokaistukseen.
fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Luo verifioidun RSA-sokaistusparin `(r, r^(-1) mod n, r^e mod n)`.
pub fn generate_blinding_pair(ctx: &ValidatedRsaContext, seed: Option<u64>) -> Option<RsaBlindingPair> {
    let mut st = seed.unwrap_or_else(|| {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x55aa_1234_9988_7766);
        nanos ^ ((&ctx.n as *const Words2048) as u64)
    });

    for _attempt in 0..8 {
        let mut r = [0u64; 32];
        for w in r.iter_mut() {
            *w = splitmix64(&mut st);
        }
        // Varmistetaan 2 <= r < n ja parittomuus
        r = mod_reduce_wide::<32, 32>(&r, &ctx.n);
        r[0] |= 3;

        if let Some(r_inv) = mod_inverse_odd_2048(&r, &ctx.n) {
            let r_pow_e = mod_pow_public_2048(ctx, &r);
            return Some(RsaBlindingPair { r, r_inv, r_pow_e });
        }
    }
    None
}

/// Sokaisee syötteen `c`: `c_blinded = (c * r^e) mod n`.
pub fn blind_ciphertext(
    ctx: &ValidatedRsaContext,
    c: &Words2048,
    pair: &RsaBlindingPair,
) -> Words2048 {
    let c_mont = ctx.ring_n.to_mont(c);
    let re_mont = ctx.ring_n.to_mont(&pair.r_pow_e);
    let blinded_mont = ctx.ring_n.mont_mul(&c_mont, &re_mont);
    ctx.ring_n.from_mont(&blinded_mont)
}

/// Poistaa sokaistuksen puretusta viestistä `m_blinded`: `m = (m_blinded * r^(-1)) mod n`.
pub fn unblind_plaintext(
    ctx: &ValidatedRsaContext,
    m_blinded: &Words2048,
    pair: &RsaBlindingPair,
) -> Words2048 {
    let m_mont = ctx.ring_n.to_mont(m_blinded);
    let rinv_mont = ctx.ring_n.to_mont(&pair.r_inv);
    let clean_mont = ctx.ring_n.mont_mul(&m_mont, &rinv_mont);
    ctx.ring_n.from_mont(&clean_mont)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::validate_and_couple;
    use crate::vectors::{get_profile, ProfileId};

    #[test]
    fn test_blinding_roundtrip_and_inverse() {
        let (raw, _) = get_profile(ProfileId::VacuumTrigger);
        let (ctx, _) = validate_and_couple(&raw).unwrap();
        let pair = generate_blinding_pair(&ctx, Some(0x1337_cafe_babe_0001)).unwrap();

        let r_m = ctx.ring_n.to_mont(&pair.r);
        let rinv_m = ctx.ring_n.to_mont(&pair.r_inv);
        let prod = ctx.ring_n.from_mont(&ctx.ring_n.mont_mul(&r_m, &rinv_m));
        let mut one = [0u64; 32];
        one[0] = 1;
        assert_eq!(ct_eq(&prod, &one), 1);

        let blinded = blind_ciphertext(&ctx, &ctx.c, &pair);
        assert_eq!(ct_eq(&blinded, &ctx.c), 0);
    }
}
