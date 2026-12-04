//! Vakioaikainen Montgomery-kehäaritmetiikka (CIOS REDC + Montgomery Ladder).
//! Tukee sekä 1024-bittisiä CRT-alikehiä (`N = 16`) että 2048-bittistä pääkehää (`N = 32`).

use crate::words::{
    add_n, ct_eq, ct_select, ct_swap, get_bit, mod_reduce_wide, sub_n,
};

/// Esilasketut Montgomery-vakiot parittomalle modulille `m` (`N` 64-bittistä sanaa).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MontgomeryRing<const N: usize> {
    /// Kehän moduli `m` (pariton, `m[0] & 1 == 1`).
    pub modulus: [u64; N],
    /// `R mod m`, missä `R = 2^(64 * N)`.
    pub r_mod_m: [u64; N],
    /// `R^2 mod m`, jolla syötteet siirretään Montgomery-avaruuteen (`to_mont`).
    pub r2_mod_m: [u64; N],
    /// `-m[0]^(-1) mod 2^64` (Hensel/Newton-iteraatiolla).
    pub n0_inv: u64,
}

impl<const N: usize> MontgomeryRing<N> {
    /// Alustaa Montgomery-kehän parittomalle modulille `m`.
    /// Palauttaa `None`, jos moduli on parillinen tai nolla.
    pub fn new(modulus: [u64; N]) -> Option<Self> {
        if (modulus[0] & 1) == 0 {
            return None;
        }
        let n0_inv = compute_n0_inv(modulus[0]);

        // Lasketaan R mod m = 2^(64*N) mod m ja R^2 mod m = 2^(128*N) mod m
        // käyttämällä eksaktia bittitason redusointia (ei salaisuusriippuvuutta).
        let r_mod_m = compute_pow2_mod_m::<N>(&modulus, N * 64);
        let r2_mod_m = compute_pow2_mod_m::<N>(&modulus, N * 128);

        Some(Self {
            modulus,
            r_mod_m,
            r2_mod_m,
            n0_inv,
        })
    }

    /// Siirtää arvon `a < m` Montgomery-avaruuteen: `a * R mod m`.
    #[inline]
    pub fn to_mont(&self, a: &[u64; N]) -> [u64; N] {
        self.mont_mul(a, &self.r2_mod_m)
    }

    /// Palauttaa arvon Montgomery-avaruudesta normikehään: `a_mont * R^(-1) mod m`.
    #[inline]
    pub fn from_mont(&self, a_mont: &[u64; N]) -> [u64; N] {
        let mut one = [0u64; N];
        one[0] = 1;
        self.mont_mul(a_mont, &one)
    }

    /// Vakioaikainen CIOS (Coarsely Integrated Operand Scanning) Montgomery-kertolasku:
    /// Laskee `a * b * R^(-1) mod m` kiinteällä silmukalla ilman ehtohaaroja.
    pub fn mont_mul(&self, a: &[u64; N], b: &[u64; N]) -> [u64; N] {
        let mut t = [0u64; N];
        let mut t_extra: u64 = 0; // Puskurisana N
        let mut t_top: u64 = 0;   // Ylivuotobitti N+1

        for i in 0..N {
            // 1. T = T + a[i] * b
            let mut carry: u128 = 0;
            for j in 0..N {
                let prod = (a[i] as u128) * (b[j] as u128) + (t[j] as u128) + carry;
                t[j] = prod as u64;
                carry = prod >> 64;
            }
            let sum_extra = (t_extra as u128) + carry;
            t_extra = sum_extra as u64;
            t_top = (sum_extra >> 64) as u64;

            // 2. Redusointikerroin m_i = (t[0] * n0_inv) mod 2^64
            let m_i = t[0].wrapping_mul(self.n0_inv);

            // 3. (T + m_i * modulus) >> 64
            let first = (m_i as u128) * (self.modulus[0] as u128) + (t[0] as u128);
            let mut red_carry: u128 = first >> 64;

            for j in 1..N {
                let prod = (m_i as u128) * (self.modulus[j] as u128)
                    + (t[j] as u128)
                    + red_carry;
                t[j - 1] = prod as u64;
                red_carry = prod >> 64;
            }

            let top_acc = (t_extra as u128) + red_carry;
            t[N - 1] = top_acc as u64;
            let next_top = (t_top as u128) + (top_acc >> 64);
            t_extra = next_top as u64;
            t_top = (next_top >> 64) as u64;
        }

        // Lopullinen vakioaikainen vähennys: jos t_extra != 0 tai t >= modulus, vähennä modulus
        let (subbed, borrow) = sub_n(&t, &self.modulus);
        let need_sub = t_extra | t_top | (borrow ^ 1);
        let mask = 0u64.wrapping_sub(need_sub & 1);
        ct_select(&subbed, &t, mask)
    }

    /// Vakioaikainen Montgomery Ladder -potenssiinkorotus: `base^exp mod modulus`.
    /// Suorittaa jokaisella eksponentin bitillä täsmälleen saman operaatiosekvenssin
    /// (`ct_swap` -> `mont_mul` -> `mont_mul` -> `ct_swap`) ilman ehtohaaroja.
    pub fn mont_pow_ladder(&self, base: &[u64; N], exp: &[u64; N]) -> [u64; N] {
        // R0 = 1 (Montgomery-avaruudessa = R mod m)
        let mut r0 = self.r_mod_m;
        // R1 = base (Montgomery-avaruudessa)
        let mut r1 = self.to_mont(base);

        let total_bits = N * 64;
        for bit_idx in (0..total_bits).rev() {
            let bit = get_bit(exp, bit_idx);
            // Jos bit == 1, vaihdetaan (R0, R1) -> lasketaan R1*R0 ja R1^2 -> palautetaan
            ct_swap(&mut r0, &mut r1, bit);
            r1 = self.mont_mul(&r0, &r1);
            r0 = self.mont_mul(&r0, &r0);
            ct_swap(&mut r0, &mut r1, bit);
        }

        self.from_mont(&r0)
    }

    /// Todentaa Montgomery-vakioiden sisäisen eheyden:
    /// - `(m[0] * n0_inv) mod 2^64 == 2^64 - 1`
    /// - `from_mont(to_mont(R_probe)) == R_probe`
    pub fn verify_constants(&self) -> bool {
        let inv_check = self.modulus[0].wrapping_mul(self.n0_inv) == u64::MAX;
        let mut probe = [0u64; N];
        probe[0] = 0x1234_5678_9abc_def0;
        let reduced_probe = mod_reduce_wide::<N, N>(&probe, &self.modulus);
        let roundtrip = self.from_mont(&self.to_mont(&reduced_probe));
        let mont_check = ct_eq(&roundtrip, &reduced_probe) == 1;
        inv_check && mont_check
    }
}

/// Laskee `-m0^(-1) mod 2^64` Newton/Hensel-nostolla 6 iteraatiolla.
#[inline]
pub fn compute_n0_inv(m0: u64) -> u64 {
    let mut inv: u64 = 1;
    // Jokainen iteraatio kaksinkertaistaa tarkkojen bittien määrän (1 -> 2 -> 4 -> 8 -> 16 -> 32 -> 64)
    for _ in 0..6 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(m0.wrapping_mul(inv)));
    }
    inv.wrapping_neg()
}

/// Laskee `2^exp_bits mod m` vakiomittaiselle modulille `m`.
fn compute_pow2_mod_m<const N: usize>(m: &[u64; N], exp_bits: usize) -> [u64; N] {
    let mut acc = [0u64; N];
    acc[0] = 1;
    for _ in 0..exp_bits {
        // acc = (acc * 2) mod m
        let (doubled, carry) = add_n(&acc, &acc);
        let (subbed, borrow) = sub_n(&doubled, m);
        let ge = carry | (borrow ^ 1);
        let mask = 0u64.wrapping_sub(ge & 1);
        acc = ct_select(&subbed, &doubled, mask);
    }
    acc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_n0_inv_and_mont_mul_small_modulus() {
        let mut m = [0u64; 16];
        m[0] = 0xffff_ffff_ffff_ffc5; // pariton 64-bittinen alkuluku
        let ring = MontgomeryRing::new(m).expect("Pariton moduli kelpaa");
        assert!(ring.verify_constants());

        let mut a = [0u64; 16];
        a[0] = 123456789;
        let mut b = [0u64; 16];
        b[0] = 987654321;

        let a_m = ring.to_mont(&a);
        let b_m = ring.to_mont(&b);
        let prod_m = ring.mont_mul(&a_m, &b_m);
        let prod = ring.from_mont(&prod_m);

        let expected = ((123456789u128 * 987654321u128) % (m[0] as u128)) as u64;
        assert_eq!(prod[0], expected);
    }

    #[test]
    fn test_mont_pow_ladder_fermat() {
        let mut p = [0u64; 16];
        p[0] = 65537;
        let ring = MontgomeryRing::new(p).unwrap();
        let mut base = [0u64; 16];
        base[0] = 42;
        let mut exp = [0u64; 16];
        exp[0] = 65536; // p - 1
        let res = ring.mont_pow_ladder(&base, &exp);
        assert_eq!(res[0], 1);
        for i in 1..16 {
            assert_eq!(res[i], 0);
        }
    }
}
