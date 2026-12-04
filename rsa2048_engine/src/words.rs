//! Kiinteän koon 64-bittiset sanaketjut ([u64; 16] ja [u64; 32]),
//! big-endian <-> little-endian -puskurimuunnokset sekä
//! vakioaikaiset kanto-, lainaus- ja maskioperaatiot.

use core::fmt;

/// 1024-bittinen CRT-alikehäsana (16 x u64, sana 0 = alin 64 bittiä).
pub type Words1024 = [u64; 16];

/// 2048-bittinen pääkehäsana (32 x u64, sana 0 = alin 64 bittiä).
pub type Words2048 = [u64; 32];

/// Sanaketju- ja koodausvirheet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WordError {
    /// Tavupuskurin pituus ei vastaa odotettua kiinteää kokoa (128 tai 256 tavua).
    InvalidByteLength { expected: usize, actual: usize },
    /// Heksadesimaalimerkkijonon pituus on pariton tai ylittää sallitun tavumäärän.
    InvalidHexLength { max_hex_chars: usize, actual: usize },
    /// Virheellinen heksadesimaalimerkki.
    InvalidHexChar { index: usize, ch: char },
}

impl fmt::Display for WordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WordError::InvalidByteLength { expected, actual } => write!(
                f,
                "Virheellinen tavupuskurin pituus: odotettiin {} tavua, saatiin {} tavua",
                expected, actual
            ),
            WordError::InvalidHexLength {
                max_hex_chars,
                actual,
            } => write!(
                f,
                "Virheellinen HEX-pituus: enimmäispituus {} merkkiä (parillinen), saatiin {}",
                max_hex_chars, actual
            ),
            WordError::InvalidHexChar { index, ch } => {
                write!(f, "Virheellinen HEX-merkki indeksissä {}: '{}'", index, ch)
            }
        }
    }
}

impl std::error::Error for WordError {}

/// Muuntaa big-endian-tavupuskurin kiinteään little-endian `[u64; N]`-sanaketjuun.
/// Sana 0 sisältää alimmat 64 bittiä (puskurin loppuosan 8 tavua).
pub fn bytes_be_to_words<const N: usize>(bytes: &[u8]) -> Result<[u64; N], WordError> {
    let expected = N * 8;
    if bytes.len() != expected {
        return Err(WordError::InvalidByteLength {
            expected,
            actual: bytes.len(),
        });
    }
    let mut words = [0u64; N];
    for i in 0..N {
        let be_offset = (N - 1 - i) * 8;
        let mut chunk = [0u8; 8];
        chunk.copy_from_slice(&bytes[be_offset..be_offset + 8]);
        words[i] = u64::from_be_bytes(chunk);
    }
    Ok(words)
}

/// Muuntaa kiinteän little-endian `[u64; N]`-sanaketjun big-endian-tavupuskuriksi.
pub fn words_to_bytes_be<const N: usize>(words: &[u64; N]) -> Vec<u8> {
    let mut out = vec![0u8; N * 8];
    for i in 0..N {
        let be_offset = (N - 1 - i) * 8;
        let bytes = words[i].to_be_bytes();
        out[be_offset..be_offset + 8].copy_from_slice(&bytes);
    }
    out
}

/// Muuntaa big-endian-HEX-merkkijonon (sallii valinnaisen `0x`-etuliitteen ja välilyönnit)
/// kiinteään `[u64; N]`-sanaketjuun. Lyhyemmät HEX-syötteet täytetään nollilla vasemmalta.
pub fn hex_to_words<const N: usize>(hex: &str) -> Result<[u64; N], WordError> {
    let trimmed = hex.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);

    let clean: String = stripped.chars().filter(|c| !c.is_whitespace() && *c != '_').collect();
    let max_hex = N * 16;
    if clean.is_empty() || clean.len() > max_hex {
        return Err(WordError::InvalidHexLength {
            max_hex_chars: max_hex,
            actual: clean.len(),
        });
    }

    // Lisätään tarvittaessa yksi etunolla parittoman pituuden tasaukseen
    let padded = if clean.len() % 2 == 1 {
        format!("0{}", clean)
    } else {
        clean
    };

    let mut raw_bytes = vec![0u8; N * 8];
    let byte_len = padded.len() / 2;
    let start_offset = N * 8 - byte_len;

    for idx in 0..byte_len {
        let hi_ch = padded.as_bytes()[idx * 2] as char;
        let lo_ch = padded.as_bytes()[idx * 2 + 1] as char;
        let hi = hex_nibble(hi_ch).ok_or(WordError::InvalidHexChar {
            index: idx * 2,
            ch: hi_ch,
        })?;
        let lo = hex_nibble(lo_ch).ok_or(WordError::InvalidHexChar {
            index: idx * 2 + 1,
            ch: lo_ch,
        })?;
        raw_bytes[start_offset + idx] = (hi << 4) | lo;
    }

    bytes_be_to_words::<N>(&raw_bytes)
}

#[inline]
fn hex_nibble(ch: char) -> Option<u8> {
    match ch {
        '0'..='9' => Some((ch as u8) - b'0'),
        'a'..='f' => Some((ch as u8) - b'a' + 10),
        'A'..='F' => Some((ch as u8) - b'A' + 10),
        _ => None,
    }
}

/// Muuntaa `[u64; N]`-sanaketjun pienikirjaimiseksi big-endian-HEX-merkkijonoksi (`N * 16` merkkiä).
pub fn words_to_hex<const N: usize>(words: &[u64; N]) -> String {
    let mut out = String::with_capacity(N * 16);
    for i in (0..N).rev() {
        use core::fmt::Write;
        let _ = write!(&mut out, "{:016x}", words[i]);
    }
    out
}

/// Palauttaa `1`, jos `x == 0`, muutoin `0` ilman haarautumista.
#[inline(always)]
pub fn ct_is_zero_u64(x: u64) -> u64 {
    let nz = (x | x.wrapping_neg()) >> 63;
    nz ^ 1
}

/// Vakioaikainen nollatarkistus `[u64; N]`-sanaketjulle (palauttaa `1` jos nolla, `0` muutoin).
#[inline]
pub fn ct_is_zero<const N: usize>(a: &[u64; N]) -> u64 {
    let mut acc = 0u64;
    for &w in a.iter() {
        acc |= w;
    }
    ct_is_zero_u64(acc)
}

/// Vakioaikainen yhtäsuuruusvertailu (palauttaa `1` jos `a == b`, muutoin `0`).
#[inline]
pub fn ct_eq<const N: usize>(a: &[u64; N], b: &[u64; N]) -> u64 {
    let mut diff = 0u64;
    for i in 0..N {
        diff |= a[i] ^ b[i];
    }
    ct_is_zero_u64(diff)
}

/// Eksplisiittinen sanaketjun yhteenlasku (`a + b`) kanto-operaatiolla `overflowing_add`.
#[inline]
pub fn add_n<const N: usize>(a: &[u64; N], b: &[u64; N]) -> ([u64; N], u64) {
    let mut out = [0u64; N];
    let mut carry: u64 = 0;
    for i in 0..N {
        let (s1, c1) = a[i].overflowing_add(b[i]);
        let (s2, c2) = s1.overflowing_add(carry);
        out[i] = s2;
        carry = (c1 as u64) | (c2 as u64);
    }
    (out, carry)
}

/// Eksplisiittinen sanaketjun vähennyslasku (`a - b`) laina-operaatiolla `overflowing_sub`.
#[inline]
pub fn sub_n<const N: usize>(a: &[u64; N], b: &[u64; N]) -> ([u64; N], u64) {
    let mut out = [0u64; N];
    let mut borrow: u64 = 0;
    for i in 0..N {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        out[i] = d2;
        borrow = (b1 as u64) | (b2 as u64);
    }
    (out, borrow)
}

/// Vakioaikainen `a >= b` -vertailu (palauttaa `1` jos `a >= b`, muutoin `0`).
#[inline]
pub fn ct_ge<const N: usize>(a: &[u64; N], b: &[u64; N]) -> u64 {
    let (_, borrow) = sub_n(a, b);
    borrow ^ 1
}

/// Vakioaikainen `a < b` -vertailu (palauttaa `1` jos `a < b`, muutoin `0`).
#[inline]
pub fn ct_lt<const N: usize>(a: &[u64; N], b: &[u64; N]) -> u64 {
    let (_, borrow) = sub_n(a, b);
    borrow
}

/// Vakioaikainen valinta bittimaskilla (`mask == u64::MAX -> a`, `mask == 0 -> b`).
#[inline]
pub fn ct_select<const N: usize>(a: &[u64; N], b: &[u64; N], mask: u64) -> [u64; N] {
    let mut out = [0u64; N];
    for i in 0..N {
        out[i] = (a[i] & mask) | (b[i] & !mask);
    }
    out
}

/// Vakioaikainen ehdollinen vaihto (`swap_bit == 1` vaihtaa `a` ja `b`).
#[inline]
pub fn ct_swap<const N: usize>(a: &mut [u64; N], b: &mut [u64; N], swap_bit: u64) {
    let mask = 0u64.wrapping_sub(swap_bit & 1);
    for i in 0..N {
        let diff = (a[i] ^ b[i]) & mask;
        a[i] ^= diff;
        b[i] ^= diff;
    }
}

/// Vakioaikainen negatiivisen erotuksen `m1 - m2` täyttö kehässä Z/mZ:
/// Jos `m1 < m2`, lainabitti `borrow = 1` muodostaa maskin `0xFFFF_FFFF_FFFF_FFFF`
/// ja lisää modulin `m` ilman salaisuudesta riippuvia haaroja.
/// Palauttaa `(tulos, raaka_erotus, borrow, mask)`.
pub fn sub_mod_ct_traced<const N: usize>(
    m1: &[u64; N],
    m2: &[u64; N],
    m: &[u64; N],
) -> ([u64; N], [u64; N], u64, u64) {
    // 1. Vähennysketju m1 - m2 (sanoittain 0 -> N-1)
    let (diff, borrow) = sub_n(m1, m2);

    // 2. Constant-time maski borrow-bitistä (0 ilman lainaa, ALL 1s lainalla)
    let mask = 0u64.wrapping_sub(borrow);

    // 3. Täyttö kehällä m: diff + (m & mask)
    let mut out = [0u64; N];
    let mut carry: u64 = 0;
    for i in 0..N {
        let m_masked = m[i] & mask;
        let (s1, c1) = diff[i].overflowing_add(m_masked);
        let (s2, c2) = s1.overflowing_add(carry);
        out[i] = s2;
        carry = (c1 as u64) | (c2 as u64);
    }

    (out, diff, borrow, mask)
}

/// Yksinkertaistettu rajapinta vakioaikaiseen `m1 - m2 mod p` -laskentaan.
#[inline]
pub fn sub_mod_p_ct(m1: &Words1024, m2: &Words1024, p: &Words1024) -> Words1024 {
    sub_mod_ct_traced(m1, m2, p).0
}

/// Vakioaikainen yhteenlasku kehässä Z/mZ (`(a + b) mod m`, olettaen `a < m` ja `b < m`).
pub fn add_mod_ct<const N: usize>(a: &[u64; N], b: &[u64; N], m: &[u64; N]) -> [u64; N] {
    let (sum, carry) = add_n(a, b);
    let (reduced, borrow) = sub_n(&sum, m);
    // Vähennetty tulos kelpaa jos carry == 1 TAI borrow == 0
    let need_reduce = carry | (borrow ^ 1);
    let mask = 0u64.wrapping_sub(need_reduce & 1);
    ct_select(&reduced, &sum, mask)
}

/// Täysi kiinteäpituuksinen kertolasku: `[u64; N] * [u64; N] -> [u64; 2*N]`.
pub fn mul_wide<const N: usize, const D: usize>(a: &[u64; N], b: &[u64; N]) -> [u64; D] {
    assert_eq!(D, N * 2, "Tulotaulukon koon on oltava 2 * N");
    let mut out = [0u64; D];
    for i in 0..N {
        let mut carry: u128 = 0;
        for j in 0..N {
            let prod = (a[i] as u128) * (b[j] as u128) + (out[i + j] as u128) + carry;
            out[i + j] = prod as u64;
            carry = prod >> 64;
        }
        out[i + N] = carry as u64;
    }
    out
}

/// Kertolasku 1024-bittisistä sanoista 2048-bittiseen pääkehään.
#[inline]
pub fn mul_1024_to_2048(a: &Words1024, b: &Words1024) -> Words2048 {
    mul_wide::<16, 32>(a, b)
}

/// Bitti-indeksin luku `[u64; N]`-sanaketjusta (0 = LSB).
#[inline]
pub fn get_bit<const N: usize>(a: &[u64; N], bit_idx: usize) -> u64 {
    let word = bit_idx / 64;
    let bit = bit_idx % 64;
    (a[word] >> bit) & 1
}

/// Bitti-kerrallaan jakojäännös `a mod m` (käytetään julkisten syötteiden redusoinnissa
/// ja Montgomery-vakioiden alustuksessa, ei salaisen eksponentin polulla).
pub fn mod_reduce_wide<const A_LEN: usize, const M_LEN: usize>(
    a: &[u64; A_LEN],
    m: &[u64; M_LEN],
) -> [u64; M_LEN] {
    let mut rem = [0u64; M_LEN];
    let total_bits = A_LEN * 64;

    for bit_idx in (0..total_bits).rev() {
        // Siirretään rem vasemmalle 1 bitillä ja tuodaan a:n seuraava bitti
        let incoming = get_bit(a, bit_idx);
        let mut carry = incoming;
        for w in 0..M_LEN {
            let next_carry = rem[w] >> 63;
            rem[w] = (rem[w] << 1) | carry;
            carry = next_carry;
        }
        // Jos ylivuotobitti `carry == 1` TAI `rem >= m`, vähennetään `m`
        let (subbed, borrow) = sub_n(&rem, m);
        let ge = carry | (borrow ^ 1);
        let mask = 0u64.wrapping_sub(ge & 1);
        rem = ct_select(&subbed, &rem, mask);
    }

    rem
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hex_bytes_roundtrip_1024_and_2048() {
        let mut w16 = [0u64; 16];
        for i in 0..16 {
            w16[i] = 0x1122_3344_5566_7700u64 + (i as u64);
        }
        let hex = words_to_hex(&w16);
        assert_eq!(hex.len(), 256);
        let decoded: Words1024 = hex_to_words(&hex).expect("HEX purku epäonnistui");
        assert_eq!(decoded, w16);

        let bytes = words_to_bytes_be(&w16);
        assert_eq!(bytes.len(), 128);
        // Alimman sanan (sana 0) alin tavu on puskurin viimeinen tavu
        assert_eq!(bytes[127], 0x00);
        assert_eq!(bytes[0], 0x11);
        let from_bytes: Words1024 = bytes_be_to_words(&bytes).expect("Tavupurku epäonnistui");
        assert_eq!(from_bytes, w16);

        let mut w32 = [0u64; 32];
        w32[0] = 1;
        w32[31] = 0x8000_0000_0000_0001;
        let hex32 = words_to_hex(&w32);
        assert_eq!(hex32.len(), 512);
        let decoded32: Words2048 = hex_to_words(&hex32).expect("2048b HEX purku epäonnistui");
        assert_eq!(decoded32, w32);
    }

    #[test]
    fn test_full_carry_propagation() {
        let mut a = [u64::MAX; 16];
        a[15] = 0;
        let mut one = [0u64; 16];
        one[0] = 1;
        let (sum, carry) = add_n(&a, &one);
        assert_eq!(carry, 0);
        for i in 0..15 {
            assert_eq!(sum[i], 0);
        }
        assert_eq!(sum[15], 1);
    }

    #[test]
    fn test_sub_mod_p_ct_vacuum_fill() {
        let mut p = [0u64; 16];
        p[0] = 17;
        let mut m1 = [0u64; 16];
        m1[0] = 3;
        let mut m2 = [0u64; 16];
        m2[0] = 10;

        // 3 - 10 mod 17 == 10 (borrow = 1, mask = ALL ONES)
        let (res, _raw, borrow, mask) = sub_mod_ct_traced(&m1, &m2, &p);
        assert_eq!(borrow, 1);
        assert_eq!(mask, u64::MAX);
        assert_eq!(res[0], 10);

        // 10 - 3 mod 17 == 7 (borrow = 0, mask = 0)
        let (res2, _raw2, borrow2, mask2) = sub_mod_ct_traced(&m2, &m1, &p);
        assert_eq!(borrow2, 0);
        assert_eq!(mask2, 0);
        assert_eq!(res2[0], 7);
    }
}
