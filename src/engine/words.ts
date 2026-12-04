/**
 * Bittitarkka 64-bittinen sanaketjumoottori selainajurille (1:1 pariteetti Rust-ytimen kanssa).
 * Käyttää kiinteäpituuksisia BigUint64Array-puskureita (16 sanaa = 1024 bittiä, 32 sanaa = 2048 bittiä)
 * ja eksplisiittisiä overflowing_add / overflowing_sub -kanto-operaatioita.
 */

export const MASK_64 = 0xffff_ffff_ffff_ffffn;

export type Words1024 = BigUint64Array; // pituus 16, sana 0 = alin 64 bittiä
export type Words2048 = BigUint64Array; // pituus 32, sana 0 = alin 64 bittiä

export class WordCodecError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'WordCodecError';
  }
}

export function zeroWords(len: number): BigUint64Array {
  return new BigUint64Array(len);
}

export function cloneWords(src: BigUint64Array): BigUint64Array {
  return new BigUint64Array(src);
}

export function oneWords(len: number): BigUint64Array {
  const w = new BigUint64Array(len);
  w[0] = 1n;
  return w;
}

/**
 * Muuntaa big-endian-tavupuskurin kiinteään little-endian BigUint64Array-sanaketjuun.
 * Sana 0 sisältää alimmat 64 bittiä (puskurin loppuosan 8 tavua).
 */
export function bytesBeToWords(bytes: Uint8Array, wordLen: number): BigUint64Array {
  const expected = wordLen * 8;
  if (bytes.length !== expected) {
    throw new WordCodecError(
      `Virheellinen tavupuskurin pituus: odotettiin ${expected} tavua, saatiin ${bytes.length} tavua`
    );
  }
  const words = new BigUint64Array(wordLen);
  for (let i = 0; i < wordLen; i++) {
    const beOffset = (wordLen - 1 - i) * 8;
    let val = 0n;
    for (let b = 0; b < 8; b++) {
      val = (val << 8n) | BigInt(bytes[beOffset + b]);
    }
    words[i] = val;
  }
  return words;
}

/**
 * Muuntaa kiinteän little-endian BigUint64Array-sanaketjun big-endian-tavupuskuriksi.
 */
export function wordsToBytesBe(words: BigUint64Array): Uint8Array {
  const n = words.length;
  const out = new Uint8Array(n * 8);
  for (let i = 0; i < n; i++) {
    const beOffset = (n - 1 - i) * 8;
    const w = words[i];
    for (let b = 0; b < 8; b++) {
      const shift = BigInt((7 - b) * 8);
      out[beOffset + b] = Number((w >> shift) & 0xffn);
    }
  }
  return out;
}

/**
 * Muuntaa big-endian-HEX-merkkijonon kiinteään BigUint64Array-sanaketjuun.
 */
export function hexToWords(hex: string, wordLen: number): BigUint64Array {
  let clean = hex.trim().replace(/^0[xX]/, '').replace(/[\s_]+/g, '');
  const maxHex = wordLen * 16;
  if (clean.length === 0 || clean.length > maxHex) {
    throw new WordCodecError(
      `Virheellinen HEX-pituus: sallittu 1..${maxHex} merkkiä, saatiin ${clean.length}`
    );
  }
  if (!/^[0-9a-fA-F]+$/.test(clean)) {
    throw new WordCodecError('Virheellinen merkki HEX-syötteessä (vain 0-9, a-f, A-F sallitaan)');
  }
  if (clean.length % 2 === 1) {
    clean = '0' + clean;
  }

  const rawBytes = new Uint8Array(wordLen * 8);
  const byteLen = clean.length / 2;
  const startOffset = wordLen * 8 - byteLen;

  for (let i = 0; i < byteLen; i++) {
    rawBytes[startOffset + i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }

  return bytesBeToWords(rawBytes, wordLen);
}

/**
 * Muuntaa BigUint64Array-sanaketjun pienikirjaimiseksi big-endian-HEX-merkkijonoksi.
 */
export function wordsToHex(words: BigUint64Array): string {
  let out = '';
  for (let i = words.length - 1; i >= 0; i--) {
    out += words[i].toString(16).padStart(16, '0');
  }
  return out;
}

/** Palauttaa 1n jos x == 0n, muutoin 0n ilman haarautumista. */
export function ctIsZeroU64(x: bigint): bigint {
  const v = x & MASK_64;
  const neg = (~v + 1n) & MASK_64;
  const nz = ((v | neg) >> 63n) & 1n;
  return nz ^ 1n;
}

export function ctIsZero(a: BigUint64Array): bigint {
  let acc = 0n;
  for (let i = 0; i < a.length; i++) {
    acc |= a[i];
  }
  return ctIsZeroU64(acc);
}

export function ctEq(a: BigUint64Array, b: BigUint64Array): bigint {
  let diff = 0n;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return ctIsZeroU64(diff);
}

/**
 * Eksplisiittinen sanaketjun yhteenlasku (a + b) 64-bittisinä kanto-operaatioina.
 */
export function addN(a: BigUint64Array, b: BigUint64Array): { out: BigUint64Array; carry: bigint } {
  const len = a.length;
  const out = new BigUint64Array(len);
  let carry = 0n;
  for (let i = 0; i < len; i++) {
    const s1 = a[i] + b[i];
    const c1 = s1 > MASK_64 ? 1n : 0n;
    const w1 = s1 & MASK_64;
    const s2 = w1 + carry;
    const c2 = s2 > MASK_64 ? 1n : 0n;
    out[i] = s2 & MASK_64;
    carry = c1 | c2;
  }
  return { out, carry };
}

/**
 * Eksplisiittinen sanaketjun vähennyslasku (a - b) 64-bittisinä laina-operaatioina.
 */
export function subN(a: BigUint64Array, b: BigUint64Array): { out: BigUint64Array; borrow: bigint } {
  const len = a.length;
  const out = new BigUint64Array(len);
  let borrow = 0n;
  for (let i = 0; i < len; i++) {
    const b1 = a[i] < b[i] ? 1n : 0n;
    const d1 = (a[i] - b[i]) & MASK_64;
    const b2 = d1 < borrow ? 1n : 0n;
    const d2 = (d1 - borrow) & MASK_64;
    out[i] = d2;
    borrow = b1 | b2;
  }
  return { out, borrow };
}

export function ctLt(a: BigUint64Array, b: BigUint64Array): bigint {
  return subN(a, b).borrow;
}

export function ctGe(a: BigUint64Array, b: BigUint64Array): bigint {
  return subN(a, b).borrow ^ 1n;
}

export function ctSelect(a: BigUint64Array, b: BigUint64Array, mask: bigint): BigUint64Array {
  const len = a.length;
  const out = new BigUint64Array(len);
  const invMask = (~mask) & MASK_64;
  for (let i = 0; i < len; i++) {
    out[i] = (a[i] & mask) | (b[i] & invMask);
  }
  return out;
}

export function ctSwap(a: BigUint64Array, b: BigUint64Array, swapBit: bigint): void {
  const mask = (0n - (swapBit & 1n)) & MASK_64;
  for (let i = 0; i < a.length; i++) {
    const diff = (a[i] ^ b[i]) & mask;
    a[i] ^= diff;
    b[i] ^= diff;
  }
}

/**
 * Vakioaikainen negatiivisen erotuksen (m1 - m2) täyttö kehässä Z/mZ:
 * mask = 0u64.wrapping_sub(borrow) -> 0x0000... tai 0xFFFF...
 */
export function subModCtTraced(
  m1: BigUint64Array,
  m2: BigUint64Array,
  m: BigUint64Array
): { out: BigUint64Array; diffRaw: BigUint64Array; borrow: bigint; mask: bigint } {
  const { out: diffRaw, borrow } = subN(m1, m2);
  const mask = (0n - borrow) & MASK_64;

  const len = m1.length;
  const out = new BigUint64Array(len);
  let carry = 0n;
  for (let i = 0; i < len; i++) {
    const mMasked = m[i] & mask;
    const s1 = diffRaw[i] + mMasked;
    const c1 = s1 > MASK_64 ? 1n : 0n;
    const w1 = s1 & MASK_64;
    const s2 = w1 + carry;
    const c2 = s2 > MASK_64 ? 1n : 0n;
    out[i] = s2 & MASK_64;
    carry = c1 | c2;
  }

  return { out, diffRaw, borrow, mask };
}

/**
 * Täysi kiinteäpituuksinen kertolasku: [u64; N] * [u64; N] -> [u64; 2*N].
 */
export function mulWide(a: BigUint64Array, b: BigUint64Array): BigUint64Array {
  const n = a.length;
  const out = new BigUint64Array(n * 2);
  for (let i = 0; i < n; i++) {
    let carry = 0n;
    const ai = a[i];
    for (let j = 0; j < n; j++) {
      const prod = ai * b[j] + out[i + j] + carry;
      out[i + j] = prod & MASK_64;
      carry = prod >> 64n;
    }
    out[i + n] = carry & MASK_64;
  }
  return out;
}

export function getBit(a: BigUint64Array, bitIdx: number): bigint {
  const word = bitIdx >>> 6;
  const bit = BigInt(bitIdx & 63);
  return (a[word] >> bit) & 1n;
}

/**
 * Bitti-kerrallaan jakojäännös a mod m julkisille syötteille ja alustukselle.
 */
export function modReduceWide(a: BigUint64Array, m: BigUint64Array): BigUint64Array {
  const mLen = m.length;
  let rem: BigUint64Array = new BigUint64Array(mLen);
  const totalBits = a.length * 64;

  for (let bitIdx = totalBits - 1; bitIdx >= 0; bitIdx--) {
    let carry = getBit(a, bitIdx);
    for (let w = 0; w < mLen; w++) {
      const nextCarry = (rem[w] >> 63n) & 1n;
      rem[w] = ((rem[w] << 1n) | carry) & MASK_64;
      carry = nextCarry;
    }
    const { out: subbed, borrow } = subN(rem, m);
    const ge = carry | (borrow ^ 1n);
    const mask = (0n - (ge & 1n)) & MASK_64;
    rem = ctSelect(subbed, rem, mask);
  }

  return rem;
}
