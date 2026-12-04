/**
 * Vakioaikainen Montgomery-kehäaritmetiikka selainajurille (CIOS REDC + Montgomery Ladder).
 * Bittitarkka peili Rust-moduulista `rsa2048_engine/src/montgomery.rs`.
 */

import {
  MASK_64,
  addN,
  ctEq,
  ctSelect,
  ctSwap,
  getBit,
  modReduceWide,
  oneWords,
  subN,
} from './words';

export class MontgomeryRing {
  readonly n: number;
  readonly modulus: BigUint64Array;
  readonly rModM: BigUint64Array;
  readonly r2ModM: BigUint64Array;
  readonly n0Inv: bigint;

  private constructor(
    modulus: BigUint64Array,
    rModM: BigUint64Array,
    r2ModM: BigUint64Array,
    n0Inv: bigint
  ) {
    this.n = modulus.length;
    this.modulus = modulus;
    this.rModM = rModM;
    this.r2ModM = r2ModM;
    this.n0Inv = n0Inv;
  }

  static create(modulus: BigUint64Array): MontgomeryRing | null {
    if ((modulus[0] & 1n) === 0n) {
      return null;
    }
    const n0Inv = computeN0Inv(modulus[0]);
    const n = modulus.length;
    const rModM = computePow2ModM(modulus, n * 64);
    const r2ModM = computePow2ModM(modulus, n * 128);
    return new MontgomeryRing(modulus, rModM, r2ModM, n0Inv);
  }

  toMont(a: BigUint64Array): BigUint64Array {
    return this.montMul(a, this.r2ModM);
  }

  fromMont(aMont: BigUint64Array): BigUint64Array {
    return this.montMul(aMont, oneWords(this.n));
  }

  /**
   * Vakioaikainen CIOS Montgomery-kertolasku kiinteään kohdepuskuriin ilman väliaikaisia allokaatioita.
   */
  private montMulInto(
    a: BigUint64Array,
    b: BigUint64Array,
    out: BigUint64Array,
    t: BigUint64Array
  ): void {
    const n = this.n;
    const mod = this.modulus;
    t.fill(0n);
    let tExtra = 0n;
    let tTop = 0n;

    for (let i = 0; i < n; i++) {
      const ai = a[i];
      let carry = 0n;
      for (let j = 0; j < n; j++) {
        const prod = ai * b[j] + t[j] + carry;
        t[j] = prod & MASK_64;
        carry = prod >> 64n;
      }
      const sumExtra = tExtra + carry;
      tExtra = sumExtra & MASK_64;
      tTop = sumExtra >> 64n;

      const mi = (t[0] * this.n0Inv) & MASK_64;
      const first = mi * mod[0] + t[0];
      let redCarry = first >> 64n;

      for (let j = 1; j < n; j++) {
        const prod = mi * mod[j] + t[j] + redCarry;
        t[j - 1] = prod & MASK_64;
        redCarry = prod >> 64n;
      }

      const topAcc = tExtra + redCarry;
      t[n - 1] = topAcc & MASK_64;
      const nextTop = tTop + (topAcc >> 64n);
      tExtra = nextTop & MASK_64;
      tTop = nextTop >> 64n;
    }

    // Vakioaikainen vähennys ja maskivalinta suoraan kohdepuskuriin
    let borrow = 0n;
    for (let i = 0; i < n; i++) {
      const ti = t[i];
      const mi = mod[i];
      const b1 = ti < mi ? 1n : 0n;
      const d1 = (ti - mi) & MASK_64;
      const b2 = d1 < borrow ? 1n : 0n;
      out[i] = (d1 - borrow) & MASK_64;
      borrow = b1 | b2;
    }
    const needSub = tExtra | tTop | (borrow ^ 1n);
    const mask = (0n - (needSub & 1n)) & MASK_64;
    const invMask = (~mask) & MASK_64;
    for (let i = 0; i < n; i++) {
      out[i] = (out[i] & mask) | (t[i] & invMask);
    }
  }

  /**
   * Vakioaikainen CIOS Montgomery-kertolasku: a * b * R^(-1) mod modulus.
   */
  montMul(a: BigUint64Array, b: BigUint64Array): BigUint64Array {
    const out = new BigUint64Array(this.n);
    const t = new BigUint64Array(this.n);
    this.montMulInto(a, b, out, t);
    return out;
  }

  /**
   * Vakioaikainen Montgomery Ladder: base^exp mod modulus.
   */
  montPowLadder(base: BigUint64Array, exp: BigUint64Array): BigUint64Array {
    const r0 = new BigUint64Array(this.rModM);
    const r1 = this.toMont(base);
    const tmp0 = new BigUint64Array(this.n);
    const tmp1 = new BigUint64Array(this.n);
    const scratch = new BigUint64Array(this.n);

    const totalBits = this.n * 64;
    for (let bitIdx = totalBits - 1; bitIdx >= 0; bitIdx--) {
      const bit = getBit(exp, bitIdx);
      ctSwap(r0, r1, bit);
      this.montMulInto(r0, r1, tmp1, scratch);
      this.montMulInto(r0, r0, tmp0, scratch);
      r1.set(tmp1);
      r0.set(tmp0);
      ctSwap(r0, r1, bit);
    }

    return this.fromMont(r0);
  }

  verifyConstants(): boolean {
    const invCheck = ((this.modulus[0] * this.n0Inv) & MASK_64) === MASK_64;
    const probe = new BigUint64Array(this.n);
    probe[0] = 0x1234_5678_9abc_def0n;
    const reducedProbe = modReduceWide(probe, this.modulus);
    const roundtrip = this.fromMont(this.toMont(reducedProbe));
    const montCheck = ctEq(roundtrip, reducedProbe) === 1n;
    return invCheck && montCheck;
  }
}

export function computeN0Inv(m0: bigint): bigint {
  let inv = 1n;
  for (let i = 0; i < 6; i++) {
    inv = (inv * ((2n - ((m0 * inv) & MASK_64)) & MASK_64)) & MASK_64;
  }
  return (-inv) & MASK_64;
}

function computePow2ModM(m: BigUint64Array, expBits: number): BigUint64Array {
  let acc = oneWords(m.length);
  for (let i = 0; i < expBits; i++) {
    const { out: doubled, carry } = addN(acc, acc);
    const { out: subbed, borrow } = subN(doubled, m);
    const ge = carry | (borrow ^ 1n);
    const mask = (0n - (ge & 1n)) & MASK_64;
    acc = ctSelect(subbed, doubled, mask);
  }
  return acc;
}
