/**
 * RSA-sokaistusmekaniikka (RSA Blinding) selainajurille:
 *   c' = (c * r^e) mod n
 *   m  = (m' * r^(-1)) mod n
 * Toteutettu puhtaasti [u64; 32] / BigUint64Array-sanaketjuilla (1:1 Rust blinding.rs kanssa).
 */

import { modPowPublic2048 } from './crt';
import { ValidatedRsaContext } from './gate';
import {
  Words2048,
  addN,
  ctEq,
  ctGe,
  ctIsZero,
  modReduceWide,
  oneWords,
  subModCtTraced,
  subN,
} from './words';

export interface RsaBlindingPair {
  r: Words2048;
  rInv: Words2048;
  rPowE: Words2048;
}

function shr1WithCarry(a: Words2048, topCarry: bigint): Words2048 {
  const out = new BigUint64Array(32);
  let carry = topCarry & 1n;
  for (let i = 31; i >= 0; i--) {
    const next = a[i] & 1n;
    out[i] = (a[i] >> 1n) | (carry << 63n);
    carry = next;
  }
  return out;
}

export function modInverseOdd2048(a: Words2048, n: Words2048): Words2048 | null {
  if ((n[0] & 1n) === 0n || ctIsZero(a) === 1n) {
    return null;
  }

  let u: Words2048 = modReduceWide(a, n);
  if (ctIsZero(u) === 1n) {
    return null;
  }
  let v: Words2048 = new BigUint64Array(n);
  let x1: Words2048 = oneWords(32);
  let x2: Words2048 = new BigUint64Array(32);
  const one = oneWords(32);

  while (ctIsZero(u) === 0n && ctIsZero(v) === 0n) {
    while ((u[0] & 1n) === 0n) {
      u = shr1WithCarry(u, 0n);
      if ((x1[0] & 1n) === 0n) {
        x1 = shr1WithCarry(x1, 0n);
      } else {
        const { out: sum, carry } = addN(x1, n);
        x1 = shr1WithCarry(sum, carry);
      }
    }
    while ((v[0] & 1n) === 0n) {
      v = shr1WithCarry(v, 0n);
      if ((x2[0] & 1n) === 0n) {
        x2 = shr1WithCarry(x2, 0n);
      } else {
        const { out: sum, carry } = addN(x2, n);
        x2 = shr1WithCarry(sum, carry);
      }
    }

    if (ctGe(u, v) === 1n) {
      u = subN(u, v).out;
      x1 = subModCtTraced(x1, x2, n).out;
    } else {
      v = subN(v, u).out;
      x2 = subModCtTraced(x2, x1, n).out;
    }
  }

  if (ctEq(u, one) === 1n) return x1;
  if (ctEq(v, one) === 1n) return x2;
  return null;
}

export function generateBlindingPair(
  ctx: ValidatedRsaContext,
  deterministicSeed?: bigint
): RsaBlindingPair | null {
  let state = deterministicSeed ?? BigInt(Date.now()) ^ 0x55aa_1234_9988_7766n;
  const nextRand64 = (): bigint => {
    if (deterministicSeed === undefined && typeof globalThis.crypto?.getRandomValues === 'function') {
      const buf = new BigUint64Array(1);
      globalThis.crypto.getRandomValues(buf);
      return buf[0];
    }
    state = (state + 0x9e37_79b9_7f4a_7c15n) & 0xffff_ffff_ffff_ffffn;
    let z = state;
    z = ((z ^ (z >> 30n)) * 0xbf58_476d_1ce4_e5b9n) & 0xffff_ffff_ffff_ffffn;
    z = ((z ^ (z >> 27n)) * 0x94d0_49bb_1331_11ebn) & 0xffff_ffff_ffff_ffffn;
    return (z ^ (z >> 31n)) & 0xffff_ffff_ffff_ffffn;
  };

  for (let attempt = 0; attempt < 8; attempt++) {
    let r: Words2048 = new BigUint64Array(32);
    for (let i = 0; i < 32; i++) {
      r[i] = nextRand64();
    }
    r = modReduceWide(r, ctx.n);
    r[0] |= 3n;

    const rInv = modInverseOdd2048(r, ctx.n);
    if (rInv) {
      const rPowE = modPowPublic2048(ctx, r);
      return { r, rInv, rPowE };
    }
  }
  return null;
}

export function blindCiphertext(
  ctx: ValidatedRsaContext,
  c: Words2048,
  pair: RsaBlindingPair
): Words2048 {
  const cMont = ctx.ringN.toMont(c);
  const reMont = ctx.ringN.toMont(pair.rPowE);
  return ctx.ringN.fromMont(ctx.ringN.montMul(cMont, reMont));
}

export function unblindPlaintext(
  ctx: ValidatedRsaContext,
  mBlinded: Words2048,
  pair: RsaBlindingPair
): Words2048 {
  const mMont = ctx.ringN.toMont(mBlinded);
  const rInvMont = ctx.ringN.toMont(pair.rInv);
  return ctx.ringN.fromMont(ctx.ringN.montMul(mMont, rInvMont));
}
