/**
 * Garnerin CRT-yhdistäminen, 1 bitin virheinjektio sekä takaisinvarmistus (m^e mod n == c).
 */

import { blindCiphertext, generateBlindingPair, unblindPlaintext } from './blinding';
import { ValidatedRsaContext, validateCiphertextBounds } from './gate';
import {
  Words1024,
  Words2048,
  addN,
  cloneWords,
  ctEq,
  getBit,
  modReduceWide,
  mulWide,
  oneWords,
  subModCtTraced,
} from './words';

export type FaultTarget = 'none' | 'm1' | 'm2';

export interface CrtExecutionTrace {
  cModP: Words1024;
  cModQ: Words1024;
  m1Clean: Words1024;
  m2Clean: Words1024;
  m1Effective: Words1024;
  m2Effective: Words1024;
  faultTarget: FaultTarget;
  faultBit: number;
  diffRaw: Words1024;
  borrow: bigint;
  mask: bigint;
  diffFilled: Words1024;
  h: Words1024;
  m: Words2048;
  forwardCheckC: Words2048;
  forwardOk: boolean;
  blindingEnabled: boolean;
  blindedC: Words2048 | null;
}

export function flipBit1024(words: Words1024, bitIdx: number): Words1024 {
  if (bitIdx < 0 || bitIdx >= 1024) {
    throw new Error(`Virheinjektion bitti-indeksi ${bitIdx} ylittää sallitun välin 0..1023`);
  }
  const out = cloneWords(words);
  const w = bitIdx >>> 6;
  const b = BigInt(bitIdx & 63);
  out[w] ^= 1n << b;
  return out;
}

export function modPowPublic2048(ctx: ValidatedRsaContext, base: Words2048): Words2048 {
  let topBit = -1;
  for (let bitIdx = 2047; bitIdx >= 0; bitIdx--) {
    if (getBit(ctx.e, bitIdx) === 1n) {
      topBit = bitIdx;
      break;
    }
  }
  if (topBit < 0) {
    return oneWords(32);
  }

  const baseMont = ctx.ringN.toMont(base);
  let acc: BigUint64Array = new BigUint64Array(ctx.ringN.rModM);

  for (let bitIdx = topBit; bitIdx >= 0; bitIdx--) {
    acc = ctx.ringN.montMul(acc, acc);
    if (getBit(ctx.e, bitIdx) === 1n) {
      acc = ctx.ringN.montMul(acc, baseMont);
    }
  }

  return ctx.ringN.fromMont(acc);
}

export function rsaCrtDecryptWithTrace(
  ctx: ValidatedRsaContext,
  c: Words2048,
  faultTarget: FaultTarget,
  faultBit: number,
  enableBlinding = false,
  blindingSeed?: bigint
): CrtExecutionTrace {
  if (!validateCiphertextBounds(c, ctx.n)) {
    throw new Error('Syötelohko c on pääkehän Z/nZ ulkopuolella (c >= n)');
  }

  const blindingPair = enableBlinding ? generateBlindingPair(ctx, blindingSeed) : null;
  if (enableBlinding && !blindingPair) {
    throw new Error('RSA-sokaistusparin generointi epäonnistui');
  }

  const blindedC = blindingPair ? blindCiphertext(ctx, c, blindingPair) : null;
  const effectiveC = blindedC ?? c;

  // 1. Redusointi alikehiin Z/pZ ja Z/qZ
  const cModP = modReduceWide(effectiveC, ctx.p);
  const cModQ = modReduceWide(effectiveC, ctx.q);

  // 2. Vakioaikainen Montgomery Ladder CRT-haaroissa
  const m1Clean = ctx.ringP.montPowLadder(cModP, ctx.dp);
  const m2Clean = ctx.ringQ.montPowLadder(cModQ, ctx.dq);

  // 3. Mahdollinen 1 bitin virheinjektio
  let m1Effective = m1Clean;
  let m2Effective = m2Clean;
  if (faultTarget === 'm1') {
    m1Effective = flipBit1024(m1Clean, faultBit);
  } else if (faultTarget === 'm2') {
    m2Effective = flipBit1024(m2Clean, faultBit);
  }

  // 4. Vakioaikainen "tyhjiön" täyttö kehässä Z/pZ
  const m2ModP = modReduceWide(m2Effective, ctx.p);
  const { out: diffFilled, diffRaw, borrow, mask } = subModCtTraced(
    m1Effective,
    m2ModP,
    ctx.p
  );

  // 5. h = (q_inv * diff_filled) mod p Montgomery-avaruudessa
  const qInvMont = ctx.ringP.toMont(ctx.qInv);
  const diffMont = ctx.ringP.toMont(diffFilled);
  const h = ctx.ringP.fromMont(ctx.ringP.montMul(qInvMont, diffMont));

  // 6. Garnerin yhdistäminen pääkehään Z/nZ: m' = m2 + h * q
  const hq = mulWide(h, ctx.q);
  const m2Ext = new BigUint64Array(32);
  m2Ext.set(m2Effective, 0);
  const { out: mRaw } = addN(m2Ext, hq);

  // 7. Sokaistuksen poisto: m = (m' * r^(-1)) mod n
  const m = blindingPair ? unblindPlaintext(ctx, mRaw, blindingPair) : mRaw;

  // 8. Takaisinvarmistus: m^e mod n == c
  const forwardCheckC = modPowPublic2048(ctx, m);
  const forwardOk = ctEq(forwardCheckC, c) === 1n;

  return {
    cModP,
    cModQ,
    m1Clean,
    m2Clean,
    m1Effective,
    m2Effective,
    faultTarget,
    faultBit,
    diffRaw,
    borrow,
    mask,
    diffFilled,
    h,
    m,
    forwardCheckC,
    forwardOk,
    blindingEnabled: enableBlinding,
    blindedC,
  };
}
