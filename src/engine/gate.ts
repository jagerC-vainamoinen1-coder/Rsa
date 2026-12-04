/**
 * Kehä–parametri-kytkentä (Ring–Parameter Coupling Gate):
 * Validoi avainparametrit (n, e, d, p, q, dp, dq, q_inv), kehärajat (0 <= c < n)
 * ja Montgomery-vakiot ennen kriittistä CRT-laskentaa.
 */

import { MontgomeryRing } from './montgomery';
import {
  ctEq,
  ctIsZero,
  ctLt,
  hexToWords,
  modReduceWide,
  mulWide,
  oneWords,
  subN,
  Words1024,
  Words2048,
} from './words';

export interface RawHexParams {
  nHex: string;
  eHex: string;
  dHex: string;
  pHex: string;
  qHex: string;
  dpHex: string;
  dqHex: string;
  qInvHex: string;
  cHex: string;
}

export interface GateCheckItem {
  id: string;
  label: string;
  passed: boolean;
  detail: string;
}

export interface ValidatedRsaContext {
  n: Words2048;
  e: Words2048;
  d: Words2048;
  c: Words2048;
  p: Words1024;
  q: Words1024;
  dp: Words1024;
  dq: Words1024;
  qInv: Words1024;
  ringP: MontgomeryRing;
  ringQ: MontgomeryRing;
  ringN: MontgomeryRing;
}

export class GateValidationError extends Error {
  readonly checks: GateCheckItem[];

  constructor(message: string, checks: GateCheckItem[]) {
    super(message);
    this.name = 'GateValidationError';
    this.checks = checks;
  }
}

export function validateCiphertextBounds(c: Words2048, n: Words2048): boolean {
  return ctLt(c, n) === 1n;
}

export function validateAndCouple(raw: RawHexParams): {
  ctx: ValidatedRsaContext;
  checks: GateCheckItem[];
} {
  const n = hexToWords(raw.nHex, 32);
  const e = hexToWords(raw.eHex, 32);
  const d = hexToWords(raw.dHex, 32);
  const c = hexToWords(raw.cHex, 32);

  const p = hexToWords(raw.pHex, 16);
  const q = hexToWords(raw.qHex, 16);
  const dp = hexToWords(raw.dpHex, 16);
  const dq = hexToWords(raw.dqHex, 16);
  const qInv = hexToWords(raw.qInvHex, 16);

  const checks: GateCheckItem[] = [];

  // 1. Parittomuus ja erillisyys
  const pOdd = (p[0] & 1n) === 1n && ctIsZero(p) === 0n;
  const qOdd = (q[0] & 1n) === 1n && ctIsZero(q) === 0n;
  const pqDistinct = ctEq(p, q) === 0n;
  checks.push({
    id: 'prime_parity',
    label: 'Alikehien p ja q parittomuus sekä erillisyys (p != q)',
    passed: pOdd && qOdd && pqDistinct,
    detail:
      pOdd && qOdd && pqDistinct
        ? 'p ja q ovat parittomia 1024-bittisiä lukuja ja p != q'
        : 'Alikehät p tai q ovat parillisia, nollia tai identtisiä',
  });

  // 2. Pääkehän tulo p * q == n
  const pq = mulWide(p, q);
  const pqMatchesN = ctEq(pq, n) === 1n;
  const nMsbSet = ((n[31] >> 63n) & 1n) === 1n;
  checks.push({
    id: 'modulus_product',
    label: 'Pääkehän tulo-invariantti (p * q == n, 2048 bittiä)',
    passed: pqMatchesN,
    detail: `p * q == n: ${pqMatchesN}, ylin bitti (2048-bit): ${nMsbSet}`,
  });

  // 3. CRT-eksponentit
  const one16 = oneWords(16);
  const pMinus1 = subN(p, one16).out;
  const qMinus1 = subN(q, one16).out;
  const eModPm1 = modReduceWide(e, pMinus1);
  const eModQm1 = modReduceWide(e, qMinus1);
  const eDpRem = modReduceWide(mulWide(eModPm1, dp), pMinus1);
  const eDqRem = modReduceWide(mulWide(eModQm1, dq), qMinus1);
  const dpValid = ctEq(eDpRem, one16) === 1n;
  const dqValid = ctEq(eDqRem, one16) === 1n;
  checks.push({
    id: 'crt_exponents',
    label: 'CRT-eksponenttien eheys (e*dp ≡ 1 mod p-1, e*dq ≡ 1 mod q-1)',
    passed: dpValid && dqValid,
    detail: `dp kelvollinen: ${dpValid}, dq kelvollinen: ${dqValid}`,
  });

  // 4. Garnerin käänteisluku
  const qQinvRem = modReduceWide(mulWide(q, qInv), p);
  const qInvValid = ctEq(qQinvRem, one16) === 1n;
  checks.push({
    id: 'garner_qinv',
    label: 'Garnerin käänteisluku (q * q_inv ≡ 1 mod p)',
    passed: qInvValid,
    detail: qInvValid
      ? 'q * q_inv mod p == 1'
      : 'q_inv ei ole q:n modulaarinen käänteisluku kehässä Z/pZ',
  });

  // 5. Syötelohkon kehäraja 0 <= c < n
  const cInBounds = validateCiphertextBounds(c, n);
  checks.push({
    id: 'ciphertext_bounds',
    label: 'Syötelohkon kehäraja (0 <= c < n)',
    passed: cInBounds,
    detail: cInBounds
      ? 'Syöte c on tiukasti pääkehän Z/nZ sisällä'
      : 'Syöte c ylittää tai saavuttaa modulin n (c >= n)',
  });

  // 6. Montgomery-kehien alustus
  const ringP = MontgomeryRing.create(p);
  const ringQ = MontgomeryRing.create(q);
  const ringN = MontgomeryRing.create(n);
  const montOk =
    ringP !== null &&
    ringQ !== null &&
    ringN !== null &&
    ringP.verifyConstants() &&
    ringQ.verifyConstants() &&
    ringN.verifyConstants();
  checks.push({
    id: 'montgomery_constants',
    label: 'Montgomery-vakiot (R mod m, R^2 mod m, -m[0]^(-1) mod 2^64)',
    passed: montOk,
    detail: montOk
      ? 'Alikehät Z/pZ, Z/qZ ja pääkehä Z/nZ läpäisivät REDC-vakioverifioinnin'
      : 'Montgomery-vakioiden alustus tai käänteisparametri epäonnistui',
  });

  if (checks.some((item) => !item.passed)) {
    const failedLabels = checks
      .filter((i) => !i.passed)
      .map((i) => i.label)
      .join('; ');
    throw new GateValidationError(
      `Kehä–parametri-kytkentä hylkäsi syötteen: ${failedLabels}`,
      checks
    );
  }

  return {
    ctx: {
      n,
      e,
      d,
      c,
      p,
      q,
      dp,
      dq,
      qInv,
      ringP: ringP!,
      ringQ: ringQ!,
      ringN: ringN!,
    },
    checks,
  };
}
