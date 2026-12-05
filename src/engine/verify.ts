/**
 * Viiden murtumakohdan selainverifioija, 1 bitin virheinjektio, soak-suorituskykyajo
 * sekä suomenkielisen raportin ja JSON-viennin rakentaja.
 */

import {
  CrtExecutionTrace,
  FaultTarget,
  modPowPublic2048,
  rsaCrtDecryptWithTrace,
} from './crt';
import {
  GateCheckItem,
  GateValidationError,
  RawHexParams,
  ValidatedRsaContext,
  validateAndCouple,
  validateCiphertextBounds,
} from './gate';
import {
  MASK_64,
  addN,
  bytesBeToWords,
  ctEq,
  hexToWords,
  modReduceWide,
  mulWide,
  oneWords,
  subModCtTraced,
  subN,
  wordsToBytesBe,
  wordsToHex,
} from './words';

export interface CheckDetail {
  name: string;
  passed: boolean;
  observation: string;
}

export interface BreakpointResult {
  id: number;
  title: string;
  passed: boolean;
  checks: CheckDetail[];
  durationUs: number;
}

export interface SoakMetrics {
  mode: 'full_crt' | 'sub_mod_p_ct';
  iterations: number;
  totalMs: number;
  meanUs: number;
  medianUs: number;
  p95Us: number;
  minUs: number;
  maxUs: number;
  anomalies: number;
  samplesUs: number[];
}

export interface WelchTimingMetrics {
  samplesPerClass: number;
  meanVacuumUs: number;
  meanNormalUs: number;
  tStatistic: number;
  constantTimeOk: boolean;
}

export interface VerificationReport {
  timestampIso: string;
  profileTitle: string;
  blindingEnabled: boolean;
  groupsRun: number[];
  gateChecks: GateCheckItem[];
  breakpoints: BreakpointResult[];
  soak: SoakMetrics;
  welch: WelchTimingMetrics;
  totalTests: number;
  passedTests: number;
  failedTests: number;
  totalDurationMs: number;
  cleanTrace: CrtExecutionTrace;
  activeTrace: CrtExecutionTrace;
  montgomerySummary: {
    n0InvP: string;
    n0InvQ: string;
    n0InvN: string;
    rModPHex: string;
    r2ModPHex: string;
    rModQHex: string;
    r2ModQHex: string;
  };
}

export interface RunConfig {
  profileTitle: string;
  groups: number[];
  iterations: number;
  soakMode: 'full_crt' | 'sub_mod_p_ct';
  faultTarget: FaultTarget;
  faultBit: number;
  enableBlinding: boolean;
}

export async function runVerification(
  raw: RawHexParams,
  expectedMHex: string | null,
  cfg: RunConfig,
  onProgress?: (done: number, total: number) => void
): Promise<VerificationReport> {
  const totalStart = performance.now();
  const { ctx, checks: gateChecks } = validateAndCouple(raw);

  const breakpoints: BreakpointResult[] = [];
  for (const g of cfg.groups) {
    if (g === 1) breakpoints.push(runBreakpoint1(ctx, raw, gateChecks));
    else if (g === 2) breakpoints.push(runBreakpoint2(ctx));
    else if (g === 3) breakpoints.push(runBreakpoint3(ctx));
    else if (g === 4) breakpoints.push(runBreakpoint4(ctx));
    else if (g === 5)
      breakpoints.push(
        runBreakpoint5(ctx, expectedMHex, cfg.faultTarget, cfg.faultBit, cfg.enableBlinding)
      );
  }

  const cleanTrace = rsaCrtDecryptWithTrace(
    ctx,
    ctx.c,
    'none',
    0,
    cfg.enableBlinding,
    0x55aa_0001_cafe_baben
  );
  const activeTrace =
    cfg.faultTarget === 'none'
      ? cleanTrace
      : rsaCrtDecryptWithTrace(
          ctx,
          ctx.c,
          cfg.faultTarget,
          cfg.faultBit,
          cfg.enableBlinding,
          0x55aa_0001_cafe_baben
        );

  const soak = await runSoakAsync(
    ctx,
    cleanTrace,
    cfg.iterations,
    cfg.soakMode,
    cfg.enableBlinding,
    onProgress
  );
  const welch = runWelchTimingTest(ctx, 800);

  let totalTests = 0;
  let passedTests = 0;
  for (const bp of breakpoints) {
    for (const c of bp.checks) {
      totalTests++;
      if (c.passed) passedTests++;
    }
  }

  return {
    timestampIso: new Date().toISOString(),
    profileTitle: cfg.profileTitle,
    blindingEnabled: cfg.enableBlinding,
    groupsRun: [...cfg.groups],
    gateChecks,
    breakpoints,
    soak,
    welch,
    totalTests,
    passedTests,
    failedTests: totalTests - passedTests,
    totalDurationMs: performance.now() - totalStart,
    cleanTrace,
    activeTrace,
    montgomerySummary: {
      n0InvP: '0x' + ctx.ringP.n0Inv.toString(16).padStart(16, '0'),
      n0InvQ: '0x' + ctx.ringQ.n0Inv.toString(16).padStart(16, '0'),
      n0InvN: '0x' + ctx.ringN.n0Inv.toString(16).padStart(16, '0'),
      rModPHex: wordsToHex(ctx.ringP.rModM),
      r2ModPHex: wordsToHex(ctx.ringP.r2ModM),
      rModQHex: wordsToHex(ctx.ringQ.rModM),
      r2ModQHex: wordsToHex(ctx.ringQ.r2ModM),
    },
  };
}

function runBreakpoint1(
  ctx: ValidatedRsaContext,
  raw: RawHexParams,
  gateChecks: GateCheckItem[]
): BreakpointResult {
  const t0 = performance.now();
  const checks: CheckDetail[] = gateChecks.map((g) => ({
    name: g.label,
    passed: g.passed,
    observation: g.detail,
  }));

  const nOutOfBounds = !validateCiphertextBounds(ctx.n, ctx.n);
  checks.push({
    name: 'Ylärajan c = n torjunta (0 <= c < n)',
    passed: nOutOfBounds,
    observation: nOutOfBounds
      ? 'Syöte c = n torjuttiin oikein kehärajatarkistuksessa'
      : 'Virhe: syötettä c = n ei torjuttu',
  });

  const qInvCorrupted = hexToWords(raw.qInvHex, 16);
  qInvCorrupted[0] ^= 1n;
  let rejectedBadQinv = false;
  try {
    validateAndCouple({ ...raw, qInvHex: wordsToHex(qInvCorrupted) });
  } catch (err) {
    if (err instanceof GateValidationError) {
      rejectedBadQinv = true;
    }
  }
  checks.push({
    name: 'Virheellisen q_inv-parametrin hylkäys kytkentäportissa',
    passed: rejectedBadQinv,
    observation: rejectedBadQinv
      ? 'Turmeltunut q_inv havaittiin ja estettiin ennen laskentaa'
      : 'Virhe: turmeltunut q_inv läpäisi portin',
  });

  return {
    id: 1,
    title: 'Kehä–parametri-kytkentä (dp, dq, q_inv, rajat)',
    passed: checks.every((c) => c.passed),
    checks,
    durationUs: (performance.now() - t0) * 1000,
  };
}

function runBreakpoint2(ctx: ValidatedRsaContext): BreakpointResult {
  const t0 = performance.now();
  const checks: CheckDetail[] = [];

  const zero = new BigUint64Array(16);
  const one = oneWords(16);
  const two = new BigUint64Array(16);
  two[0] = 2n;
  const pMinus1 = subN(ctx.p, one).out;
  const pMinus2 = subN(pMinus1, one).out;

  const vac = subModCtTraced(one, pMinus1, ctx.p);
  const vacOk = vac.borrow === 1n && vac.mask === MASK_64 && ctEq(vac.out, two) === 1n;
  checks.push({
    name: 'Tyhjiöpolku m1 = 1 < m2 = p-1 (borrow = 1 -> +p)',
    passed: vacOk,
    observation: `borrow=${vac.borrow}, mask=0x${vac.mask.toString(16).padStart(16, '0')}, tulos==2: ${ctEq(vac.out, two) === 1n}`,
  });

  const pos = subModCtTraced(pMinus1, one, ctx.p);
  const posOk = pos.borrow === 0n && pos.mask === 0n && ctEq(pos.out, pMinus2) === 1n;
  checks.push({
    name: 'Ei-negatiivinen polku m1 = p-1 >= m2 = 1 (borrow = 0)',
    passed: posOk,
    observation: `borrow=${pos.borrow}, mask=0x${pos.mask.toString(16).padStart(16, '0')}, tulos==p-2: ${ctEq(pos.out, pMinus2) === 1n}`,
  });

  const z = subModCtTraced(zero, zero, ctx.p);
  const zeroOk = z.borrow === 0n && z.mask === 0n && ctEq(z.out, zero) === 1n;
  checks.push({
    name: 'Identtinen rajasyöte m1 = m2 = 0',
    passed: zeroOk,
    observation: `borrow=${z.borrow}, mask=0x${z.mask.toString(16).padStart(16, '0')}`,
  });

  return {
    id: 2,
    title: 'Negatiivinen erotus ("tyhjiö") ja vakioaikainen +p-täyttö',
    passed: checks.every((c) => c.passed),
    checks,
    durationUs: (performance.now() - t0) * 1000,
  };
}

function runBreakpoint3(ctx: ValidatedRsaContext): BreakpointResult {
  const t0 = performance.now();
  const checks: CheckDetail[] = [];

  const constantsOk =
    ctx.ringP.verifyConstants() && ctx.ringQ.verifyConstants() && ctx.ringN.verifyConstants();
  checks.push({
    name: 'Montgomery-vakioiden ja n0_inv-eheys (Z/pZ, Z/qZ, Z/nZ)',
    passed: constantsOk,
    observation: `n0_inv(p)=0x${ctx.ringP.n0Inv.toString(16).padStart(16, '0')}, n0_inv(q)=0x${ctx.ringQ.n0Inv.toString(16).padStart(16, '0')}`,
  });

  const a = new BigUint64Array(16);
  const b = new BigUint64Array(16);
  a[0] = 0xdead_beef_cafe_baben;
  a[7] = 0x1122_3344_5566_7788n;
  b[0] = 0x0123_4567_89ab_cdefn;
  b[5] = 0x9988_7766_5544_3322n;
  const aRed = modReduceWide(a, ctx.p);
  const bRed = modReduceWide(b, ctx.p);
  const montProd = ctx.ringP.fromMont(
    ctx.ringP.montMul(ctx.ringP.toMont(aRed), ctx.ringP.toMont(bRed))
  );
  const refProd = modReduceWide(mulWide(aRed, bRed), ctx.p);
  const mulOk = ctEq(montProd, refProd) === 1n;
  checks.push({
    name: 'CIOS REDC -kertolaskuekvivalenssi (a * b mod p)',
    passed: mulOk,
    observation: `Montgomery-tulo == referenssitulo: ${mulOk}`,
  });

  const seven = new BigUint64Array(16);
  seven[0] = 7n;
  const one = oneWords(16);
  const pMinus1 = subN(ctx.p, one).out;
  const fermat = ctx.ringP.montPowLadder(seven, pMinus1);
  const fermatOk = ctEq(fermat, one) === 1n;
  checks.push({
    name: 'Vakioaikainen Montgomery Ladder: 7^(p-1) mod p == 1',
    passed: fermatOk,
    observation: `Tulos[0]=0x${fermat[0].toString(16).padStart(16, '0')}, ok=${fermatOk}`,
  });

  return {
    id: 3,
    title: 'Montgomery-redusointi, R-vakio ja Montgomery Ladder',
    passed: checks.every((c) => c.passed),
    checks,
    durationUs: (performance.now() - t0) * 1000,
  };
}

function runBreakpoint4(ctx: ValidatedRsaContext): BreakpointResult {
  const t0 = performance.now();
  const checks: CheckDetail[] = [];

  const pBytes = wordsToBytesBe(ctx.p);
  const pFromBytes = bytesBeToWords(pBytes, 16);
  const pHex = wordsToHex(ctx.p);
  const pFromHex = hexToWords(pHex, 16);
  const rt1024Ok = ctEq(ctx.p, pFromBytes) === 1n && ctEq(ctx.p, pFromHex) === 1n;
  checks.push({
    name: '1024-bit (128B) BE-puskuri <-> [u64; 16] round-trip',
    passed: rt1024Ok,
    observation: `BE[127]=0x${pBytes[127].toString(16).padStart(2, '0')} == sana[0] LSB 0x${Number(ctx.p[0] & 0xffn).toString(16).padStart(2, '0')}`,
  });

  const nBytes = wordsToBytesBe(ctx.n);
  const nFromBytes = bytesBeToWords(nBytes, 32);
  const nHex = wordsToHex(ctx.n);
  const nFromHex = hexToWords(nHex, 32);
  const rt2048Ok = ctEq(ctx.n, nFromBytes) === 1n && ctEq(ctx.n, nFromHex) === 1n;
  checks.push({
    name: '2048-bit (256B) BE-puskuri <-> [u64; 32] round-trip',
    passed: rt2048Ok,
    observation: `nBytes.length=${nBytes.length}, round-trip ok=${rt2048Ok}`,
  });

  const allMax = new BigUint64Array(32).fill(MASK_64);
  allMax[31] = 0n;
  const one = oneWords(32);
  const { out: carried, carry: carryOut } = addN(allMax, one);
  const { out: borrowed, borrow: borrowOut } = subN(carried, one);
  const carryOk =
    carryOut === 0n &&
    carried[31] === 1n &&
    carried[0] === 0n &&
    borrowOut === 0n &&
    ctEq(borrowed, allMax) === 1n;
  checks.push({
    name: 'Täysi 31-sanan kanto- ja lainaketju (overflowing_add/sub)',
    passed: carryOk,
    observation: `carry_out=${carryOut}, borrow_out=${borrowOut}, ketju palautui identtiseksi=${carryOk}`,
  });

  return {
    id: 4,
    title: 'u64-sanaketjut, kantobitit ja endianness-muunnos',
    passed: checks.every((c) => c.passed),
    checks,
    durationUs: (performance.now() - t0) * 1000,
  };
}

function runBreakpoint5(
  ctx: ValidatedRsaContext,
  expectedMHex: string | null,
  faultTarget: FaultTarget,
  faultBit: number,
  enableBlinding: boolean
): BreakpointResult {
  const t0 = performance.now();
  const checks: CheckDetail[] = [];

  const clean = rsaCrtDecryptWithTrace(
    ctx,
    ctx.c,
    'none',
    0,
    enableBlinding,
    0x55aa_0001_cafe_baben
  );
  const expectedOk =
    expectedMHex === null ? true : ctEq(clean.m, hexToWords(expectedMHex, 32)) === 1n;
  checks.push({
    name: enableBlinding
      ? 'Sokaistu CRT-purku (c*r^e mod n) ja takaisinvarmistus'
      : 'Puhdas CRT-purku ja takaisinvarmistus (m^e mod n == c)',
    passed: clean.forwardOk && expectedOk,
    observation: `forward_ok=${clean.forwardOk}, blinding=${clean.blindingEnabled}, borrow=${clean.borrow}, mask=0x${clean.mask.toString(16).padStart(16, '0')}, odotettu m=${expectedOk}`,
  });

  const zero32 = new BigUint64Array(32);
  const one32 = oneWords(32);
  const pExt = new BigUint64Array(32);
  pExt.set(ctx.p, 0);
  const qExt = new BigUint64Array(32);
  qExt.set(ctx.q, 0);

  const boundaryCases: Array<[string, BigUint64Array]> = [
    ['0', zero32],
    ['1', one32],
    ['p - 1', subN(pExt, one32).out],
    ['q - 1', subN(qExt, one32).out],
    ['n - 1', subN(ctx.n, one32).out],
  ];

  for (const [label, mBound] of boundaryCases) {
    const cBound = modPowPublic2048(ctx, mBound);
    const tr = rsaCrtDecryptWithTrace(ctx, cBound, 'none', 0);
    const ok = tr.forwardOk && ctEq(tr.m, mBound) === 1n;
    checks.push({
      name: `Rajasyöte m = ${label} (CRT + takaisinvarmistus)`,
      passed: ok,
      observation: ok
        ? `m = ${label} läpäisi purun ja m^e mod n -varmistuksen`
        : `Rajasyöte m = ${label} epäonnistui`,
    });
  }

  const activeTarget: FaultTarget = faultTarget === 'none' ? 'm1' : faultTarget;
  const faulted = rsaCrtDecryptWithTrace(ctx, ctx.c, activeTarget, faultBit);
  const detected = !faulted.forwardOk;
  checks.push({
    name: `1 bitin virheinjektio (haara ${activeTarget}, bitti ${faultBit}) havaittu`,
    passed: detected,
    observation: detected
      ? 'Takaisinvarmistus m^e mod n != c havaitsi 1 bitin vian luotettavasti'
      : 'Kriittinen virhe: injektoitu 1 bitin vika jäi huomaamatta',
  });

  return {
    id: 5,
    title: 'CRT-yhdistäminen, takaisinvarmistus (m^e mod n) ja 1 bitin virheinjektio',
    passed: checks.every((c) => c.passed),
    checks,
    durationUs: (performance.now() - t0) * 1000,
  };
}

async function runSoakAsync(
  ctx: ValidatedRsaContext,
  cleanTrace: CrtExecutionTrace,
  iterations: number,
  mode: 'full_crt' | 'sub_mod_p_ct',
  enableBlinding: boolean,
  onProgress?: (done: number, total: number) => void
): Promise<SoakMetrics> {
  const iters = Math.max(1, iterations);
  const samplesUs: number[] = [];
  let anomalies = 0;
  const startAll = performance.now();

  if (mode === 'sub_mod_p_ct') {
    const chunk = 500;
    for (let i = 0; i < iters; i++) {
      const t0 = performance.now();
      const res = subModCtTraced(cleanTrace.m1Clean, cleanTrace.m2Clean, ctx.p);
      const dt = (performance.now() - t0) * 1000;
      samplesUs.push(dt);
      if (res.borrow > 1n) anomalies++;
      if ((i + 1) % chunk === 0 && i + 1 < iters) {
        onProgress?.(i + 1, iters);
        await new Promise((r) => setTimeout(r, 0));
      }
    }
  } else {
    for (let i = 0; i < iters; i++) {
      const t0 = performance.now();
      const tr = rsaCrtDecryptWithTrace(
        ctx,
        ctx.c,
        'none',
        0,
        enableBlinding,
        0x9e37_79b9_0000_0001n + BigInt(i)
      );
      const dt = (performance.now() - t0) * 1000;
      samplesUs.push(dt);
      if (!tr.forwardOk) anomalies++;
      if (i + 1 < iters) {
        onProgress?.(i + 1, iters);
        await new Promise((r) => setTimeout(r, 0));
      }
    }
  }

  onProgress?.(iters, iters);
  const totalMs = performance.now() - startAll;

  const sorted = [...samplesUs].sort((a, b) => a - b);
  const sum = sorted.reduce((acc, x) => acc + x, 0);
  const meanUs = sum / sorted.length;
  const medianUs =
    sorted.length % 2 === 1
      ? sorted[Math.floor(sorted.length / 2)]
      : (sorted[sorted.length / 2 - 1] + sorted[sorted.length / 2]) / 2;
  const p95Idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil(sorted.length * 0.95) - 1));

  return {
    mode,
    iterations: iters,
    totalMs,
    meanUs,
    medianUs,
    p95Us: sorted[p95Idx] ?? 0,
    minUs: sorted[0] ?? 0,
    maxUs: sorted[sorted.length - 1] ?? 0,
    anomalies,
    samplesUs,
  };
}

function runWelchTimingTest(
  ctx: ValidatedRsaContext,
  samplesPerClass: number
): WelchTimingMetrics {
  const one = oneWords(16);
  const pMinus1 = subN(ctx.p, one).out;
  const vacTimes: number[] = [];
  const normTimes: number[] = [];

  for (let i = 0; i < samplesPerClass; i++) {
    if (i % 2 === 0) {
      const t0 = performance.now();
      subModCtTraced(one, pMinus1, ctx.p);
      vacTimes.push((performance.now() - t0) * 1000);

      const t1 = performance.now();
      subModCtTraced(pMinus1, one, ctx.p);
      normTimes.push((performance.now() - t1) * 1000);
    } else {
      const t1 = performance.now();
      subModCtTraced(pMinus1, one, ctx.p);
      normTimes.push((performance.now() - t1) * 1000);

      const t0 = performance.now();
      subModCtTraced(one, pMinus1, ctx.p);
      vacTimes.push((performance.now() - t0) * 1000);
    }
  }

  const calcStats = (arr: number[]) => {
    const n = arr.length;
    const mean = arr.reduce((a, b) => a + b, 0) / n;
    const variance =
      arr.reduce((a, b) => a + (b - mean) * (b - mean), 0) / Math.max(1, n - 1);
    return { mean, variance };
  };

  const v = calcStats(vacTimes);
  const norm = calcStats(normTimes);
  const denom = Math.sqrt(v.variance / samplesPerClass + norm.variance / samplesPerClass);
  const tStatistic = denom > 1e-12 ? (v.mean - norm.mean) / denom : 0;

  return {
    samplesPerClass,
    meanVacuumUs: v.mean,
    meanNormalUs: norm.mean,
    tStatistic,
    constantTimeOk: Math.abs(tStatistic) < 4.5,
  };
}

export function reportToFinnishMarkdown(report: VerificationReport): string {
  const lines: string[] = [];
  lines.push('# RSA-2048 Fixed-Path & Verification Engine — Testiraportti');
  lines.push('');
  lines.push(`- **Aikaleima**: ${report.timestampIso}`);
  lines.push(`- **Profiili**: ${report.profileTitle}`);
  lines.push(`- **RSA-sokaistus**: ${report.blindingEnabled ? 'Päällä (c*r^e mod n)' : 'Pois'}`);
  lines.push(`- **Ajetut testiryhmät**: ${report.groupsRun.join(', ')}`);
  lines.push(
    `- **Läpäistyt testit**: ${report.passedTests} / ${report.totalTests} (Hylätyt: ${report.failedTests})`
  );
  lines.push(`- **Kokonaiskesto**: ${report.totalDurationMs.toFixed(2)} ms`);
  lines.push('');
  lines.push('## Kehä–parametri-kytkentäportti');
  for (const g of report.gateChecks) {
    lines.push(`- [${g.passed ? 'LÄPÄISTY' : 'VIRHE'}] **${g.label}**: ${g.detail}`);
  }
  lines.push('');
  lines.push('## Murtumakohtakohtainen erittely (1–5)');
  for (const bp of report.breakpoints) {
    lines.push(
      `### ${bp.id}. ${bp.title} — ${bp.passed ? 'LÄPÄISTY' : 'HYLÄTTY'} (${bp.durationUs.toFixed(1)} µs)`
    );
    for (const chk of bp.checks) {
      lines.push(`- ${chk.passed ? 'OK' : 'VIRHE'} · **${chk.name}**: ${chk.observation}`);
    }
    lines.push('');
  }
  lines.push('## Suorituskyky- ja toistomittarit (Soak)');
  lines.push(`- **Tila**: ${report.soak.mode}`);
  lines.push(`- **Iteraatiot**: ${report.soak.iterations}`);
  lines.push(`- **Kokonaisaika**: ${report.soak.totalMs.toFixed(2)} ms`);
  lines.push(`- **Keskiarvo**: ${report.soak.meanUs.toFixed(2)} µs`);
  lines.push(`- **Mediaani**: ${report.soak.medianUs.toFixed(2)} µs`);
  lines.push(`- **P95**: ${report.soak.p95Us.toFixed(2)} µs`);
  lines.push(`- **Min / Max**: ${report.soak.minUs.toFixed(2)} µs / ${report.soak.maxUs.toFixed(2)} µs`);
  lines.push(`- **Kehäpoikkeamat**: ${report.soak.anomalies}`);
  lines.push('');
  lines.push('## Vakioaikaisuuden Welch t -testi (sub_mod_p_ct)');
  lines.push(`- **Näytteet/luokka**: ${report.welch.samplesPerClass}`);
  lines.push(`- **Keskiarvo (tyhjiöpolku m1 < m2)**: ${report.welch.meanVacuumUs.toFixed(3)} µs`);
  lines.push(`- **Keskiarvo (normaalipolku m1 >= m2)**: ${report.welch.meanNormalUs.toFixed(3)} µs`);
  lines.push(`- **Welch t-arvo**: ${report.welch.tStatistic.toFixed(3)} (raja |t| < 4.5)`);
  lines.push(`- **Tila**: ${report.welch.constantTimeOk ? 'VAKIOAIKAINEN' : 'POIKKEAMA'}`);
  return lines.join('\n');
}

export function reportToExportJson(report: VerificationReport): string {
  const payload = {
    timestampIso: report.timestampIso,
    profile: report.profileTitle,
    blindingEnabled: report.blindingEnabled,
    groupsRun: report.groupsRun,
    totalTests: report.totalTests,
    passedTests: report.passedTests,
    failedTests: report.failedTests,
    totalDurationMs: Number(report.totalDurationMs.toFixed(3)),
    gateChecks: report.gateChecks,
    breakpoints: report.breakpoints,
    soak: {
      mode: report.soak.mode,
      iterations: report.soak.iterations,
      totalMs: Number(report.soak.totalMs.toFixed(3)),
      meanUs: Number(report.soak.meanUs.toFixed(3)),
      medianUs: Number(report.soak.medianUs.toFixed(3)),
      p95Us: Number(report.soak.p95Us.toFixed(3)),
      minUs: Number(report.soak.minUs.toFixed(3)),
      maxUs: Number(report.soak.maxUs.toFixed(3)),
      anomalies: report.soak.anomalies,
    },
    welchTiming: {
      samplesPerClass: report.welch.samplesPerClass,
      meanVacuumUs: Number(report.welch.meanVacuumUs.toFixed(3)),
      meanNormalUs: Number(report.welch.meanNormalUs.toFixed(3)),
      tStatistic: Number(report.welch.tStatistic.toFixed(4)),
      constantTimeOk: report.welch.constantTimeOk,
    },
    montgomerySummary: report.montgomerySummary,
    crtTraceSummary: {
      blindingEnabled: report.activeTrace.blindingEnabled,
      borrow: Number(report.activeTrace.borrow),
      maskHex: '0x' + report.activeTrace.mask.toString(16).padStart(16, '0'),
      faultTarget: report.activeTrace.faultTarget,
      faultBit: report.activeTrace.faultBit,
      forwardOk: report.activeTrace.forwardOk,
      mRecoveredHex: wordsToHex(report.activeTrace.m),
    },
  };
  return JSON.stringify(payload, null, 2);
}
