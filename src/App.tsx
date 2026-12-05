import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ChevronDown,
  ChevronRight,
  Download,
  Play,
  RotateCcw,
} from 'lucide-react';
import { FaultTarget } from './engine/crt';
import {
  GateCheckItem,
  GateValidationError,
  RawHexParams,
  ValidatedRsaContext,
  validateAndCouple,
} from './engine/gate';
import { ProfileId, TEST_PROFILES } from './engine/vectors';
import {
  VerificationReport,
  reportToExportJson,
  reportToFinnishMarkdown,
  runVerification,
} from './engine/verify';
import { RustCrateViewer } from './components/RustCrateViewer';
import { NativeBinaryPanel } from './components/NativeBinaryPanel';
import { PipelineMechanics } from './components/PipelineMechanics';
import { SoakLatencyChart } from './components/SoakLatencyChart';
import { WordChainInspector } from './components/WordChainInspector';

export default function App() {
  const [profileId, setProfileId] = useState<ProfileId>('vacuum');
  const [rawParams, setRawParams] = useState<RawHexParams>(TEST_PROFILES[0].params);
  const [expectedMHex, setExpectedMHex] = useState<string | null>(
    TEST_PROFILES[0].expectedMHex
  );
  const [selectedGroups, setSelectedGroups] = useState<number[]>([1, 2, 3, 4, 5]);
  const [soakMode, setSoakMode] = useState<'full_crt' | 'sub_mod_p_ct'>('full_crt');
  const [iterations, setIterations] = useState<number>(3);
  const [faultTarget, setFaultTarget] = useState<FaultTarget>('m1');
  const [faultBit, setFaultBit] = useState<number>(0);
  const [enableBlinding, setEnableBlinding] = useState<boolean>(true);

  const [showCustomHex, setShowCustomHex] = useState<boolean>(false);
  const [expandedBreakpoints, setExpandedBreakpoints] = useState<Record<number, boolean>>({
    1: true,
    2: true,
    3: true,
    4: true,
    5: true,
  });
  const [reportTab, setReportTab] = useState<'structured' | 'markdown' | 'json'>('structured');

  const [running, setRunning] = useState<boolean>(false);
  const [progress, setProgress] = useState<{ done: number; total: number } | null>(null);
  const [runError, setRunError] = useState<string | null>(null);
  const [report, setReport] = useState<VerificationReport | null>(null);

  // Live vahvistusportin tarkistus aina parametrien muuttuessa
  const liveGate = useMemo<{
    ok: boolean;
    ctx: ValidatedRsaContext | null;
    checks: GateCheckItem[];
    error: string | null;
  }>(() => {
    try {
      const { ctx, checks } = validateAndCouple(rawParams);
      return { ok: true, ctx, checks, error: null };
    } catch (err) {
      if (err instanceof GateValidationError) {
        return { ok: false, ctx: null, checks: err.checks, error: err.message };
      }
      return {
        ok: false,
        ctx: null,
        checks: [],
        error: err instanceof Error ? err.message : 'Tuntematon koodekkivirhe',
      };
    }
  }, [rawParams]);

  const handleSelectProfile = (id: ProfileId) => {
    setProfileId(id);
    if (id === 'custom') {
      setShowCustomHex(true);
      setExpectedMHex(null);
      return;
    }
    const found = TEST_PROFILES.find((p) => p.id === id);
    if (found) {
      setRawParams({ ...found.params });
      setExpectedMHex(found.expectedMHex);
    }
  };

  const handleParamChange = (field: keyof RawHexParams, value: string) => {
    setProfileId('custom');
    setExpectedMHex(null);
    setRawParams((prev) => ({ ...prev, [field]: value }));
  };

  const handleToggleGroup = (groupId: number) => {
    setSelectedGroups((prev) => {
      if (prev.includes(groupId)) {
        if (prev.length === 1) return prev;
        return prev.filter((g) => g !== groupId);
      }
      return [...prev, groupId].sort((a, b) => a - b);
    });
  };

  const handleInjectGateMismatch = (kind: 'bad_c' | 'bad_qinv') => {
    setProfileId('custom');
    setShowCustomHex(true);
    setExpectedMHex(null);
    if (kind === 'bad_c') {
      setRawParams((prev) => ({ ...prev, cHex: prev.nHex }));
    } else {
      setRawParams((prev) => {
        const lastChar = prev.qInvHex.slice(-1).toLowerCase();
        const flipped = lastChar === '0' ? '1' : '0';
        return { ...prev, qInvHex: prev.qInvHex.slice(0, -1) + flipped };
      });
    }
  };

  const executeVerification = useCallback(async () => {
    setRunning(true);
    setRunError(null);
    setProgress({ done: 0, total: iterations });

    const profileTitle =
      profileId === 'custom'
        ? 'Oma HEX-syöte'
        : TEST_PROFILES.find((p) => p.id === profileId)?.title ?? 'RSA-2048-profiili';

    try {
      const result = await runVerification(
        rawParams,
        expectedMHex,
        {
          profileTitle,
          groups: selectedGroups,
          iterations,
          soakMode,
          faultTarget,
          faultBit,
          enableBlinding,
        },
        (done, total) => setProgress({ done, total })
      );
      setReport(result);
    } catch (err) {
      setRunError(err instanceof Error ? err.message : 'Verifiointiajo epäonnistui');
    } finally {
      setRunning(false);
      setProgress(null);
    }
  }, [
    rawParams,
    expectedMHex,
    profileId,
    selectedGroups,
    iterations,
    soakMode,
    faultTarget,
    faultBit,
    enableBlinding,
  ]);

  // Suoritetaan alkuverifiointi heti sivun avautuessa
  useEffect(() => {
    void executeVerification();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleDownloadJson = () => {
    if (!report) return;
    const blob = new Blob([reportToExportJson(report)], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `rsa2048_raportti_${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleDownloadMarkdown = () => {
    if (!report) return;
    const blob = new Blob([reportToFinnishMarkdown(report)], {
      type: 'text/markdown;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `rsa2048_raportti_${Date.now()}.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const activeJsonText = useMemo(
    () => (report ? reportToExportJson(report) : ''),
    [report]
  );
  const activeMarkdownText = useMemo(
    () => (report ? reportToFinnishMarkdown(report) : ''),
    [report]
  );

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900">
      {/* Yläpalkki: täsmälleen 3 vyöhykettä, gap-8, whitespace-nowrap */}
      <header className="sticky top-0 z-30 bg-white/95 backdrop-blur border-b border-slate-200">
        <div className="max-w-[1440px] mx-auto px-6 h-14 flex items-center justify-between gap-8">
          <a
            href="#yleiskatsaus"
            className="font-display text-base font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0"
          >
            RSA-2048 Verifier
          </a>

          <nav className="hidden md:flex items-center gap-6 text-sm font-medium text-slate-600">
            <a
              href="#yleiskatsaus"
              className="hover:text-slate-900 transition-colors whitespace-nowrap shrink-0"
            >
              Yleiskatsaus
            </a>
            <a
              href="#mekaniikka"
              className="hover:text-slate-900 transition-colors whitespace-nowrap shrink-0"
            >
              Mekaniikka
            </a>
            <a
              href="#murtumakohdat"
              className="hover:text-slate-900 transition-colors whitespace-nowrap shrink-0"
            >
              Murtumakohdat
            </a>
            <a
              href="#sanaketjut"
              className="hover:text-slate-900 transition-colors whitespace-nowrap shrink-0"
            >
              Sanaketjut
            </a>
            <a
              href="#rust-ydin"
              className="hover:text-slate-900 transition-colors whitespace-nowrap shrink-0"
            >
              Natiivi C/Go/Rust
            </a>
          </nav>

          <div className="flex items-center shrink-0">
            <button
              type="button"
              disabled={running}
              onClick={() => void executeVerification()}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold rounded-lg bg-blue-600 text-white hover:bg-blue-700 disabled:opacity-60 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Play className="w-3.5 h-3.5" />
              <span>{running ? 'Ajetaan...' : 'Aja verifiointi'}</span>
            </button>
          </div>
        </div>
      </header>

      {/* Päätyötila: epäsymmetrinen jaettu konsoli */}
      <main className="max-w-[1440px] mx-auto px-6 py-6 flex flex-col lg:flex-row gap-6 items-start">
        {/* Vasen ohjaus- ja parametrisarake (360px) */}
        <aside className="w-full lg:w-[360px] shrink-0 space-y-5">
          {/* Testiprofiilin valinta */}
          <section className="rounded-lg border border-slate-200 bg-white p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-slate-900">Testiprofiili ja syöte</h2>
              <button
                type="button"
                onClick={() => handleSelectProfile('vacuum')}
                className="inline-flex items-center gap-1 text-xs text-slate-500 hover:text-slate-900 whitespace-nowrap shrink-0 cursor-pointer"
              >
                <RotateCcw className="w-3 h-3" />
                <span>Palauta</span>
              </button>
            </div>

            <div className="space-y-1.5">
              {TEST_PROFILES.map((p) => (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => handleSelectProfile(p.id)}
                  className={`w-full text-left px-3 py-2 rounded-md border text-xs transition-colors cursor-pointer ${
                    profileId === p.id
                      ? 'border-blue-600 bg-blue-50/70 text-slate-900'
                      : 'border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
                  }`}
                >
                  <div className="font-semibold">{p.title}</div>
                  <div className="text-slate-500 mt-0.5 leading-snug">{p.description}</div>
                </button>
              ))}
              <button
                type="button"
                onClick={() => handleSelectProfile('custom')}
                className={`w-full text-left px-3 py-2 rounded-md border text-xs transition-colors cursor-pointer ${
                  profileId === 'custom'
                    ? 'border-blue-600 bg-blue-50/70 text-slate-900'
                    : 'border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
                }`}
              >
                <div className="font-semibold">Oma HEX-syöte</div>
                <div className="text-slate-500 mt-0.5">
                  Muokkaa pääkehän ja CRT-alikehien big-endian HEX -parametreja.
                </div>
              </button>
            </div>

            {/* Vahvistusportin pikakokeet */}
            <div className="pt-2 border-t border-slate-100 flex flex-wrap items-center gap-2">
              <span className="text-xs text-slate-500">Testaa portin hylkäys:</span>
              <button
                type="button"
                onClick={() => handleInjectGateMismatch('bad_c')}
                className="px-2 py-1 text-xs font-mono rounded border border-slate-200 bg-slate-50 hover:bg-slate-100 text-slate-700 whitespace-nowrap shrink-0 cursor-pointer"
              >
                c = n
              </button>
              <button
                type="button"
                onClick={() => handleInjectGateMismatch('bad_qinv')}
                className="px-2 py-1 text-xs font-mono rounded border border-slate-200 bg-slate-50 hover:bg-slate-100 text-slate-700 whitespace-nowrap shrink-0 cursor-pointer"
              >
                rikkinäinen q_inv
              </button>
            </div>
          </section>

          {/* Kehä–parametri-kytkentäportin live-tila */}
          <section className="rounded-lg border border-slate-200 bg-white p-4 space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-slate-900">Vahvistusportti (live)</h2>
              <span
                className={`text-xs font-semibold ${
                  liveGate.ok ? 'text-emerald-700' : 'text-rose-700'
                }`}
              >
                {liveGate.ok ? '● Kelvollinen' : '✖ Estetty'}
              </span>
            </div>

            {liveGate.error && (
              <div className="rounded border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800">
                {liveGate.error}
              </div>
            )}

            <div className="divide-y divide-slate-100">
              {liveGate.checks.map((chk) => (
                <div key={chk.id} className="py-1.5 flex items-start justify-between gap-2 text-xs">
                  <span className="text-slate-700">{chk.label}</span>
                  <span
                    className={`font-mono shrink-0 ${
                      chk.passed ? 'text-emerald-700' : 'text-rose-700'
                    }`}
                  >
                    {chk.passed ? 'OK' : 'VIRHE'}
                  </span>
                </div>
              ))}
            </div>
          </section>

          {/* Oman HEX-syötteen muokkain */}
          <section className="rounded-lg border border-slate-200 bg-white overflow-hidden">
            <button
              type="button"
              onClick={() => setShowCustomHex((v) => !v)}
              className="w-full px-4 py-3 flex items-center justify-between text-sm font-semibold text-slate-900 hover:bg-slate-50 transition-colors cursor-pointer"
            >
              <span>HEX-parametrit (big-endian)</span>
              {showCustomHex ? (
                <ChevronDown className="w-4 h-4 text-slate-500" />
              ) : (
                <ChevronRight className="w-4 h-4 text-slate-500" />
              )}
            </button>

            {showCustomHex && (
              <div className="px-4 pb-4 pt-1 space-y-2.5 border-t border-slate-100">
                {(
                  [
                    ['cHex', 'c (256B / 512 hex)'],
                    ['nHex', 'n (256B / 512 hex)'],
                    ['eHex', 'e (256B / 512 hex)'],
                    ['pHex', 'p (128B / 256 hex)'],
                    ['qHex', 'q (128B / 256 hex)'],
                    ['dpHex', 'dp (128B / 256 hex)'],
                    ['dqHex', 'dq (128B / 256 hex)'],
                    ['qInvHex', 'q_inv (128B / 256 hex)'],
                  ] as Array<[keyof RawHexParams, string]>
                ).map(([field, label]) => (
                  <label key={field} className="block space-y-1">
                    <span className="text-xs font-medium text-slate-600">{label}</span>
                    <textarea
                      rows={2}
                      value={rawParams[field]}
                      onChange={(e) => handleParamChange(field, e.target.value)}
                      spellCheck={false}
                      className="w-full rounded border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-[11px] font-mono text-slate-800 focus:border-blue-600 focus:bg-white focus:outline-none"
                    />
                  </label>
                ))}
              </div>
            )}
          </section>

          {/* Testiajon ja virheinjektion ohjaus */}
          <section className="rounded-lg border border-slate-200 bg-white p-4 space-y-4">
            <h2 className="text-sm font-semibold text-slate-900">Ajoparametrit ja virheinjektio</h2>

            {/* Murtumakohdat 1..5 */}
            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-xs">
                <span className="text-slate-600 font-medium">Testiryhmät (1–5)</span>
                <button
                  type="button"
                  onClick={() => setSelectedGroups([1, 2, 3, 4, 5])}
                  className="text-blue-600 hover:underline cursor-pointer"
                >
                  Valitse kaikki
                </button>
              </div>
              <div className="grid grid-cols-5 gap-1.5">
                {[1, 2, 3, 4, 5].map((g) => {
                  const active = selectedGroups.includes(g);
                  return (
                    <button
                      key={g}
                      type="button"
                      onClick={() => handleToggleGroup(g)}
                      className={`py-1.5 text-xs font-mono font-semibold rounded border transition-colors cursor-pointer ${
                        active
                          ? 'border-slate-900 bg-slate-900 text-white'
                          : 'border-slate-200 bg-white text-slate-600 hover:bg-slate-50'
                      }`}
                    >
                      {g}
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Soak-tila ja iteraatiot */}
            <div className="space-y-2">
              <span className="text-xs text-slate-600 font-medium block">Soak-mittauksen kohde</span>
              <div className="grid grid-cols-2 gap-1 p-1 bg-slate-100 rounded-md">
                <button
                  type="button"
                  onClick={() => {
                    setSoakMode('full_crt');
                    if (iterations > 20) setIterations(3);
                  }}
                  className={`py-1.5 px-2 text-xs font-medium rounded transition-colors whitespace-nowrap cursor-pointer ${
                    soakMode === 'full_crt'
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600'
                  }`}
                >
                  Täysi CRT-polku
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setSoakMode('sub_mod_p_ct');
                    if (iterations < 100) setIterations(2000);
                  }}
                  className={`py-1.5 px-2 text-xs font-medium rounded transition-colors whitespace-nowrap cursor-pointer ${
                    soakMode === 'sub_mod_p_ct'
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600'
                  }`}
                >
                  +p-täyttö (CT)
                </button>
              </div>

              <label className="block space-y-1">
                <div className="flex items-center justify-between text-xs">
                  <span className="text-slate-600">Iteraatiot</span>
                  <span className="font-mono font-semibold text-slate-900 tabular-nums">
                    {iterations}
                  </span>
                </div>
                <div className="flex items-center gap-1.5">
                  {(soakMode === 'full_crt' ? [1, 3, 5, 10] : [500, 2000, 10000, 25000]).map(
                    (preset) => (
                      <button
                        key={preset}
                        type="button"
                        onClick={() => setIterations(preset)}
                        className={`flex-1 py-1 text-xs font-mono rounded border transition-colors tabular-nums cursor-pointer ${
                          iterations === preset
                            ? 'border-blue-600 bg-blue-50 text-blue-700 font-semibold'
                            : 'border-slate-200 text-slate-600 hover:bg-slate-50'
                        }`}
                      >
                        {preset}
                      </button>
                    )
                  )}
                </div>
              </label>
            </div>

            {/* 1 bitin virheinjektio */}
            <div className="space-y-2 pt-2 border-t border-slate-100">
              <span className="text-xs text-slate-600 font-medium block">
                1 bitin virheinjektio (murtumakohta 5 & tarkastin)
              </span>
              <div className="grid grid-cols-3 gap-1 p-1 bg-slate-100 rounded-md">
                {(['none', 'm1', 'm2'] as FaultTarget[]).map((t) => (
                  <button
                    key={t}
                    type="button"
                    onClick={() => setFaultTarget(t)}
                    className={`py-1.5 text-xs font-mono rounded transition-colors cursor-pointer ${
                      faultTarget === t
                        ? 'bg-white text-slate-900 font-semibold shadow-xs'
                        : 'text-slate-600'
                    }`}
                  >
                    {t === 'none' ? 'Pois' : `Haara ${t}`}
                  </button>
                ))}
              </div>

              {faultTarget !== 'none' && (
                <label className="block space-y-1">
                  <div className="flex items-center justify-between text-xs">
                    <span className="text-slate-600">Käännettävä bitti (0..1023)</span>
                    <span className="font-mono text-slate-900 tabular-nums">
                      Bitti {faultBit} (sana {Math.floor(faultBit / 64)} · offset {faultBit % 64})
                    </span>
                  </div>
                  <input
                    type="range"
                    min={0}
                    max={1023}
                    value={faultBit}
                    onChange={(e) => setFaultBit(Number(e.target.value))}
                    className="w-full accent-blue-600"
                  />
                </label>
              )}
            </div>

            {/* RSA-sokaistus (sivukanavasuoja) */}
            <div className="space-y-2 pt-2 border-t border-slate-100">
              <span className="text-xs text-slate-600 font-medium block">
                RSA-sokaistus (sivukanavasuoja)
              </span>
              <div className="grid grid-cols-2 gap-1 p-1 bg-slate-100 rounded-md">
                <button
                  type="button"
                  onClick={() => setEnableBlinding(false)}
                  className={`py-1.5 text-xs font-medium rounded transition-colors cursor-pointer ${
                    !enableBlinding
                      ? 'bg-white text-slate-900 font-semibold shadow-xs'
                      : 'text-slate-600'
                  }`}
                >
                  Pois (suora c)
                </button>
                <button
                  type="button"
                  onClick={() => setEnableBlinding(true)}
                  className={`py-1.5 text-xs font-medium rounded transition-colors cursor-pointer ${
                    enableBlinding
                      ? 'bg-white text-slate-900 font-semibold shadow-xs'
                      : 'text-slate-600'
                  }`}
                >
                  Päällä (c · r^e)
                </button>
              </div>
              <p className="text-[11px] text-slate-500 leading-snug">
                Sokaistaa syötteen satunnaisella r mod n -kertoimella ennen CRT-haaroja ja
                poistaa maskin lopussa käänteisluvulla r⁻¹ mod n.
              </p>
            </div>

            <button
              type="button"
              disabled={running}
              onClick={() => void executeVerification()}
              className="w-full py-2.5 px-4 rounded-lg bg-slate-900 text-white text-xs font-semibold hover:bg-slate-800 disabled:opacity-60 transition-colors cursor-pointer"
            >
              {running && progress
                ? `Suoritetaan (${progress.done}/${progress.total})...`
                : 'Suorita valitut testit'}
            </button>
          </section>
        </aside>

        {/* Päänäkymä */}
        <div className="flex-1 min-w-0 space-y-8">
          {/* Yleiskatsaus */}
          <section id="yleiskatsaus" className="space-y-4 scroll-mt-20">
            <div className="flex flex-wrap items-end justify-between gap-4">
              <div>
                <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900">
                  RSA-2048 Fixed-Path &amp; Verification Engine
                </h1>
                <p className="text-sm text-slate-600 mt-1">
                  Kiinteän 64-bittisen sanaketjun CRT-laskenta · Vakioaikainen +p-täyttö ·
                  Montgomery Ladder · Bittitarkka selainajuri ja Termux Rust -ydin
                </p>
              </div>
              {report && (
                <div className="text-xs font-mono text-slate-500 tabular-nums">
                  {report.profileTitle} · {report.groupsRun.length} ryhmää ·{' '}
                  {report.totalDurationMs.toFixed(1)} ms
                </div>
              )}
            </div>

            {runError && (
              <div className="rounded-lg border border-rose-200 bg-rose-50 p-4 text-sm text-rose-800">
                <div className="font-semibold">Vahvistusportti pysäytti ajon</div>
                <div className="mt-1 text-xs font-mono">{runError}</div>
              </div>
            )}

            {/* 4-sarakkeinen KPI-rivi */}
            <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
              <div className="rounded-lg border border-slate-200 bg-white p-4">
                <div className="text-xs text-slate-500">Läpäistyt tarkistukset</div>
                <div className="mt-1.5 text-2xl font-mono font-semibold text-slate-900 tabular-nums">
                  {report ? `${report.passedTests} / ${report.totalTests}` : '—'}
                </div>
                <div
                  className={`mt-1 text-xs font-medium ${
                    report && report.failedTests === 0 ? 'text-emerald-700' : 'text-slate-500'
                  }`}
                >
                  {report
                    ? report.failedTests === 0
                      ? '● Kaikki läpäisty'
                      : `✖ ${report.failedTests} hylätty`
                    : 'Odottaa ajoa'}
                </div>
              </div>

              <div className="rounded-lg border border-slate-200 bg-white p-4">
                <div className="text-xs text-slate-500">Kokonaiskesto</div>
                <div className="mt-1.5 text-2xl font-mono font-semibold text-slate-900 tabular-nums">
                  {report ? `${report.totalDurationMs.toFixed(1)} ms` : '—'}
                </div>
                <div className="mt-1 text-xs text-slate-500 font-mono tabular-nums">
                  Soak: {report ? `${report.soak.totalMs.toFixed(1)} ms` : '—'}
                </div>
              </div>

              <div className="rounded-lg border border-slate-200 bg-white p-4">
                <div className="text-xs text-slate-500">Mediaani-aika / suoritus</div>
                <div className="mt-1.5 text-2xl font-mono font-semibold text-slate-900 tabular-nums">
                  {report
                    ? report.soak.medianUs >= 1000
                      ? `${(report.soak.medianUs / 1000).toFixed(2)} ms`
                      : `${report.soak.medianUs.toFixed(2)} µs`
                    : '—'}
                </div>
                <div className="mt-1 text-xs text-slate-500 font-mono tabular-nums">
                  P95:{' '}
                  {report
                    ? report.soak.p95Us >= 1000
                      ? `${(report.soak.p95Us / 1000).toFixed(2)} ms`
                      : `${report.soak.p95Us.toFixed(2)} µs`
                    : '—'}
                </div>
              </div>

              <div className="rounded-lg border border-slate-200 bg-white p-4">
                <div className="text-xs text-slate-500">Takaisinvarmistus (m^e mod n)</div>
                <div
                  className={`mt-1.5 text-lg font-semibold ${
                    report?.activeTrace.forwardOk
                      ? 'text-emerald-700'
                      : report
                        ? 'text-amber-700'
                        : 'text-slate-400'
                  }`}
                >
                  {report
                    ? report.activeTrace.forwardOk
                      ? '● Täsmää c:hen'
                      : '▲ Poikkeama havaittu'
                    : '—'}
                </div>
                <div className="mt-1 text-xs text-slate-500 font-mono tabular-nums">
                  {report
                    ? report.activeTrace.faultTarget === 'none'
                      ? 'Puhdas CRT-ajo'
                      : `Virheinjektio: ${report.activeTrace.faultTarget} bitti ${report.activeTrace.faultBit}`
                    : '—'}
                </div>
              </div>
            </div>

            {/* Soak-viivekaavio */}
            <SoakLatencyChart soak={report?.soak ?? null} running={running} />

            {/* Montgomery-vakioiden tiivistelmä */}
            {report && (
              <div className="rounded-lg border border-slate-200 bg-white p-4">
                <h3 className="text-sm font-semibold text-slate-900 mb-3">
                  Esilasketut Montgomery-vakiot (REDC)
                </h3>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs font-mono tabular-nums">
                  <div className="rounded border border-slate-200 bg-slate-50 p-2.5">
                    <div className="text-slate-500">Alikehä Z/pZ · n0_inv</div>
                    <div className="mt-1 text-slate-900 font-semibold">
                      {report.montgomerySummary.n0InvP}
                    </div>
                  </div>
                  <div className="rounded border border-slate-200 bg-slate-50 p-2.5">
                    <div className="text-slate-500">Alikehä Z/qZ · n0_inv</div>
                    <div className="mt-1 text-slate-900 font-semibold">
                      {report.montgomerySummary.n0InvQ}
                    </div>
                  </div>
                  <div className="rounded border border-slate-200 bg-slate-50 p-2.5">
                    <div className="text-slate-500">Pääkehä Z/nZ · n0_inv</div>
                    <div className="mt-1 text-slate-900 font-semibold">
                      {report.montgomerySummary.n0InvN}
                    </div>
                  </div>
                </div>
              </div>
            )}
          </section>

          {/* Laskentapolun mekaniikka & Vakioaikaisuus */}
          <section id="mekaniikka" className="space-y-4 scroll-mt-20">
            <div>
              <h2 className="font-display text-lg font-bold text-slate-900">
                Kiinteän polun mekaniikka ja vakioaikaisuus
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Vaiheittainen CRT- ja sokaistuspolku sekä Dudect-tyylinen Welch t -ajoitusmittaus
              </p>
            </div>
            <PipelineMechanics report={report} ctx={liveGate.ctx} />
          </section>

          {/* Murtumakohdat 1–5 & Testiraportti */}
          <section id="murtumakohdat" className="space-y-4 scroll-mt-20">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div>
                <h2 className="font-display text-lg font-bold text-slate-900">
                  Murtumakohdat 1–5 ja testiraportti
                </h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  Jäsennetty erittely jokaisesta kriittisestä laskupolun murtumakohdasta sekä
                  suora JSON- ja Markdown-vienti
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-md">
                  {(
                    [
                      ['structured', 'Jäsennetty'],
                      ['markdown', 'Raportti (.md)'],
                      ['json', 'JSON'],
                    ] as const
                  ).map(([tabKey, label]) => (
                    <button
                      key={tabKey}
                      type="button"
                      onClick={() => setReportTab(tabKey)}
                      className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                        reportTab === tabKey
                          ? 'bg-white text-slate-900 shadow-xs'
                          : 'text-slate-600'
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>

                <button
                  type="button"
                  disabled={!report}
                  onClick={handleDownloadJson}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-slate-200 bg-white text-slate-700 hover:bg-slate-100 disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Lataa JSON</span>
                </button>
                <button
                  type="button"
                  disabled={!report}
                  onClick={handleDownloadMarkdown}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-slate-200 bg-white text-slate-700 hover:bg-slate-100 disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Lataa .md</span>
                </button>
              </div>
            </div>

            {reportTab === 'structured' && (
              <div className="space-y-3">
                {report ? (
                  report.breakpoints.map((bp) => {
                    const isOpen = expandedBreakpoints[bp.id] ?? true;
                    return (
                      <div
                        key={bp.id}
                        className="rounded-lg border border-slate-200 bg-white overflow-hidden"
                      >
                        <button
                          type="button"
                          onClick={() =>
                            setExpandedBreakpoints((prev) => ({
                              ...prev,
                              [bp.id]: !isOpen,
                            }))
                          }
                          className="w-full px-4 py-3 flex items-center justify-between gap-4 hover:bg-slate-50/70 transition-colors text-left cursor-pointer"
                        >
                          <div className="flex items-center gap-3 min-w-0">
                            {isOpen ? (
                              <ChevronDown className="w-4 h-4 text-slate-400 shrink-0" />
                            ) : (
                              <ChevronRight className="w-4 h-4 text-slate-400 shrink-0" />
                            )}
                            <span className="font-mono text-xs font-semibold text-slate-500 shrink-0">
                              {bp.id.toString().padStart(2, '0')}.
                            </span>
                            <span className="text-sm font-semibold text-slate-900 truncate">
                              {bp.title}
                            </span>
                          </div>

                          <div className="flex items-center gap-4 shrink-0 text-xs font-mono tabular-nums">
                            <span className="text-slate-500">{bp.durationUs.toFixed(1)} µs</span>
                            <span
                              className={`font-sans font-semibold ${
                                bp.passed ? 'text-emerald-700' : 'text-rose-700'
                              }`}
                            >
                              {bp.passed ? '● Läpäisty' : '✖ Hylätty'}
                            </span>
                          </div>
                        </button>

                        {isOpen && (
                          <div className="border-t border-slate-100 divide-y divide-slate-100">
                            {bp.checks.map((chk, idx) => (
                              <div
                                key={idx}
                                className="px-4 py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs"
                              >
                                <div className="flex items-center gap-2.5">
                                  <span
                                    className={`font-semibold shrink-0 ${
                                      chk.passed ? 'text-emerald-700' : 'text-rose-700'
                                    }`}
                                  >
                                    {chk.passed ? '● OK' : '✖ VIRHE'}
                                  </span>
                                  <span className="font-medium text-slate-800">{chk.name}</span>
                                </div>
                                <span className="font-mono text-slate-500 sm:text-right break-all">
                                  {chk.observation}
                                </span>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    );
                  })
                ) : (
                  <div className="rounded-lg border border-slate-200 bg-white p-6 text-sm text-slate-500">
                    Ei raporttia vielä. Paina "Aja verifiointi" suorittaaksesi testiryhmät.
                  </div>
                )}
              </div>
            )}

            {reportTab === 'markdown' && (
              <pre className="rounded-lg bg-[#0B0E17] text-slate-100 p-4 text-xs font-mono overflow-x-auto leading-relaxed">
                {activeMarkdownText || 'Ei raporttia saatavilla.'}
              </pre>
            )}

            {reportTab === 'json' && (
              <pre className="rounded-lg bg-[#0B0E17] text-cyan-200 p-4 text-xs font-mono overflow-x-auto leading-relaxed">
                {activeJsonText || '{}'}
              </pre>
            )}
          </section>

          {/* Sanaketjut & Vakioaikainen täyttö */}
          <section id="sanaketjut" className="space-y-4 scroll-mt-20">
            <div>
              <h2 className="font-display text-lg font-bold text-slate-900">
                Sanaketjut, kantobitit ja vakioaikainen +p-täyttö
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Tarkastele aktiivisen CRT-ajon 16- ja 32-sanaisia puskureita, lainabitin
                maskausta sekä big-endian-tavujärjestystä
              </p>
            </div>
            <WordChainInspector trace={report?.activeTrace ?? null} ctx={liveGate.ctx} />
          </section>

          {/* Natiivi C-binääri, Go-orkestraattori & Rust-ydin */}
          <section id="rust-ydin" className="space-y-4 scroll-mt-20 pb-8">
            <div>
              <h2 className="font-display text-lg font-bold text-slate-900">
                Natiivi C-binääri, Go-orkestraattori ja L1–L7-tarkistus
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                GCC-käännetty C11-binääri nanosekuntilatenssin ajoon, Go-orkestraattori
                sirpaleistettuun skaalaukseen sekä ARM64/Termux Rust -ydin
              </p>
            </div>
            <NativeBinaryPanel />
            <RustCrateViewer />
          </section>
        </div>
      </main>
    </div>
  );
}
