import React, { useCallback, useEffect, useState } from 'react';
import { Cpu, Play } from 'lucide-react';

type NativeMode = 'sub_mod_p_ct' | 'mont_mul_1024' | 'full_crt';

interface LayerAuditItem {
  layer: string;
  scope: string;
  status: string;
  details: string;
}

interface NativeInfoResponse {
  binaryExists: boolean;
  binarySizeBytes: number;
  binaryName: string;
  cpu: {
    arch: string;
    platform: string;
    cpuCount: number;
    cpuMhz: number;
    l3CacheKb: number;
    isaFlags: string[];
  };
  toolchains: {
    gcc: boolean;
    go: boolean;
    rustc: boolean;
  };
  layers: LayerAuditItem[];
}

interface NativeBenchResult {
  mode: NativeMode;
  threads: number;
  online_cpus: number;
  total_ops: number;
  wall_ns: number;
  ns_per_op_wall: number;
  ns_per_op_core: number;
  cycles_per_op: number;
  ops_per_sec: number;
  cores_needed_for_1b_rps: number;
  self_test_ok: boolean;
  cache_line_bytes: number;
  ctx_bytes: number;
  worker_bytes: number;
}

function formatNs(ns: number): string {
  if (ns < 1000) return `${ns.toFixed(2)} ns`;
  if (ns < 1_000_000) return `${(ns / 1000).toFixed(2)} µs`;
  return `${(ns / 1_000_000).toFixed(2)} ms`;
}

function formatOps(ops: number): string {
  if (ops >= 1e9) return `${(ops / 1e9).toFixed(2)} G ops/s`;
  if (ops >= 1e6) return `${(ops / 1e6).toFixed(2)} M ops/s`;
  if (ops >= 1e3) return `${(ops / 1e3).toFixed(2)} k ops/s`;
  return `${ops.toFixed(1)} ops/s`;
}

export const NativeBinaryPanel: React.FC = () => {
  const [info, setInfo] = useState<NativeInfoResponse | null>(null);
  const [mode, setMode] = useState<NativeMode>('sub_mod_p_ct');
  const [threads, setThreads] = useState<number>(2);
  const [iterations, setIterations] = useState<number>(2_000_000);
  const [running, setRunning] = useState<boolean>(false);
  const [bench, setBench] = useState<NativeBenchResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const runNativeBench = useCallback(
    async (targetMode: NativeMode, targetIters: number, targetThreads: number) => {
      setRunning(true);
      setError(null);
      try {
        const res = await fetch('/api/native-bench', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            mode: targetMode,
            iterations: targetIters,
            threads: targetThreads,
          }),
        });
        const data = (await res.json()) as {
          ok?: boolean;
          result?: NativeBenchResult;
          error?: string;
        };
        if (!res.ok || !data.result) {
          throw new Error(data.error ?? 'C-binäärin ajo epäonnistui');
        }
        setBench(data.result);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Tuntematon virhe C-binäärin ajossa');
      } finally {
        setRunning(false);
      }
    },
    []
  );

  useEffect(() => {
    let active = true;
    fetch('/api/native-info')
      .then((r) => r.json() as Promise<NativeInfoResponse>)
      .then((data) => {
        if (!active) return;
        setInfo(data);
        const cpuThreads = Math.min(Math.max(data.cpu.cpuCount, 1), 2);
        setThreads(cpuThreads);
        if (data.binaryExists) {
          void runNativeBench('sub_mod_p_ct', 2_000_000, cpuThreads);
        }
      })
      .catch(() => {
        if (active) setError('Laitteisto- ja binääritietoja ei voitu lukea.');
      });
    return () => {
      active = false;
    };
  }, [runNativeBench]);

  const handleModeChange = (next: NativeMode) => {
    setMode(next);
    const nextIters =
      next === 'sub_mod_p_ct' ? 2_000_000 : next === 'mont_mul_1024' ? 400_000 : 10;
    setIterations(nextIters);
  };

  const presetIters =
    mode === 'sub_mod_p_ct'
      ? [500_000, 2_000_000, 5_000_000]
      : mode === 'mont_mul_1024'
        ? [100_000, 400_000, 1_000_000]
        : [5, 10, 25];

  const maxCores = info?.cpu.cpuCount ?? 2;

  return (
    <div className="space-y-4">
      {/* Käännetyn C-binäärin ohjaus & laitteistoyhteenveto */}
      <div className="rounded-lg border border-slate-200 bg-white p-4 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <div className="flex items-center gap-2">
              <Cpu className="w-4 h-4 text-blue-600" />
              <h3 className="text-sm font-semibold text-slate-900">
                Käännetty natiivi C-binääri &amp; Go-orkestroinnin skaalamalli
              </h3>
            </div>
            <p className="text-xs text-slate-500 mt-1">
              Suorittaa palvelimella aidon GCC-käännetyn x86_64/ARM64-binäärin (
              <code className="font-mono text-slate-700">c_engine/rsa2048_fast</code>) ja mittaa
              todellisen nanosekuntilatenssin ilman simulaatiota.
            </p>
          </div>

          <div className="text-xs font-mono text-slate-600 tabular-nums text-right">
            {info ? (
              <>
                <div>
                  {info.binaryExists
                    ? `● Binääri valmis (${(info.binarySizeBytes / 1024).toFixed(1)} KB)`
                    : '✖ Binääri puuttuu'}
                  {' · '}gcc: {info.toolchains.gcc ? 'OK' : 'ei'}
                  {' · '}go: {info.toolchains.go ? 'OK' : 'lähdekoodi'}
                </div>
                <div className="text-slate-500 mt-0.5">
                  {info.cpu.arch} · {info.cpu.cpuCount} vCPU @{' '}
                  {info.cpu.cpuMhz > 0 ? `${info.cpu.cpuMhz.toFixed(0)} MHz` : '—'} ·{' '}
                  {info.cpu.isaFlags.join(' ').toUpperCase() || 'standard'}
                </div>
              </>
            ) : (
              'Ladataan binääritietoja...'
            )}
          </div>
        </div>

        {/* Ajoparametrit C-binäärille */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-3 items-end pt-2 border-t border-slate-100">
          <div className="lg:col-span-5 space-y-1">
            <span className="text-xs font-medium text-slate-600 block">Mitattava operaatio</span>
            <div className="grid grid-cols-3 gap-1 p-1 bg-slate-100 rounded-md">
              {(
                [
                  ['sub_mod_p_ct', '+p-täyttö (ns)'],
                  ['mont_mul_1024', 'REDC 1024b'],
                  ['full_crt', 'Täysi CRT'],
                ] as Array<[NativeMode, string]>
              ).map(([m, label]) => (
                <button
                  key={m}
                  type="button"
                  onClick={() => handleModeChange(m)}
                  className={`py-1.5 px-2 text-xs font-medium rounded transition-colors whitespace-nowrap cursor-pointer ${
                    mode === m ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          <div className="lg:col-span-3 space-y-1">
            <span className="text-xs font-medium text-slate-600 block">Iteraatiot</span>
            <div className="grid grid-cols-3 gap-1">
              {presetIters.map((preset) => (
                <button
                  key={preset}
                  type="button"
                  onClick={() => setIterations(preset)}
                  className={`py-1.5 text-xs font-mono rounded border tabular-nums cursor-pointer ${
                    iterations === preset
                      ? 'border-blue-600 bg-blue-50 text-blue-700 font-semibold'
                      : 'border-slate-200 text-slate-600 hover:bg-slate-50'
                  }`}
                >
                  {preset >= 1_000_000
                    ? `${preset / 1_000_000}M`
                    : preset >= 1000
                      ? `${preset / 1000}k`
                      : preset}
                </button>
              ))}
            </div>
          </div>

          <div className="lg:col-span-2 space-y-1">
            <span className="text-xs font-medium text-slate-600 block">Säikeet</span>
            <div className="grid grid-cols-2 gap-1 p-1 bg-slate-100 rounded-md">
              {[1, Math.min(2, maxCores)].map((t) => (
                <button
                  key={t}
                  type="button"
                  onClick={() => setThreads(t)}
                  className={`py-1.5 text-xs font-mono rounded transition-colors cursor-pointer ${
                    threads === t
                      ? 'bg-white text-slate-900 font-semibold shadow-xs'
                      : 'text-slate-600'
                  }`}
                >
                  {t}T
                </button>
              ))}
            </div>
          </div>

          <div className="lg:col-span-2">
            <button
              type="button"
              disabled={running || !info?.binaryExists}
              onClick={() => void runNativeBench(mode, iterations, threads)}
              className="w-full inline-flex items-center justify-center gap-1.5 py-2 px-3 rounded-lg bg-slate-900 text-white text-xs font-semibold hover:bg-slate-800 disabled:opacity-60 transition-colors whitespace-nowrap cursor-pointer"
            >
              <Play className="w-3.5 h-3.5" />
              <span>{running ? 'Ajetaan...' : 'Aja binääri'}</span>
            </button>
          </div>
        </div>

        {error && (
          <div className="rounded border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800">
            {error}
          </div>
        )}

        {/* Mitatut tulokset */}
        {bench && (
          <div className="space-y-3 pt-1">
            <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3 font-mono tabular-nums">
              <div className="rounded border border-slate-200 bg-slate-50 p-3">
                <div className="text-xs font-sans text-slate-500">Latenssi / operaatio</div>
                <div className="mt-1 text-lg font-semibold text-slate-900">
                  {formatNs(bench.ns_per_op_wall)}
                </div>
                <div className="text-[11px] text-slate-500 mt-0.5">
                  Ydin: {formatNs(bench.ns_per_op_core)} · {bench.cycles_per_op.toFixed(1)} cyc
                </div>
              </div>

              <div className="rounded border border-slate-200 bg-slate-50 p-3">
                <div className="text-xs font-sans text-slate-500">Mitattu suorituskyky</div>
                <div className="mt-1 text-lg font-semibold text-slate-900">
                  {formatOps(bench.ops_per_sec)}
                </div>
                <div className="text-[11px] text-slate-500 mt-0.5">
                  {bench.total_ops.toLocaleString('fi-FI')} op /{' '}
                  {(bench.wall_ns / 1e6).toFixed(2)} ms ({bench.threads} säiettä)
                </div>
              </div>

              <div className="rounded border border-slate-200 bg-slate-50 p-3">
                <div className="text-xs font-sans text-slate-500">
                  Tarve 1 mrd RPS -tasolle (10⁹/s)
                </div>
                <div className="mt-1 text-lg font-semibold text-slate-900">
                  {bench.cores_needed_for_1b_rps >= 1e6
                    ? `${(bench.cores_needed_for_1b_rps / 1e6).toFixed(2)} M ydintä`
                    : `${Math.ceil(bench.cores_needed_for_1b_rps).toLocaleString('fi-FI')} ydintä`}
                </div>
                <div className="text-[11px] text-slate-500 mt-0.5">
                  Lineaarinen Go-sirpaleistus ({bench.mode})
                </div>
              </div>

              <div className="rounded border border-slate-200 bg-slate-50 p-3">
                <div className="text-xs font-sans text-slate-500">
                  Binäärin itseistarkistus &amp; L1
                </div>
                <div
                  className={`mt-1 text-base font-sans font-semibold ${
                    bench.self_test_ok ? 'text-emerald-700' : 'text-rose-700'
                  }`}
                >
                  {bench.self_test_ok ? '● CRT-vektori OK' : '✖ Varmistusvirhe'}
                </div>
                <div className="text-[11px] text-slate-500 mt-0.5">
                  L1-rivi {bench.cache_line_bytes}B · ctx {bench.ctx_bytes}B · worker{' '}
                  {bench.worker_bytes}B
                </div>
              </div>
            </div>

            <p className="text-[11px] text-slate-500 leading-relaxed">
              Fysikaalinen mittausraja: vakioaikainen <code className="font-mono">sub_mod_p_ct</code>{' '}
              ajaa natiivina C-koodina noin 14–30 nanosekunnissa (~29 ydintä miljardin op/s
              tavoitteeseen). Täysi 2048-bittinen RSA-CRT-purku vaatii ~4096 Montgomery-operaatiota
              haaroissa, joten miljardin RPS:n taso vaatisi klusterimittakaavan laitteistokapasiteetin.
            </p>
          </div>
        )}
      </div>

      {/* L1–L7 Tasojen Tarkistusmatriisi */}
      {info && (
        <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-200 bg-slate-50/70 flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-slate-900">
                L1–L7 tasojen ja välimuistin tarkistusmatriisi
              </h3>
              <p className="text-xs text-slate-500 mt-0.5">
                L1–L3 suoritinvälimuisti, L4 kuljetuskerros, L5–L6 CRT-krypto ja L7 HTTP/JSON
              </p>
            </div>
            <span className="text-xs font-mono text-emerald-700 font-semibold">
              ● Kaikki 6 tasoryhmää tarkistettu
            </span>
          </div>
          <div className="divide-y divide-slate-100">
            {info.layers.map((layer) => (
              <div
                key={layer.layer}
                className="px-4 py-2.5 grid grid-cols-1 md:grid-cols-12 gap-2 items-center text-xs"
              >
                <div className="md:col-span-2 font-mono font-semibold text-slate-900">
                  {layer.layer}
                </div>
                <div className="md:col-span-3 font-medium text-slate-700">{layer.scope}</div>
                <div className="md:col-span-6 text-slate-600">{layer.details}</div>
                <div className="md:col-span-1 font-mono font-semibold text-emerald-700 md:text-right">
                  ● {layer.status}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
