import React, { useMemo, useState } from 'react';
import { SoakMetrics } from '../engine/verify';

interface SoakLatencyChartProps {
  soak: SoakMetrics | null;
  running: boolean;
}

export const SoakLatencyChart: React.FC<SoakLatencyChartProps> = ({ soak, running }) => {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const chartData = useMemo(() => {
    if (!soak || soak.samplesUs.length === 0) return null;
    // Jos näytteitä on paljon (> 120), ryhmitellään tasavälisiksi näytepisteiksi piirtoa varten
    const raw = soak.samplesUs;
    const maxPts = 100;
    const step = raw.length > maxPts ? raw.length / maxPts : 1;
    const points: Array<{ idx: number; val: number }> = [];
    for (let i = 0; i < Math.min(raw.length, maxPts); i++) {
      const srcIdx = Math.min(raw.length - 1, Math.floor(i * step));
      points.push({ idx: srcIdx + 1, val: raw[srcIdx] });
    }
    const maxVal = Math.max(...points.map((p) => p.val), soak.p95Us, 1);
    const minVal = Math.min(...points.map((p) => p.val), soak.minUs, 0);
    return { points, maxVal, minVal };
  }, [soak]);

  if (running) {
    return (
      <div className="h-56 w-full rounded-lg border border-slate-200 bg-slate-50 flex items-center justify-center">
        <span className="text-sm font-mono text-slate-600 tabular-nums">
          Suoritetaan soak-ajoa ja mitataan suoritusviiveitä...
        </span>
      </div>
    );
  }

  if (!soak || !chartData) {
    return (
      <div className="h-56 w-full rounded-lg border border-slate-200 bg-slate-50 flex items-center justify-center">
        <span className="text-sm text-slate-500">
          Aja verifiointi nähdäksesi toistomittausten viivejakauman.
        </span>
      </div>
    );
  }

  const width = 720;
  const height = 210;
  const padL = 56;
  const padR = 20;
  const padT = 18;
  const padB = 28;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;

  const { points, maxVal, minVal } = chartData;
  const span = Math.max(maxVal - minVal, 0.001);

  const toX = (i: number) =>
    points.length <= 1 ? padL + plotW / 2 : padL + (i / (points.length - 1)) * plotW;
  const toY = (v: number) => padT + plotH - ((v - minVal) / span) * plotH;

  const polyPoints = points.map((p, i) => `${toX(i).toFixed(1)},${toY(p.val).toFixed(1)}`).join(' ');
  const medianY = toY(soak.medianUs);
  const p95Y = toY(soak.p95Us);

  const hovered = hoverIdx !== null && points[hoverIdx] ? points[hoverIdx] : null;

  return (
    <div className="rounded-lg border border-slate-200 bg-white p-4">
      <div className="flex flex-wrap items-center justify-between gap-4 mb-3">
        <div>
          <h3 className="text-sm font-semibold text-slate-900">
            Toistoviiveiden aikasarja ({soak.mode === 'full_crt' ? 'Täysi CRT + m^e mod n' : 'sub_mod_p_ct'})
          </h3>
          <p className="text-xs text-slate-500 mt-0.5">
            {soak.iterations} iteraatiota · Mediaani {soak.medianUs.toFixed(1)} µs · P95{' '}
            {soak.p95Us.toFixed(1)} µs · Poikkeamat {soak.anomalies}
          </p>
        </div>
        <div className="flex items-center gap-4 text-xs font-mono text-slate-600 tabular-nums">
          <span>— Mitattu viive</span>
          <span className="text-blue-600">-- Mediaani</span>
          <span className="text-amber-600">-- P95</span>
        </div>
      </div>

      <div className="relative w-full overflow-hidden">
        <svg
          viewBox={`0 0 ${width} ${height}`}
          className="w-full h-52 cursor-crosshair select-none"
          onMouseLeave={() => setHoverIdx(null)}
          onMouseMove={(e) => {
            const rect = e.currentTarget.getBoundingClientRect();
            const relX = ((e.clientX - rect.left) / rect.width) * width;
            const norm = Math.max(0, Math.min(1, (relX - padL) / plotW));
            const idx = Math.round(norm * (points.length - 1));
            setHoverIdx(idx);
          }}
        >
          {/* Vaakasuorat apuviivat */}
          {[0, 0.5, 1].map((frac) => {
            const val = minVal + span * frac;
            const y = toY(val);
            return (
              <g key={frac}>
                <line
                  x1={padL}
                  y1={y}
                  x2={width - padR}
                  y2={y}
                  stroke="#E2E8F0"
                  strokeWidth="1"
                />
                <text
                  x={padL - 8}
                  y={y + 3}
                  textAnchor="end"
                  className="fill-slate-400 text-[10px] font-mono"
                >
                  {val >= 1000 ? `${(val / 1000).toFixed(1)}ms` : `${val.toFixed(0)}µs`}
                </text>
              </g>
            );
          })}

          {/* Mediaaniviiva */}
          <line
            x1={padL}
            y1={medianY}
            x2={width - padR}
            y2={medianY}
            stroke="#2563EB"
            strokeWidth="1"
            strokeDasharray="4 4"
          />

          {/* P95-viiva */}
          <line
            x1={padL}
            y1={p95Y}
            x2={width - padR}
            y2={p95Y}
            stroke="#D97706"
            strokeWidth="1"
            strokeDasharray="3 3"
          />

          {/* Viivekäyrä */}
          {points.length > 1 ? (
            <polyline
              fill="none"
              stroke="#0F172A"
              strokeWidth="1.75"
              strokeLinejoin="round"
              points={polyPoints}
            />
          ) : (
            <circle cx={toX(0)} cy={toY(points[0].val)} r="4" fill="#2563EB" />
          )}

          {/* Kohdistinviiva */}
          {hoverIdx !== null && hovered && (
            <g>
              <line
                x1={toX(hoverIdx)}
                y1={padT}
                x2={toX(hoverIdx)}
                y2={padT + plotH}
                stroke="#2563EB"
                strokeWidth="1"
              />
              <circle
                cx={toX(hoverIdx)}
                cy={toY(hovered.val)}
                r="4"
                fill="#2563EB"
                stroke="#FFFFFF"
                strokeWidth="1.5"
              />
            </g>
          )}

          {/* X-akselin otsikot */}
          <text x={padL} y={height - 6} className="fill-slate-400 text-[10px] font-mono">
            #1
          </text>
          <text
            x={width - padR}
            y={height - 6}
            textAnchor="end"
            className="fill-slate-400 text-[10px] font-mono"
          >
            #{soak.iterations}
          </text>
        </svg>

        {hovered && (
          <div className="absolute top-2 right-3 rounded border border-slate-200 bg-white/95 px-2.5 py-1 text-xs font-mono text-slate-800 tabular-nums pointer-events-none">
            Iteraatio #{hovered.idx}: {hovered.val.toFixed(2)} µs
          </div>
        )}
      </div>
    </div>
  );
};
