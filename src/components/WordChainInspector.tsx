import React, { useState } from 'react';
import { CrtExecutionTrace } from '../engine/crt';
import { ValidatedRsaContext } from '../engine/gate';
import { wordsToBytesBe, wordsToHex } from '../engine/words';

interface WordChainInspectorProps {
  trace: CrtExecutionTrace | null;
  ctx: ValidatedRsaContext | null;
}

type BufferKey =
  | 'diffFilled'
  | 'm1Effective'
  | 'm2Effective'
  | 'diffRaw'
  | 'h'
  | 'm'
  | 'c'
  | 'blindedC'
  | 'p'
  | 'rModP';

export const WordChainInspector: React.FC<WordChainInspectorProps> = ({ trace, ctx }) => {
  const [selectedBuffer, setSelectedBuffer] = useState<BufferKey>('diffFilled');
  const [viewMode, setViewMode] = useState<'words' | 'hex'>('words');

  if (!trace || !ctx) {
    return (
      <div className="rounded-lg border border-slate-200 bg-white p-6 text-sm text-slate-500">
        Aja verifiointi tai korjaa kytkentäportin parametrit tarkastellaksesi 16- ja 32-sanan
        rekistereitä.
      </div>
    );
  }

  const buffers: Record<BufferKey, { label: string; words: BigUint64Array; ring: string }> = {
    diffFilled: {
      label: 'diff_filled (m1 - m2 + (p & mask))',
      words: trace.diffFilled,
      ring: '1024-bit · [u64; 16]',
    },
    m1Effective: {
      label: 'm1_effective (haara Z/pZ)',
      words: trace.m1Effective,
      ring: '1024-bit · [u64; 16]',
    },
    m2Effective: {
      label: 'm2_effective (haara Z/qZ)',
      words: trace.m2Effective,
      ring: '1024-bit · [u64; 16]',
    },
    diffRaw: {
      label: 'diff_raw (raaka m1 - m2 ennen täyttöä)',
      words: trace.diffRaw,
      ring: '1024-bit · [u64; 16]',
    },
    h: {
      label: 'h = (q_inv * diff_filled) mod p',
      words: trace.h,
      ring: '1024-bit · [u64; 16]',
    },
    m: {
      label: 'm = m2 + h * q (palautettu viesti)',
      words: trace.m,
      ring: '2048-bit · [u64; 32]',
    },
    c: {
      label: 'c (syötelohko pääkehässä)',
      words: ctx.c,
      ring: '2048-bit · [u64; 32]',
    },
    blindedC: {
      label: trace.blindedC
        ? "blinded_c = c · r^e mod n (sokaistu syöte)"
        : 'blinded_c (sokaistus pois — sama kuin c)',
      words: trace.blindedC ?? ctx.c,
      ring: '2048-bit · [u64; 32]',
    },
    p: {
      label: 'p (alikehämoduli)',
      words: ctx.p,
      ring: '1024-bit · [u64; 16]',
    },
    rModP: {
      label: 'R mod p (Montgomery-vakio)',
      words: ctx.ringP.rModM,
      ring: '1024-bit · [u64; 16]',
    },
  };

  const active = buffers[selectedBuffer];
  const maskHex = '0x' + trace.mask.toString(16).padStart(16, '0');
  const fullHex = wordsToHex(active.words);
  const fullBytes = wordsToBytesBe(active.words);

  return (
    <div className="space-y-4">
      {/* Vakioaikaisen tyhjiön täytön tilanauha */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3">
        <div className="rounded-lg border border-slate-200 bg-white p-3.5">
          <div className="text-xs text-slate-500">Lainabitti (borrow)</div>
          <div className="mt-1 text-lg font-mono font-semibold text-slate-900 tabular-nums">
            {trace.borrow.toString()}{' '}
            <span className="text-xs font-normal text-slate-500">
              {trace.borrow === 1n ? '(m1 < m2 · tyhjiö)' : '(m1 >= m2)'}
            </span>
          </div>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-3.5">
          <div className="text-xs text-slate-500">Bittimaski 0u64.wrapping_sub(borrow)</div>
          <div className="mt-1 text-sm font-mono font-semibold text-slate-900 tabular-nums">
            {maskHex}
          </div>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-3.5">
          <div className="text-xs text-slate-500">Virheinjektio</div>
          <div className="mt-1 text-sm font-mono font-semibold text-slate-900 tabular-nums">
            {trace.faultTarget === 'none'
              ? 'Pois (puhdas ajo)'
              : `Haara ${trace.faultTarget} · bitti ${trace.faultBit}`}
          </div>
        </div>
        <div className="rounded-lg border border-slate-200 bg-white p-3.5">
          <div className="text-xs text-slate-500">Takaisinvarmistus m^e mod n == c</div>
          <div
            className={`mt-1 text-sm font-semibold ${
              trace.forwardOk ? 'text-emerald-700' : 'text-rose-700'
            }`}
          >
            {trace.forwardOk ? '● Täsmää (0 poikkeamaa)' : '▲ Poikkeama havaittu'}
          </div>
        </div>
      </div>

      {/* Puskurivalitsin ja sanajärjestysnäkymä */}
      <div className="rounded-lg border border-slate-200 bg-white p-4">
        <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-slate-200">
          <div className="flex flex-wrap items-center gap-1.5">
            {(Object.keys(buffers) as BufferKey[]).map((key) => (
              <button
                key={key}
                type="button"
                onClick={() => setSelectedBuffer(key)}
                className={`px-2.5 py-1.5 text-xs font-mono rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  selectedBuffer === key
                    ? 'bg-slate-900 text-white'
                    : 'bg-slate-100 text-slate-700 hover:bg-slate-200'
                }`}
              >
                {key}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-md">
            <button
              type="button"
              onClick={() => setViewMode('words')}
              className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                viewMode === 'words' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600'
              }`}
            >
              Sanaketju [u64; {active.words.length}]
            </button>
            <button
              type="button"
              onClick={() => setViewMode('hex')}
              className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                viewMode === 'hex' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600'
              }`}
            >
              Big-Endian HEX ({fullBytes.length}B)
            </button>
          </div>
        </div>

        <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500">
          <span className="font-medium text-slate-800">{active.label}</span>
          <span className="font-mono tabular-nums">
            {active.ring} · Sana 0 = alin 64 bittiä (BE-tavut {fullBytes.length - 8}..
            {fullBytes.length - 1})
          </span>
        </div>

        {viewMode === 'words' ? (
          <div className="mt-3 rounded-lg bg-[#0B0E17] p-3.5 font-mono text-xs text-slate-200 overflow-x-auto">
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-2">
              {Array.from(active.words).map((word, idx) => {
                const beStart = (active.words.length - 1 - idx) * 8;
                const beEnd = beStart + 7;
                return (
                  <div
                    key={idx}
                    className="flex items-center justify-between gap-2 rounded border border-slate-800/90 bg-slate-900/60 px-2.5 py-1.5 tabular-nums"
                  >
                    <span className="text-slate-400">
                      [{idx.toString().padStart(2, '0')}] B{beStart}..{beEnd}
                    </span>
                    <span className="text-cyan-300">
                      0x{word.toString(16).padStart(16, '0')}
                    </span>
                  </div>
                );
              })}
            </div>
          </div>
        ) : (
          <div className="mt-3 rounded-lg bg-[#0B0E17] p-4 font-mono text-xs text-cyan-200 break-all leading-relaxed select-all">
            {fullHex}
          </div>
        )}
      </div>
    </div>
  );
};
