import React, { useState } from 'react';
import { ValidatedRsaContext } from '../engine/gate';
import { VerificationReport } from '../engine/verify';
import { wordsToHex } from '../engine/words';

interface PipelineMechanicsProps {
  report: VerificationReport | null;
  ctx: ValidatedRsaContext | null;
}

function shortHex(words: BigUint64Array | null): string {
  if (!words) return '—';
  const hex = wordsToHex(words);
  if (hex.length <= 36) return `0x${hex}`;
  return `0x${hex.slice(0, 16)}...${hex.slice(-16)}`;
}

export const PipelineMechanics: React.FC<PipelineMechanicsProps> = ({ report, ctx }) => {
  const [selectedStage, setSelectedStage] = useState<number>(1);

  if (!report || !ctx) {
    return (
      <div className="rounded-lg border border-slate-200 bg-white p-6 text-sm text-slate-500">
        Aja verifiointi tai korjaa kytkentäportin parametrit tarkastellaksesi 6-vaiheista
        laskentapolkua ja vakioaikaisuuden Welch t -mittausta.
      </div>
    );
  }

  const trace = report.activeTrace;
  const welch = report.welch;
  const maskHex = `0x${trace.mask.toString(16).padStart(16, '0')}`;
  const faultActive = trace.faultTarget !== 'none';

  const stages = [
    {
      id: 1,
      code: '01',
      title: 'Portti & Sokaistus',
      formula: trace.blindingEnabled ? "c' = c · r^e mod n" : 'c_in = c (ei sokaistusta)',
      ring: 'Z/nZ · [u64; 32]',
      statusOk: true,
      statusText: trace.blindingEnabled ? '● Sokaistu' : 'Suora c',
      primaryLabel: trace.blindingEnabled ? "Sokaistu lohko c'" : 'Syötelohko c',
      primaryVal: trace.blindingEnabled ? shortHex(trace.blindedC) : shortHex(ctx.c),
      secondaryLabel: 'Alkuperäinen syöte c',
      secondaryVal: shortHex(ctx.c),
      detail: trace.blindingEnabled
        ? 'Satunnainen kääntyvä sokaistuskerroin r ∈ (Z/nZ)* piilottaa syötteen CRT-haaroilta ja kerrotaan pois lopussa kertoimella r⁻¹ mod n.'
        : 'Suora syöte c viedään vahvistusportin (0 <= c < n) jälkeen sellaisenaan CRT-alikehäredusointiin.',
    },
    {
      id: 2,
      code: '02',
      title: 'Alikehäredusointi',
      formula: "c_p = c' mod p · c_q = c' mod q",
      ring: 'Z/pZ, Z/qZ · [u64; 16]',
      statusOk: true,
      statusText: '● 1024-bit',
      primaryLabel: 'c_p = c mod p',
      primaryVal: shortHex(trace.cModP),
      secondaryLabel: 'c_q = c mod q',
      secondaryVal: shortHex(trace.cModQ),
      detail:
        '2048-bittinen lohko jaetaan kahteen 16-sanaiseen [u64; 16] alikehään ilman ehtohaaroja ennen eksponentiaatiota.',
    },
    {
      id: 3,
      code: '03',
      title: 'Montgomery Ladder',
      formula: 'm1 = c_p^dp mod p · m2 = c_q^dq mod q',
      ring: 'REDC CIOS · [u64; 16]',
      statusOk: !faultActive,
      statusText: faultActive ? `▲ Bitti ${trace.faultBit} (${trace.faultTarget})` : '● Vakioaikainen',
      primaryLabel: 'm1 (haara Z/pZ)',
      primaryVal: shortHex(trace.m1Effective),
      secondaryLabel: 'm2 (haara Z/qZ)',
      secondaryVal: shortHex(trace.m2Effective),
      detail: faultActive
        ? `Haaran ${trace.faultTarget} bittiin ${trace.faultBit} injektoitiin 1 bitin virhe Montgomery Ladder -laskennan jälkeen takaisinvarmistuksen testaamiseksi.`
        : 'Jokainen eksponentin bitti suorittaa täsmälleen yhden Montgomery-kerto- ja neliöintiparin sekä vakioaikaisen ct_select-valinnan.',
    },
    {
      id: 4,
      code: '04',
      title: 'Tyhjiön +p-täyttö',
      formula: 'diff = (m1 - m2) + (p & 0u64.wrapping_sub(borrow))',
      ring: 'Z/pZ · [u64; 16]',
      statusOk: true,
      statusText: trace.borrow === 1n ? '● borrow=1 (+p)' : '● borrow=0',
      primaryLabel: 'diff_filled',
      primaryVal: shortHex(trace.diffFilled),
      secondaryLabel: 'Lainamaski',
      secondaryVal: `${maskHex} (borrow=${trace.borrow.toString()})`,
      detail:
        'Negatiivinen erotus (m1 < m2) kompensoidaan bitittäisellä AND-maskilla ilman ehdollista hyppyä (if/else), mikä pitää suoritusaikajäljen tasaisena.',
    },
    {
      id: 5,
      code: '05',
      title: 'Garner CRT & Poisto',
      formula: trace.blindingEnabled
        ? "m' = m2 + h·q · m = m'·r⁻¹ mod n"
        : 'h = q_inv·diff mod p · m = m2 + h·q',
      ring: 'Z/nZ · [u64; 32]',
      statusOk: true,
      statusText: '● 2048-bit',
      primaryLabel: 'h = (q_inv · diff) mod p',
      primaryVal: shortHex(trace.h),
      secondaryLabel: 'Palautettu viesti m',
      secondaryVal: shortHex(trace.m),
      detail: trace.blindingEnabled
        ? 'Garnerin CRT-yhdistäminen palauttaa sokaistun selkotekstin m\', josta sokaistus poistetaan binäärisen GCD-käänteisluvun r⁻¹ mod n avulla.'
        : 'Garnerin kaava yhdistää 16-sanaiset alikehätulokset takaisin 32-sanaiseksi 2048-bittiseksi sanaketjuksi m.',
    },
    {
      id: 6,
      code: '06',
      title: 'Takaisinvarmistus',
      formula: 'c_check = m^e mod n == c',
      ring: 'Z/nZ · [u64; 32]',
      statusOk: trace.forwardOk,
      statusText: trace.forwardOk ? '● Täsmää c:hen' : '▲ Virhe havaittu',
      primaryLabel: 'm^e mod n',
      primaryVal: shortHex(trace.forwardCheckC),
      secondaryLabel: 'Alkuperäinen c',
      secondaryVal: shortHex(ctx.c),
      detail: trace.forwardOk
        ? 'Julkisen eksponentin takaisinlaskenta vastaa syötettä c: CRT-tulos on matemaattisesti eheä eikä Bellcore-tyyppistä haara- tai siirtovirhettä esiintynyt.'
        : 'm^e mod n poikkeaa syötteestä c! Laskentaketju havaitsi injektoidun bittivirheen tai kehäpoikkeaman ja esti viallisen tuloksen vapauttamisen.',
    },
  ];

  const activeStage = stages.find((s) => s.id === selectedStage) ?? stages[0];
  const absT = Math.abs(welch.tStatistic);
  const tBarPct = Math.min(100, (absT / 6.0) * 100);
  const thresholdPct = (4.5 / 6.0) * 100;
  const deltaUs = Math.abs(welch.meanVacuumUs - welch.meanNormalUs);

  return (
    <div className="space-y-4">
      {/* 6-vaiheinen kiinteän polun mekaniikkakaavio */}
      <div className="rounded-lg border border-slate-200 bg-white p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-slate-900">
              6-vaiheinen kiinteän polun CRT-ketju
            </h3>
            <p className="text-xs text-slate-500 mt-0.5">
              Valitse vaihe nähdäksesi rekisterimuunnoksen ja krypto-invariantin aktiivisesta ajosta
            </p>
          </div>
          <div className="text-xs font-mono text-slate-600 tabular-nums">
            {trace.blindingEnabled ? 'RSA-sokaistus: PÄÄLLÄ' : 'RSA-sokaistus: POIS'} ·{' '}
            {faultActive ? `Virhe: ${trace.faultTarget}[${trace.faultBit}]` : 'Puhdas ketju'}
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-2.5">
          {stages.map((st) => {
            const isSelected = st.id === activeStage.id;
            return (
              <button
                key={st.id}
                type="button"
                onClick={() => setSelectedStage(st.id)}
                className={`text-left rounded-md border p-3 transition-colors cursor-pointer ${
                  isSelected
                    ? 'border-blue-600 bg-blue-50/70'
                    : 'border-slate-200 bg-slate-50/50 hover:bg-slate-50'
                }`}
              >
                <div className="flex items-center justify-between gap-1 text-[11px] font-mono">
                  <span className="font-semibold text-slate-500">{st.code}.</span>
                  <span
                    className={`font-sans font-semibold whitespace-nowrap ${
                      st.statusOk ? 'text-emerald-700' : 'text-amber-700'
                    }`}
                  >
                    {st.statusText}
                  </span>
                </div>
                <div className="mt-1.5 text-xs font-semibold text-slate-900">{st.title}</div>
                <div className="mt-1 text-[11px] font-mono text-slate-500 truncate">
                  {st.ring}
                </div>
              </button>
            );
          })}
        </div>

        {/* Valitun vaiheen yksityiskohdat */}
        <div className="rounded-md border border-slate-200 bg-slate-50/60 p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200/80 pb-2.5">
            <div className="text-sm font-semibold text-slate-900">
              Vaihe {activeStage.code}: {activeStage.title}
            </div>
            <code className="text-xs font-mono text-blue-700 bg-white border border-slate-200 px-2 py-0.5 rounded">
              {activeStage.formula}
            </code>
          </div>

          <p className="text-xs text-slate-600 leading-relaxed">{activeStage.detail}</p>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs font-mono tabular-nums">
            <div className="rounded border border-slate-200 bg-white p-2.5">
              <div className="text-slate-500 font-sans">{activeStage.primaryLabel}</div>
              <div className="mt-1 text-slate-900 font-semibold break-all">
                {activeStage.primaryVal}
              </div>
            </div>
            <div className="rounded border border-slate-200 bg-white p-2.5">
              <div className="text-slate-500 font-sans">{activeStage.secondaryLabel}</div>
              <div className="mt-1 text-slate-900 font-semibold break-all">
                {activeStage.secondaryVal}
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Dudect-tyylinen Welch's t-testi */}
      <div className="rounded-lg border border-slate-200 bg-white p-4 space-y-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-slate-900">
              Vakioaikaisuuden Welch t -ajoitustesti (sub_mod_p_ct)
            </h3>
            <p className="text-xs text-slate-500 mt-0.5">
              Vertaa lomitettuja Tyhjiö (m1 &lt; m2, lainabitti=1) ja Normaali (m1 &ge; m2,
              lainabitti=0) -ajoja sivukanavavuodon havaitsemiseksi
            </p>
          </div>
          <span
            className={`text-xs font-semibold whitespace-nowrap ${
              welch.constantTimeOk ? 'text-emerald-700' : 'text-amber-700'
            }`}
          >
            {welch.constantTimeOk
              ? '● Vakioaikainen (|t| < 4.5)'
              : '▲ Ajoituspoikkeama / JIT-kohina (|t| >= 4.5)'}
          </span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3 text-xs font-mono tabular-nums">
          <div className="rounded border border-slate-200 bg-slate-50 p-3">
            <div className="text-slate-500 font-sans">Welch |t|-arvo (raja 4.5)</div>
            <div className="mt-1 text-lg font-semibold text-slate-900">
              {absT.toFixed(3)}
            </div>
            <div className="text-slate-500 mt-0.5">{welch.samplesPerClass} näytettä / luokka</div>
          </div>

          <div className="rounded border border-slate-200 bg-slate-50 p-3">
            <div className="text-slate-500 font-sans">Tyhjiö-keskiarvo (borrow=1)</div>
            <div className="mt-1 text-lg font-semibold text-slate-900">
              {welch.meanVacuumUs.toFixed(3)} µs
            </div>
            <div className="text-slate-500 mt-0.5">0u64.wrapping_sub(1) = 0xFF..FF</div>
          </div>

          <div className="rounded border border-slate-200 bg-slate-50 p-3">
            <div className="text-slate-500 font-sans">Normaali-keskiarvo (borrow=0)</div>
            <div className="mt-1 text-lg font-semibold text-slate-900">
              {welch.meanNormalUs.toFixed(3)} µs
            </div>
            <div className="text-slate-500 mt-0.5">0u64.wrapping_sub(0) = 0x00..00</div>
          </div>

          <div className="rounded border border-slate-200 bg-slate-50 p-3">
            <div className="text-slate-500 font-sans">Luokkien erotus |Δ|</div>
            <div className="mt-1 text-lg font-semibold text-slate-900">
              {deltaUs.toFixed(3)} µs
            </div>
            <div className="text-slate-500 mt-0.5">Etumerkillinen t = {welch.tStatistic.toFixed(3)}</div>
          </div>
        </div>

        {/* Kynnysarvomittari |t| vs 4.5 */}
        <div className="space-y-1.5">
          <div className="flex items-center justify-between text-[11px] font-mono text-slate-500 tabular-nums">
            <span>|t| = 0.0</span>
            <span>Dudect-kynnys |t| = 4.5</span>
            <span>6.0+</span>
          </div>
          <div className="relative h-2.5 w-full rounded bg-slate-100 overflow-hidden">
            <div
              className={`h-full transition-all ${
                welch.constantTimeOk ? 'bg-emerald-600' : 'bg-amber-500'
              }`}
              style={{ width: `${tBarPct}%` }}
            />
            <div
              className="absolute top-0 bottom-0 w-0.5 bg-slate-900"
              style={{ left: `${thresholdPct}%` }}
              title="Dudect-kynnys 4.5"
            />
          </div>
          <p className="text-[11px] text-slate-500">
            Huomio: selaimen V8/JIT-kääntäjä ja roskienkeruu (GC) voivat aiheuttaa ajoittaista
            mikrosekuntikohinaa; natiivi Termux Rust-ydin ajaa saman testin ilman roskienkeruuta
            komennolla <code className="font-mono text-slate-700">cargo run --release</code>.
          </p>
        </div>
      </div>
    </div>
  );
};
