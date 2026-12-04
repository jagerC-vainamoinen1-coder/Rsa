import React, { useState } from 'react';
import { Check, Copy, Download } from 'lucide-react';
import { RUST_CRATE_FILES, buildTermuxBundleScript } from '../engine/rustSourceBundle';

export const RustCrateViewer: React.FC = () => {
  const [selectedPath, setSelectedPath] = useState<string>(RUST_CRATE_FILES[1].path);
  const [copied, setCopied] = useState(false);

  const activeFile =
    RUST_CRATE_FILES.find((f) => f.path === selectedPath) ?? RUST_CRATE_FILES[0];

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(activeFile.content);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  const handleDownloadTermuxScript = () => {
    const script = buildTermuxBundleScript();
    const blob = new Blob([script], { type: 'text/x-shellscript;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'install_rsa2048_engine_termux.sh';
    a.click();
    URL.revokeObjectURL(url);
  };

  const lines = activeFile.content.split('\n');

  return (
    <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-4 px-4 py-3 border-b border-slate-200 bg-slate-50/70">
        <div>
          <h3 className="text-sm font-semibold text-slate-900">
            Natiivi Termux / ARM64 Rust-ydinprojekti (rsa2048_engine)
          </h3>
          <p className="text-xs text-slate-500 mt-0.5">
            Nolla ulkoista crate-riippuvuutta · Käännettävissä suoraan komennolla cargo build --release
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border border-slate-200 bg-white text-slate-700 hover:bg-slate-100 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            {copied ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
            <span>{copied ? 'Kopioitu' : 'Kopioi tiedosto'}</span>
          </button>
          <button
            type="button"
            onClick={handleDownloadTermuxScript}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md bg-slate-900 text-white hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Lataa Termux-skripti (.sh)</span>
          </button>
        </div>
      </div>

      {/* Tiedostovälilehdet */}
      <div className="flex items-center gap-1 px-3 py-2 border-b border-slate-200 overflow-x-auto bg-white">
        {RUST_CRATE_FILES.map((file) => (
          <button
            key={file.path}
            type="button"
            onClick={() => setSelectedPath(file.path)}
            className={`px-2.5 py-1 text-xs font-mono rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              file.path === activeFile.path
                ? 'bg-blue-50 text-blue-700 font-medium'
                : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
            }`}
          >
            {file.title}
          </button>
        ))}
      </div>

      <div className="px-4 py-2 bg-slate-50 border-b border-slate-200 text-xs text-slate-600 flex flex-wrap items-center justify-between gap-2">
        <span>{activeFile.role}</span>
        <span className="font-mono text-slate-500 tabular-nums">{lines.length} riviä</span>
      </div>

      {/* Koodinäkymä */}
      <div className="bg-[#0B0E17] text-slate-200 font-mono text-xs overflow-auto max-h-[460px] p-4 leading-relaxed">
        <table className="w-full border-collapse">
          <tbody>
            {lines.map((line, idx) => (
              <tr key={idx} className="hover:bg-slate-800/40">
                <td className="select-none pr-4 text-right text-slate-500 w-10 align-top tabular-nums">
                  {idx + 1}
                </td>
                <td className="whitespace-pre text-slate-100">{line}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
