import cargoToml from '../../rsa2048_engine/Cargo.toml?raw';
import readmeMd from '../../rsa2048_engine/README.md?raw';
import libRs from '../../rsa2048_engine/src/lib.rs?raw';
import mainRs from '../../rsa2048_engine/src/main.rs?raw';
import wordsRs from '../../rsa2048_engine/src/words.rs?raw';
import montgomeryRs from '../../rsa2048_engine/src/montgomery.rs?raw';
import gateRs from '../../rsa2048_engine/src/gate.rs?raw';
import crtRs from '../../rsa2048_engine/src/crt.rs?raw';
import vectorsRs from '../../rsa2048_engine/src/vectors.rs?raw';
import verifyRs from '../../rsa2048_engine/src/verify.rs?raw';
import reportRs from '../../rsa2048_engine/src/report.rs?raw';

export interface RustSourceFile {
  path: string;
  title: string;
  role: string;
  content: string;
}

export const RUST_CRATE_FILES: RustSourceFile[] = [
  {
    path: 'Cargo.toml',
    title: 'Cargo.toml',
    role: 'Projektin määrittely ilman ulkoisia riippuvuuksia (ARM64/Termux-profiili)',
    content: cargoToml,
  },
  {
    path: 'src/words.rs',
    title: 'src/words.rs',
    role: 'Kiinteät [u64; 16] / [u64; 32] -sanaketjut, BE<->LE-koodekki ja sub_mod_p_ct',
    content: wordsRs,
  },
  {
    path: 'src/montgomery.rs',
    title: 'src/montgomery.rs',
    role: 'Vakioaikainen CIOS REDC -kertolasku ja Montgomery Ladder -potenssiinkorotus',
    content: montgomeryRs,
  },
  {
    path: 'src/gate.rs',
    title: 'src/gate.rs',
    role: 'Kehä–parametri-kytkentäportti (dp, dq, q_inv, 0 <= c < n, Montgomery-vakiot)',
    content: gateRs,
  },
  {
    path: 'src/crt.rs',
    title: 'src/crt.rs',
    role: 'Garnerin CRT-yhdistäminen, 1 bitin virheinjektio ja takaisinvarmistus m^e mod n',
    content: crtRs,
  },
  {
    path: 'src/verify.rs',
    title: 'src/verify.rs',
    role: 'Murtumakohdat 1–5, rajasyötetestit (0, 1, p-1, q-1, n-1) ja soak-ajuri',
    content: verifyRs,
  },
  {
    path: 'src/report.rs',
    title: 'src/report.rs',
    role: 'Suomenkielinen jäsennetty raportti ja riippuvuudeton JSON-serialisointi',
    content: reportRs,
  },
  {
    path: 'src/vectors.rs',
    title: 'src/vectors.rs',
    role: 'Sisäänrakennetut varmennetut RSA-2048-testiprofiilit',
    content: vectorsRs,
  },
  {
    path: 'src/lib.rs',
    title: 'src/lib.rs',
    role: 'Kirjastorajapinta ja integraatiotestit (cargo test)',
    content: libRs,
  },
  {
    path: 'src/main.rs',
    title: 'src/main.rs',
    role: 'Termux CLI -käyttöliittymä (--profile, --group, --iterations, --fault, --format)',
    content: mainRs,
  },
  {
    path: 'README.md',
    title: 'README.md',
    role: 'Kääntö- ja ajo-ohjeet Termux/ARM64-ympäristöön',
    content: readmeMd,
  },
];

/**
 * Luo itsepakkautuvan Termux-asennusskriptin (.sh), joka kirjoittaa koko
 * rsa2048_engine-hakemiston levyllesi ja on heti valmis komennolle `cargo build --release`.
 */
export function buildTermuxBundleScript(): string {
  const lines: string[] = [
    '#!/usr/bin/env bash',
    'set -euo pipefail',
    '',
    'mkdir -p rsa2048_engine/src',
    '',
  ];

  for (const file of RUST_CRATE_FILES) {
    lines.push(`cat <<'__RSA2048_EOF__' > "rsa2048_engine/${file.path}"`);
    lines.push(file.content.replace(/\n$/, ''));
    lines.push('__RSA2048_EOF__');
    lines.push('');
  }

  lines.push('echo "Luotu rsa2048_engine/. Aja seuraavaksi:"');
  lines.push('echo "  cd rsa2048_engine && cargo test && cargo build --release"');
  return lines.join('\n');
}
