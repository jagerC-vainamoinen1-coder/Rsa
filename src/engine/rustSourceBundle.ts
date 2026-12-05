import cargoToml from '../../rsa2048_engine/Cargo.toml?raw';
import readmeMd from '../../rsa2048_engine/README.md?raw';
import libRs from '../../rsa2048_engine/src/lib.rs?raw';
import mainRs from '../../rsa2048_engine/src/main.rs?raw';
import wordsRs from '../../rsa2048_engine/src/words.rs?raw';
import montgomeryRs from '../../rsa2048_engine/src/montgomery.rs?raw';
import gateRs from '../../rsa2048_engine/src/gate.rs?raw';
import crtRs from '../../rsa2048_engine/src/crt.rs?raw';
import blindingRs from '../../rsa2048_engine/src/blinding.rs?raw';
import vectorsRs from '../../rsa2048_engine/src/vectors.rs?raw';
import verifyRs from '../../rsa2048_engine/src/verify.rs?raw';
import reportRs from '../../rsa2048_engine/src/report.rs?raw';
import fastC from '../../c_engine/rsa2048_fast.c?raw';
import goMod from '../../go_orchestrator/go.mod?raw';
import goMain from '../../go_orchestrator/main.go?raw';

export interface RustSourceFile {
  path: string;
  title: string;
  role: string;
  content: string;
}

export const C_AND_GO_FILES: RustSourceFile[] = [
  {
    path: 'c_engine/rsa2048_fast.c',
    title: 'c_engine/rsa2048_fast.c',
    role: 'GCC/Clang C11 -moottori: __uint128_t REDC, 64B L1-kohdistus ja RDTSCP ns-mittaus',
    content: fastC,
  },
  {
    path: 'go_orchestrator/go.mod',
    title: 'go_orchestrator/go.mod',
    role: 'Go 1.22 -moduuli ilman ulkoisia riippuvuuksia',
    content: goMod,
  },
  {
    path: 'go_orchestrator/main.go',
    title: 'go_orchestrator/main.go',
    role: 'Natiivi Go-orkestraattori: sirpaloidut worker-poolit, L1–L7-tarkistus ja HTTP-rajapinta',
    content: goMain,
  },
];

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
    path: 'src/blinding.rs',
    title: 'src/blinding.rs',
    role: 'RSA-sokaistus (c*r^e mod n) ja 2048-bit binäärinen modulaarikäänteisluku',
    content: blindingRs,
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
 * Luo itsepakkautuvan Termux/Linux-asennusskriptin (.sh), joka kirjoittaa Rust-ytimen,
 * C-moottorin sekä Go-orkestraattorin ja kääntää ne natiivibinääreiksi.
 */
export function buildTermuxBundleScript(): string {
  const lines: string[] = [
    '#!/usr/bin/env bash',
    'set -euo pipefail',
    '',
    'mkdir -p rsa2048_engine/src c_engine go_orchestrator',
    '',
  ];

  for (const file of RUST_CRATE_FILES) {
    lines.push(`cat <<'__RSA2048_EOF__' > "rsa2048_engine/${file.path}"`);
    lines.push(file.content.replace(/\n$/, ''));
    lines.push('__RSA2048_EOF__');
    lines.push('');
  }

  for (const file of C_AND_GO_FILES) {
    lines.push(`cat <<'__RSA2048_EOF__' > "${file.path}"`);
    lines.push(file.content.replace(/\n$/, ''));
    lines.push('__RSA2048_EOF__');
    lines.push('');
  }

  lines.push('echo "Luotu rsa2048_engine/, c_engine/ ja go_orchestrator/."');
  lines.push('echo "  C-binääri:  gcc -O3 -march=native -pthread c_engine/rsa2048_fast.c -o c_engine/rsa2048_fast"');
  lines.push('echo "  Go-binääri: (cd go_orchestrator && go build -ldflags=\\"-s -w\\" -o rsa2048-orch .)"');
  lines.push('echo "  Rust:       (cd rsa2048_engine && cargo test && cargo build --release)"');
  return lines.join('\n');
}
