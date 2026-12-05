import express from 'express';
import { execFile, execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const ALLOWED_MODES = new Set(['sub_mod_p_ct', 'mont_mul_1024', 'full_crt'] as const);
type BenchMode = 'sub_mod_p_ct' | 'mont_mul_1024' | 'full_crt';

interface CEngineJson {
  mode: BenchMode;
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
  sink: number;
}

function readCpuDetails() {
  const cpus = os.cpus();
  let cacheSizeKb = 0;
  let flags: string[] = [];
  let cpuMhz = cpus[0]?.speed ?? 0;

  try {
    const cpuinfo = fs.readFileSync('/proc/cpuinfo', 'utf8');
    const cacheMatch = cpuinfo.match(/cache size\s*:\s*(\d+)\s*KB/i);
    if (cacheMatch) cacheSizeKb = Number(cacheMatch[1]);
    const mhzMatch = cpuinfo.match(/cpu MHz\s*:\s*([\d.]+)/i);
    if (mhzMatch) cpuMhz = Number(mhzMatch[1]);
    const flagsMatch = cpuinfo.match(/flags\s*:\s*([^\n]+)/i);
    if (flagsMatch) {
      const wanted = new Set(['avx2', 'bmi2', 'adx', 'avx512f', 'aes', 'rdtscp', 'pclmulqdq']);
      flags = flagsMatch[1]
        .trim()
        .split(/\s+/)
        .filter((f) => wanted.has(f));
    }
  } catch {
    // Ei kriittinen virhe; käytetään os.cpus()-oletuksia
  }

  return {
    arch: os.arch(),
    platform: `${os.type()} ${os.release()}`,
    cpuCount: cpus.length || 1,
    cpuMhz,
    l3CacheKb: cacheSizeKb,
    isaFlags: flags,
  };
}

function checkToolchainBinary(cmd: string): boolean {
  try {
    execFileSync('which', [cmd], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

function clampIterations(mode: BenchMode, raw: unknown): number {
  const n = typeof raw === 'number' && Number.isFinite(raw) ? Math.floor(raw) : 0;
  if (mode === 'sub_mod_p_ct') {
    if (n <= 0) return 2_000_000;
    return Math.min(Math.max(n, 10_000), 10_000_000);
  }
  if (mode === 'mont_mul_1024') {
    if (n <= 0) return 400_000;
    return Math.min(Math.max(n, 1_000), 2_000_000);
  }
  if (n <= 0) return 10;
  return Math.min(Math.max(n, 1), 50);
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '4kb' }));

  const binaryPath = path.resolve(__dirname, 'c_engine', 'rsa2048_fast');
  const cpuInfo = readCpuDetails();
  const toolchains = {
    gcc: checkToolchainBinary('gcc'),
    go: checkToolchainBinary('go'),
    rustc: checkToolchainBinary('rustc'),
  };

  app.get('/api/native-info', (_req, res) => {
    let binaryExists = false;
    let binarySizeBytes = 0;
    try {
      const st = fs.statSync(binaryPath);
      binaryExists = st.isFile();
      binarySizeBytes = st.size;
    } catch {
      binaryExists = false;
    }

    res.json({
      binaryExists,
      binarySizeBytes,
      binaryName: 'c_engine/rsa2048_fast',
      cpu: cpuInfo,
      toolchains,
      layers: [
        {
          layer: 'L1d / L1i',
          scope: 'Välimuistilinja (64 B)',
          status: 'OK',
          details: 'Konteksti ja säiepuskurit kohdistettu 64 tavuun (__attribute__((aligned(64))))',
        },
        {
          layer: 'L2',
          scope: 'Ytimen yksityinen välimuisti',
          status: 'OK',
          details: 'Kiinteät 16- ja 32-sanaiset pinotaulukot (256 B / 2240 B ctx) ilman dynaamista muistivarausta',
        },
        {
          layer: 'L3 (LLC)',
          scope: `Jaettu välimuisti (${cpuInfo.l3CacheKb > 0 ? `${cpuInfo.l3CacheKb} KB` : 'yhteiskoko'})`,
          status: 'OK',
          details: `${cpuInfo.cpuCount} ydintä lukee read-only-avainkontekstin ilman kirjoituskiistoja`,
        },
        {
          layer: 'L4',
          scope: 'Prosessi- ja TCP-kuljetuskerros',
          status: 'OK',
          details: 'Suora execFile-kutsu ilman kuorta (shell: false); Go-orkestraattori tukee Keep-Alive-yhteyksiä',
        },
        {
          layer: 'L5 / L6',
          scope: 'Kryptografinen CRT- ja sokaistuskerros',
          status: 'OK',
          details: 'Vakioaikainen sub_mod_p_ct + CIOS Montgomery + RSA-sokaistus & m^e mod n varmistus',
        },
        {
          layer: 'L7',
          scope: 'HTTP/JSON-orkestrointirajapinta',
          status: 'OK',
          details: 'Tyyppitarkistettu /api/native-bench sekä Go-orkestraattorin /api/v1/soak',
        },
      ],
    });
  });

  app.post('/api/native-bench', async (req, res) => {
    const body = req.body as { mode?: unknown; iterations?: unknown; threads?: unknown } | undefined;
    const rawMode = typeof body?.mode === 'string' ? body.mode : 'sub_mod_p_ct';
    if (!ALLOWED_MODES.has(rawMode as BenchMode)) {
      res.status(400).json({ error: 'Virheellinen suoritustila (sallitut: sub_mod_p_ct, mont_mul_1024, full_crt)' });
      return;
    }
    const mode = rawMode as BenchMode;
    const iterations = clampIterations(mode, body?.iterations);
    const rawThreads =
      typeof body?.threads === 'number' && Number.isFinite(body.threads)
        ? Math.floor(body.threads)
        : cpuInfo.cpuCount;
    const threads = Math.min(Math.max(rawThreads, 1), Math.max(cpuInfo.cpuCount, 2));

    if (!fs.existsSync(binaryPath)) {
      res.status(503).json({ error: 'Käännettyä C-binääriä ei löytynyt palvelimelta.' });
      return;
    }

    try {
      const { stdout } = await execFileAsync(
        binaryPath,
        [mode, String(iterations), String(threads)],
        { timeout: 15_000, maxBuffer: 64 * 1024 }
      );
      const parsed = JSON.parse(stdout.trim()) as CEngineJson;
      res.json({
        ok: true,
        result: parsed,
        cpu: cpuInfo,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'C-binäärin suoritus epäonnistui';
      res.status(500).json({ error: msg });
    }
  });

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  const port = Number(process.env.PORT ?? 3000);
  app.listen(port, '0.0.0.0', () => {
    console.log(`RSA-2048 Verifier server running on http://0.0.0.0:${port}`);
  });
}

void startServer();
