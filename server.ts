import express from 'express';
import http from 'http';
import path from 'path';
import fs from 'fs';
import crypto from 'crypto';
import { spawn, execFile, ChildProcess } from 'child_process';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
app.use(express.json({ limit: '1mb' }));

const PORT = parseInt(process.env.PORT || '3000', 10);
const C_SERVER_PORT = 8899;
const C_SERVER_DIR = path.resolve(__dirname, 'c_server');
const SHE_BIN = path.resolve(C_SERVER_DIR, 'she');
const LEGACY_BIN = path.resolve(C_SERVER_DIR, 'c_lighttpd');
const C_SERVER_WWW = path.resolve(C_SERVER_DIR, 'www');

// ----------------- Studio Control-Plane Auth -----------------

const SESSION_SECRET = process.env.SESSION_SECRET?.trim() || crypto.randomBytes(32).toString('hex');
const ENV_ADMIN_PASSCODE = process.env.STUDIO_ADMIN_PASSCODE?.trim() || '';

interface StoredPasscodeHash {
  salt: string;
  hash: string;
}

let runtimePasscodeHash: StoredPasscodeHash | null = ENV_ADMIN_PASSCODE
  ? hashPasscode(ENV_ADMIN_PASSCODE)
  : null;

function hashPasscode(passcode: string): StoredPasscodeHash {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(passcode, salt, 32).toString('hex');
  return { salt, hash };
}

function verifyPasscode(passcode: string, stored: StoredPasscodeHash): boolean {
  const derived = crypto.scryptSync(passcode, stored.salt, 32);
  const expected = Buffer.from(stored.hash, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function issueSessionToken(): string {
  const payload = Buffer.from(
    JSON.stringify({
      iat: Date.now(),
      exp: Date.now() + 24 * 60 * 60 * 1000,
      jti: crypto.randomBytes(12).toString('hex'),
    })
  ).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function verifySessionToken(authHeader: string | undefined): boolean {
  if (!authHeader || !authHeader.startsWith('Bearer ')) return false;
  const token = authHeader.slice(7).trim();
  const dot = token.indexOf('.');
  if (dot <= 0) return false;
  const payload = token.slice(0, dot);
  const sig = token.slice(dot + 1);
  if (!payload || !sig) return false;

  const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest();
  let providedSig: Buffer;
  try {
    providedSig = Buffer.from(sig, 'base64url');
  } catch {
    return false;
  }
  if (providedSig.length !== expectedSig.length || !crypto.timingSafeEqual(providedSig, expectedSig)) {
    return false;
  }
  try {
    const parsed = JSON.parse(Buffer.from(payload, 'base64url').toString('utf-8'));
    return typeof parsed.exp === 'number' && parsed.exp > Date.now();
  } catch {
    return false;
  }
}

const AUTH_WINDOW_MS = 5 * 60 * 1000;
const AUTH_MAX_FAILURES = 10;
const authAttempts = new Map<string, { count: number; resetAt: number }>();

function getAuthClientKey(req: express.Request): string {
  return req.socket?.remoteAddress || req.ip || 'unknown';
}

function isLocalLoopbackRequest(req: express.Request): boolean {
  if (req.headers['x-forwarded-for'] || req.headers.forwarded) {
    return false;
  }
  const addr = req.socket?.remoteAddress || '';
  return addr === '127.0.0.1' || addr === '::1' || addr === '::ffff:127.0.0.1';
}

function checkAuthRateLimit(req: express.Request, res: express.Response): boolean {
  const now = Date.now();
  if (authAttempts.size > 1024) {
    for (const [k, v] of authAttempts.entries()) {
      if (v.resetAt <= now) authAttempts.delete(k);
    }
  }
  const key = getAuthClientKey(req);
  const rec = authAttempts.get(key);
  if (rec && rec.resetAt > now && rec.count >= AUTH_MAX_FAILURES) {
    const retryAfterSec = Math.max(1, Math.ceil((rec.resetAt - now) / 1000));
    res.setHeader('Retry-After', String(retryAfterSec));
    res.status(429).json({ error: `Too many authentication attempts. Try again in ${retryAfterSec}s.` });
    return false;
  }
  return true;
}

function recordAuthFailure(req: express.Request) {
  const now = Date.now();
  const key = getAuthClientKey(req);
  const rec = authAttempts.get(key);
  if (!rec || rec.resetAt <= now) {
    authAttempts.set(key, { count: 1, resetAt: now + AUTH_WINDOW_MS });
  } else {
    rec.count += 1;
  }
}

function clearAuthFailures(req: express.Request) {
  authAttempts.delete(getAuthClientKey(req));
}

function requireStudioAuth(req: express.Request, res: express.Response, next: express.NextFunction) {
  if (!runtimePasscodeHash) {
    return res.status(401).json({
      error: 'Studio admin passcode is not configured yet. Complete one-time setup first.',
      configured: false,
    });
  }
  if (!verifySessionToken(req.headers.authorization)) {
    return res.status(401).json({
      error: 'Studio authentication required',
      configured: true,
    });
  }
  next();
}

app.get('/api/studio-auth/status', (req, res) => {
  res.json({
    configured: Boolean(runtimePasscodeHash),
    authenticated: Boolean(runtimePasscodeHash && verifySessionToken(req.headers.authorization)),
    envConfigured: Boolean(ENV_ADMIN_PASSCODE),
    localSetupAllowed: !runtimePasscodeHash && isLocalLoopbackRequest(req),
  });
});

app.post('/api/studio-auth/setup', (req, res) => {
  if (!checkAuthRateLimit(req, res)) return;
  if (runtimePasscodeHash) {
    return res.status(409).json({ error: 'Studio passcode is already configured' });
  }
  if (!isLocalLoopbackRequest(req)) {
    recordAuthFailure(req);
    return res.status(403).json({
      error: 'Web passcode initialization is restricted to localhost. Set STUDIO_ADMIN_PASSCODE in the server environment.',
    });
  }
  const passcode = typeof req.body?.passcode === 'string' ? req.body.passcode.trim() : '';
  if (passcode.length < 12 || passcode.length > 128) {
    recordAuthFailure(req);
    return res.status(400).json({ error: 'Passcode must be between 12 and 128 characters' });
  }
  runtimePasscodeHash = hashPasscode(passcode);
  clearAuthFailures(req);
  appendLog('Configured Studio control-plane passcode');
  res.json({ token: issueSessionToken(), configured: true, authenticated: true });
});

app.post('/api/studio-auth/login', (req, res) => {
  if (!checkAuthRateLimit(req, res)) return;
  if (!runtimePasscodeHash) {
    return res.status(400).json({ error: 'Studio passcode has not been initialized yet' });
  }
  const passcode = typeof req.body?.passcode === 'string' ? req.body.passcode.trim() : '';
  if (!passcode || !verifyPasscode(passcode, runtimePasscodeHash)) {
    recordAuthFailure(req);
    return res.status(401).json({ error: 'Invalid Studio passcode' });
  }
  clearAuthFailures(req);
  res.json({ token: issueSessionToken(), configured: true, authenticated: true });
});

// ----------------- C Engine Process Management -----------------

function getCServerBin(): string {
  if (fs.existsSync(SHE_BIN)) return SHE_BIN;
  if (fs.existsSync(LEGACY_BIN)) return LEGACY_BIN;
  return SHE_BIN;
}

let cServerProcess: ChildProcess | null = null;
let cServerStartTime: number | null = null;
let cServerLogs: string[] = [];

function appendLog(line: string) {
  const timestamp = new Date().toISOString().substring(11, 19);
  cServerLogs.push(`[${timestamp}] ${line}`);
  if (cServerLogs.length > 200) {
    cServerLogs.shift();
  }
}

function ensureCompiled(): Promise<{ success: boolean; output: string }> {
  return new Promise((resolve) => {
    execFile('make', ['-C', C_SERVER_DIR, '-j4'], { maxBuffer: 4 * 1024 * 1024 }, (err, stdout, stderr) => {
      const output = (stdout || '') + '\n' + (stderr || '');
      const bin = getCServerBin();
      if (fs.existsSync(bin)) {
        try {
          fs.chmodSync(bin, 0o755);
        } catch (e) {}
      }
      resolve({ success: !err && fs.existsSync(bin), output });
    });
  });
}

function startCServerProcess(port = C_SERVER_PORT): Promise<boolean> {
  return new Promise((resolve) => {
    if (cServerProcess && !cServerProcess.killed) {
      return resolve(true);
    }

    const bin = getCServerBin();
    if (fs.existsSync(bin)) {
      try {
        fs.chmodSync(bin, 0o755);
      } catch (e) {}
      launchProcess(port, resolve);
    } else {
      appendLog('Binary not found, compiling SHE engine before starting...');
      ensureCompiled().then(({ success, output }) => {
        appendLog(output.trim());
        if (!success) return resolve(false);
        launchProcess(port, resolve);
      });
    }
  });
}

function launchProcess(port: number, resolve: (val: boolean) => void) {
  try {
    const bin = getCServerBin();
    if (fs.existsSync(bin)) {
      try {
        fs.chmodSync(bin, 0o755);
      } catch (e) {}
    }
    const confFile = path.resolve(C_SERVER_DIR, 'she.conf');
    const args = ['-p', port.toString(), '-d', C_SERVER_WWW, '-v'];
    if (fs.existsSync(confFile)) {
      args.unshift('-c', confFile);
    }

    cServerProcess = spawn(bin, args, {
      cwd: C_SERVER_DIR,
    });

    cServerStartTime = Date.now();
    appendLog(`Spawned SHE (Secure HTTP Engine) PID ${cServerProcess.pid} on port ${port}`);

    cServerProcess.stdout?.on('data', (data) => {
      const str = data.toString();
      str.split('\n').filter((l: string) => l.trim()).forEach((l: string) => appendLog(l));
    });

    cServerProcess.stderr?.on('data', (data) => {
      const str = data.toString();
      str.split('\n').filter((l: string) => l.trim()).forEach((l: string) => appendLog(`[STDERR] ${l}`));
    });

    cServerProcess.on('error', (err) => {
      appendLog(`Process error: ${err.message}`);
      cServerProcess = null;
      cServerStartTime = null;
    });

    cServerProcess.on('exit', (code, signal) => {
      appendLog(`Process exited with code ${code}, signal ${signal}`);
      cServerProcess = null;
      cServerStartTime = null;
    });

    // Wait slightly for socket bind
    setTimeout(() => {
      resolve(true);
    }, 400);
  } catch (err: any) {
    appendLog(`Failed to spawn: ${err.message}`);
    resolve(false);
  }
}

function stopCServerProcess(): Promise<boolean> {
  return new Promise((resolve) => {
    if (!cServerProcess) return resolve(true);
    appendLog(`Sending SIGTERM to PID ${cServerProcess.pid}`);
    cServerProcess.kill('SIGTERM');

    const timeout = setTimeout(() => {
      if (cServerProcess && !cServerProcess.killed) {
        cServerProcess.kill('SIGKILL');
      }
      cServerProcess = null;
      cServerStartTime = null;
      resolve(true);
    }, 1500);

    cServerProcess.on('exit', () => {
      clearTimeout(timeout);
      cServerProcess = null;
      cServerStartTime = null;
      resolve(true);
    });
  });
}

// ----------------- API Endpoints -----------------

app.get('/api/c-server/status', (req, res) => {
  const isRunning = Boolean(cServerProcess && !cServerProcess.killed);
  const bin = getCServerBin();
  const binaryExists = fs.existsSync(bin);
  const uptime = isRunning && cServerStartTime ? Math.floor((Date.now() - cServerStartTime) / 1000) : 0;
  const isAuthed = Boolean(runtimePasscodeHash && verifySessionToken(req.headers.authorization));

  if (!isAuthed) {
    return res.json({
      isRunning,
      binaryExists,
      engine: 'SHE (Secure HTTP Engine)',
      port: C_SERVER_PORT,
      uptime,
    });
  }

  res.json({
    isRunning,
    binaryExists,
    engine: 'SHE (Secure HTTP Engine)',
    pid: isRunning ? cServerProcess?.pid : null,
    port: C_SERVER_PORT,
    uptime,
    docRoot: C_SERVER_WWW,
    cAuthConfigured: Boolean(process.env.SHE_AUTH_USER && process.env.SHE_AUTH_PASS),
    logs: cServerLogs.slice(-50),
  });
});

app.post('/api/c-server/start', requireStudioAuth, async (_req, res) => {
  const success = await startCServerProcess();
  res.json({
    success,
    isRunning: Boolean(cServerProcess && !cServerProcess.killed),
    pid: cServerProcess?.pid || null,
  });
});

app.post('/api/c-server/stop', requireStudioAuth, async (_req, res) => {
  await stopCServerProcess();
  res.json({ success: true, isRunning: false });
});

app.post('/api/c-server/compile', requireStudioAuth, (_req, res) => {
  const startTime = Date.now();
  appendLog('Executing: make -C c_server clean && make -C c_server -j4');

  execFile('make', ['-C', C_SERVER_DIR, 'clean'], { maxBuffer: 2 * 1024 * 1024 }, (cleanErr, cleanOut, cleanErrOut) => {
    if (cleanErr) {
      return res.json({
        success: false,
        output: (cleanOut || '') + '\n' + (cleanErrOut || ''),
        elapsed: Date.now() - startTime,
        binarySize: 0,
        exitCode: (cleanErr as any).code || 1,
      });
    }

    execFile('make', ['-C', C_SERVER_DIR, '-j4'], { maxBuffer: 8 * 1024 * 1024 }, (err, stdout, stderr) => {
      const elapsed = Date.now() - startTime;
      const output = (stdout || '') + '\n' + (stderr || '');
      const bin = getCServerBin();
      const success = !err && fs.existsSync(bin);

      if (success && fs.existsSync(bin)) {
        try {
          fs.chmodSync(bin, 0o755);
        } catch (e) {}
      }

      appendLog(`Compile ${success ? 'SUCCEEDED' : 'FAILED'} in ${elapsed}ms`);

      let binarySize = 0;
      if (fs.existsSync(bin)) {
        binarySize = fs.statSync(bin).size;
      }

      res.json({
        success,
        output,
        elapsed,
        binarySize,
        exitCode: err ? (err as any).code || 1 : 0,
      });
    });
  });
});

app.post('/api/c-server/request', requireStudioAuth, async (req, res) => {
  const { method = 'GET', path: reqPath = '/', headers = {}, body = '', useServerAuth = false } = req.body || {};

  if (typeof reqPath !== 'string' || !reqPath.startsWith('/')) {
    return res.status(400).json({ error: 'Invalid request path' });
  }

  // Auto-start if stopped
  if (!cServerProcess || cServerProcess.killed) {
    await startCServerProcess();
  }

  const startTime = process.hrtime();
  const outboundHeaders: Record<string, string> = {
    'User-Agent': 'she-workbench/1.0',
  };
  if (headers && typeof headers === 'object' && !Array.isArray(headers)) {
    for (const [k, v] of Object.entries(headers)) {
      if (typeof v === 'string' && !/[\r\n]/.test(k) && !/[\r\n]/.test(v)) {
        outboundHeaders[k] = v;
      }
    }
  }
  const hasExplicitAuth = Object.keys(outboundHeaders).some((k) => k.toLowerCase() === 'authorization');
  if (useServerAuth === true && !hasExplicitAuth && process.env.SHE_AUTH_USER && process.env.SHE_AUTH_PASS) {
    const basic = Buffer.from(`${process.env.SHE_AUTH_USER}:${process.env.SHE_AUTH_PASS}`).toString('base64');
    outboundHeaders.Authorization = `Basic ${basic}`;
  }

  const options: http.RequestOptions = {
    hostname: '127.0.0.1',
    port: C_SERVER_PORT,
    path: reqPath,
    method: typeof method === 'string' ? method.toUpperCase() : 'GET',
    headers: outboundHeaders,
    timeout: 3000,
  };

  const clientReq = http.request(options, (clientRes) => {
    const chunks: Buffer[] = [];

    clientRes.on('data', (chunk) => {
      chunks.push(chunk);
    });

    clientRes.on('end', () => {
      const diff = process.hrtime(startTime);
      const latencyMs = Number((diff[0] * 1000 + diff[1] / 1e6).toFixed(2));
      const bodyBuffer = Buffer.concat(chunks);
      const isText = (clientRes.headers['content-type'] || '').includes('text') ||
                     (clientRes.headers['content-type'] || '').includes('json') ||
                     (clientRes.headers['content-type'] || '').includes('javascript');

      res.json({
        statusCode: clientRes.statusCode,
        statusMessage: clientRes.statusMessage,
        headers: clientRes.headers,
        body: isText ? bodyBuffer.toString('utf-8') : `[Binary stream: ${bodyBuffer.length} bytes]`,
        bodyLength: bodyBuffer.length,
        latencyMs,
      });
    });
  });

  clientReq.on('error', (err) => {
    res.status(502).json({
      error: `Could not connect to SHE engine on port ${C_SERVER_PORT}: ${err.message}`,
    });
  });

  if (body && (method === 'POST' || method === 'PUT')) {
    clientReq.write(body);
  }
  clientReq.end();
});

app.post('/api/c-server/benchmark', requireStudioAuth, async (req, res) => {
  const totalRequests = Math.min(Math.max(parseInt(req.body.requests || '100', 10), 10), 1000);
  const concurrency = Math.min(Math.max(parseInt(req.body.concurrency || '10', 10), 1), 50);
  const targetPath = req.body.path || '/index.html';

  if (!cServerProcess || cServerProcess.killed) {
    await startCServerProcess();
  }

  const latencies: number[] = [];
  let successful = 0;
  let failed = 0;
  let totalBytes = 0;
  let currentReq = 0;

  const agent = new http.Agent({
    keepAlive: true,
    maxSockets: concurrency,
  });

  const benchmarkStart = Date.now();

  function makeRequest(): Promise<void> {
    return new Promise((resolve) => {
      const reqStart = process.hrtime();
      const clientReq = http.request(
        {
          hostname: '127.0.0.1',
          port: C_SERVER_PORT,
          path: targetPath,
          method: 'GET',
          agent,
          timeout: 2000,
        },
        (clientRes) => {
          let bytes = 0;
          clientRes.on('data', (chunk) => {
            bytes += chunk.length;
          });
          clientRes.on('end', () => {
            const diff = process.hrtime(reqStart);
            const lat = diff[0] * 1000 + diff[1] / 1e6;
            latencies.push(lat);
            successful++;
            totalBytes += bytes;
            resolve();
          });
        }
      );

      clientReq.on('error', () => {
        failed++;
        resolve();
      });

      clientReq.end();
    });
  }

  // Run concurrency workers
  const workers = Array.from({ length: concurrency }, async () => {
    while (currentReq < totalRequests) {
      currentReq++;
      await makeRequest();
    }
  });

  await Promise.all(workers);
  const benchmarkElapsed = (Date.now() - benchmarkStart) / 1000;

  latencies.sort((a, b) => a - b);
  const avg = latencies.length ? latencies.reduce((a, b) => a + b, 0) / latencies.length : 0;
  const p50 = latencies.length ? latencies[Math.floor(latencies.length * 0.5)] : 0;
  const p95 = latencies.length ? latencies[Math.floor(latencies.length * 0.95)] : 0;
  const min = latencies.length ? latencies[0] : 0;
  const max = latencies.length ? latencies[latencies.length - 1] : 0;
  const rps = benchmarkElapsed > 0 ? Number((successful / benchmarkElapsed).toFixed(1)) : 0;

  res.json({
    totalRequests,
    concurrency,
    successful,
    failed,
    totalBytes,
    durationSeconds: Number(benchmarkElapsed.toFixed(3)),
    rps,
    latency: {
      avg: Number(avg.toFixed(2)),
      p50: Number(p50.toFixed(2)),
      p95: Number(p95.toFixed(2)),
      min: Number(min.toFixed(2)),
      max: Number(max.toFixed(2)),
    },
  });
});

function readSafeCServerFile(relPath: string): { content: string; lines: number; size: number } | null {
  const resolved = path.resolve(C_SERVER_DIR, relPath);
  if (!resolved.startsWith(C_SERVER_DIR + path.sep) || !fs.existsSync(resolved)) {
    return null;
  }
  const content = fs.readFileSync(resolved, 'utf-8');
  return {
    content,
    lines: content.split('\n').length,
    size: Buffer.byteLength(content, 'utf-8'),
  };
}

function scanCSourceFiles(): Array<{ path: string; name: string; folder: string; content: string; lines: number; size: number }> {
  const folderOrder = ['core', 'security', 'modules', 'event', 'net', 'http', 'main', 'tests', 'config', 'build', 'deploy'];
  const entries: Array<{ folder: string; relPath: string; name: string }> = [];

  const srcDir = path.resolve(C_SERVER_DIR, 'src');
  if (fs.existsSync(srcDir)) {
    const walk = (dir: string, folderKey: string) => {
      const items = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
      for (const item of items) {
        const full = path.resolve(dir, item.name);
        if (!full.startsWith(srcDir + path.sep)) continue;
        if (item.isDirectory()) {
          walk(full, item.name);
        } else if (item.name.endsWith('.c') || item.name.endsWith('.h')) {
          const relPath = path.relative(C_SERVER_DIR, full).split(path.sep).join('/');
          entries.push({ folder: folderKey, relPath, name: item.name });
        }
      }
    };
    walk(srcDir, 'main');
  }

  const staticMeta: Array<{ folder: string; relPath: string; name: string }> = [
    { folder: 'tests', relPath: 'tests/she_unit_tests.c', name: 'she_unit_tests.c' },
    { folder: 'tests', relPath: 'tests/e2e_test.py', name: 'e2e_test.py' },
    { folder: 'config', relPath: 'she.conf', name: 'she.conf' },
    { folder: 'build', relPath: 'Makefile', name: 'Makefile' },
    { folder: 'deploy', relPath: 'Dockerfile', name: 'Dockerfile' },
    { folder: 'deploy', relPath: 'docker-compose.yml', name: 'docker-compose.yml' },
    { folder: 'deploy', relPath: 'deploy/Caddyfile', name: 'deploy/Caddyfile' },
  ];
  for (const m of staticMeta) {
    entries.push(m);
  }

  entries.sort((a, b) => {
    const fa = folderOrder.indexOf(a.folder);
    const fb = folderOrder.indexOf(b.folder);
    if (fa !== fb) return (fa === -1 ? 99 : fa) - (fb === -1 ? 99 : fb);
    return a.relPath.localeCompare(b.relPath);
  });

  const results: Array<{ path: string; name: string; folder: string; content: string; lines: number; size: number }> = [];
  for (const entry of entries) {
    const data = readSafeCServerFile(entry.relPath);
    if (data) {
      results.push({ path: entry.relPath, name: entry.name, folder: entry.folder, ...data });
    }
  }
  return results;
}

app.get('/api/c-server/files', (_req, res) => {
  res.json({ files: scanCSourceFiles() });
});

app.get('/api/c-server/config', requireStudioAuth, (_req, res) => {
  const confPath = path.resolve(C_SERVER_DIR, 'she.conf');
  if (fs.existsSync(confPath)) {
    const content = fs.readFileSync(confPath, 'utf-8');
    res.json({ content, exists: true });
  } else {
    res.json({ content: '', exists: false });
  }
});

app.post('/api/c-server/config', requireStudioAuth, (req, res) => {
  const confPath = path.resolve(C_SERVER_DIR, 'she.conf');
  const { content } = req.body;
  if (typeof content === 'string') {
    fs.writeFileSync(confPath, content, 'utf-8');
    appendLog('Updated she.conf configuration file');
    res.json({ success: true });
  } else {
    res.status(400).json({ error: 'content must be a string' });
  }
});

app.get('/api/c-server/logs/access', requireStudioAuth, (_req, res) => {
  const logPaths = [
    path.join(C_SERVER_DIR, 'logs', 'access.log'),
    path.join(C_SERVER_DIR, 'access.log'),
  ];
  let logContent = '';
  for (const p of logPaths) {
    if (fs.existsSync(p)) {
      try {
        logContent = fs.readFileSync(p, 'utf-8');
        break;
      } catch (e) {}
    }
  }

  const lines = logContent
    .split('\n')
    .filter((l) => l.trim().length > 0)
    .slice(-100);

  res.json({ lines, count: lines.length });
});

const CORE_ENGINE_MODULES = new Set([
  'she_security',
  'mod_auth',
  'mod_vhost',
  'mod_fastcgi',
  'mod_status',
  'mod_indexfile',
  'mod_dirlisting',
  'mod_accesslog',
  'mod_deflate',
  'mod_rewrite',
  'mod_proxy',
  'mod_websocket',
  'mod_ssl',
  'mod_http2',
  'mod_metrics',
  'mod_self_heal',
]);

function scanRegisteredPlugins(): Array<{
  name: string;
  version: string;
  hooks: string[];
  desc: string;
  active: boolean;
  tier: 'core' | 'simulated';
  simulated: boolean;
}> {
  const plugins: Array<{
    name: string;
    version: string;
    hooks: string[];
    desc: string;
    active: boolean;
    tier: 'core' | 'simulated';
    simulated: boolean;
  }> = [
    {
      name: 'she_security',
      version: '1.0',
      hooks: ['connection_state_machine', 'response_start'],
      desc: 'Security hardening subsystem: bounded IP token-bucket rate limiter, Host injection guard, smuggling check & defense headers',
      active: true,
      tier: 'core',
      simulated: false,
    },
  ];

  const serverFile = path.resolve(C_SERVER_DIR, 'src/core/she_server.c');
  const modulesDir = path.resolve(C_SERVER_DIR, 'src/modules');
  const orderedModNames: string[] = [];

  if (fs.existsSync(serverFile)) {
    const serverSrc = fs.readFileSync(serverFile, 'utf-8');
    const regMatches = serverSrc.matchAll(/she_plugins_register\(\s*srv\s*,\s*([a-z0-9_]+)_plugin_init\(\)\s*\)/g);
    for (const m of regMatches) {
      orderedModNames.push(m[1]);
    }
  }

  for (const modName of orderedModNames) {
    const modPath = path.resolve(modulesDir, `${modName}.c`);
    if (!modPath.startsWith(modulesDir + path.sep) || !fs.existsSync(modPath)) continue;
    const src = fs.readFileSync(modPath, 'utf-8');

    const nameMatch = src.match(/p(?:\.|->)name\s*=\s*"([^"]+)"/);
    const descMatch = src.match(/p(?:\.|->)description\s*=\s*"([^"]+)"/);
    const hooks: string[] = [];
    for (const hookName of ['init', 'cleanup', 'handle_uri_clean', 'handle_subrequest_start', 'handle_response_done']) {
      if (new RegExp(`p(?:\\.|->)${hookName}\\s*=`).test(src)) {
        hooks.push(hookName);
      }
    }

    const pluginName = nameMatch ? nameMatch[1] : modName;
    const isCore = CORE_ENGINE_MODULES.has(pluginName);
    plugins.push({
      name: pluginName,
      version: '1.0',
      hooks,
      desc: descMatch ? descMatch[1] : `SHE modular plugin (${pluginName})`,
      active: true,
      tier: isCore ? 'core' : 'simulated',
      simulated: !isCore,
    });
  }

  return plugins;
}

app.get('/api/c-server/plugins', (_req, res) => {
  res.json({ plugins: scanRegisteredPlugins() });
});

app.get('/api/c-server/download', requireStudioAuth, (_req, res) => {
  execFile(
    'tar',
    ['-czf', '-', '--exclude=c_server/build', '--exclude=c_server/she', '--exclude=c_server/c_lighttpd', '-C', path.dirname(C_SERVER_DIR), 'c_server'],
    { encoding: 'buffer', maxBuffer: 25 * 1024 * 1024 },
    (err, stdout) => {
      if (err) {
        return res.status(500).send('Error creating tarball');
      }
      res.setHeader('Content-Type', 'application/gzip');
      res.setHeader('Content-Disposition', 'attachment; filename="she-server.tar.gz"');
      res.send(stdout);
    }
  );
});

// ----------------- Vite Integration -----------------

async function startServer() {
  const bin = getCServerBin();
  if (fs.existsSync(bin)) {
    startCServerProcess();
  } else {
    ensureCompiled().then(({ success }) => {
      if (success) {
        startCServerProcess();
      }
    });
  }

  if (process.env.NODE_ENV === 'production') {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.resolve(distPath, 'index.html'));
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Web application running on http://0.0.0.0:${PORT}`);
  });
}

function terminateCServerSync() {
  if (cServerProcess && !cServerProcess.killed) {
    try {
      cServerProcess.kill('SIGTERM');
    } catch {
      // Ignore cleanup errors on exit
    }
  }
}

process.on('SIGTERM', () => {
  terminateCServerSync();
  process.exit(0);
});
process.on('SIGINT', () => {
  terminateCServerSync();
  process.exit(0);
});
process.on('exit', terminateCServerSync);

startServer();
