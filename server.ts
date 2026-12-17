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
  });
});

app.post('/api/studio-auth/setup', (req, res) => {
  if (runtimePasscodeHash) {
    return res.status(409).json({ error: 'Studio passcode is already configured' });
  }
  const passcode = typeof req.body?.passcode === 'string' ? req.body.passcode.trim() : '';
  if (passcode.length < 6 || passcode.length > 128) {
    return res.status(400).json({ error: 'Passcode must be between 6 and 128 characters' });
  }
  runtimePasscodeHash = hashPasscode(passcode);
  appendLog('Configured Studio control-plane passcode');
  res.json({ token: issueSessionToken(), configured: true, authenticated: true });
});

app.post('/api/studio-auth/login', (req, res) => {
  if (!runtimePasscodeHash) {
    return res.status(400).json({ error: 'Studio passcode has not been initialized yet' });
  }
  const passcode = typeof req.body?.passcode === 'string' ? req.body.passcode.trim() : '';
  if (!passcode || !verifyPasscode(passcode, runtimePasscodeHash)) {
    return res.status(401).json({ error: 'Invalid Studio passcode' });
  }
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

app.get('/api/c-server/status', (_req, res) => {
  const isRunning = Boolean(cServerProcess && !cServerProcess.killed);
  const bin = getCServerBin();
  const binaryExists = fs.existsSync(bin);
  const uptime = isRunning && cServerStartTime ? Math.floor((Date.now() - cServerStartTime) / 1000) : 0;

  res.json({
    isRunning,
    binaryExists,
    engine: 'SHE (Secure HTTP Engine)',
    pid: isRunning ? cServerProcess?.pid : null,
    port: C_SERVER_PORT,
    uptime,
    docRoot: C_SERVER_WWW,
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
  const { method = 'GET', path: reqPath = '/', headers = {}, body = '' } = req.body;

  // Auto-start if stopped
  if (!cServerProcess || cServerProcess.killed) {
    await startCServerProcess();
  }

  const startTime = process.hrtime();

  const options: http.RequestOptions = {
    hostname: '127.0.0.1',
    port: C_SERVER_PORT,
    path: reqPath,
    method: method.toUpperCase(),
    headers: {
      'User-Agent': 'she-workbench/1.0',
      ...headers,
    },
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
    { folder: 'config', relPath: 'she.conf', name: 'she.conf' },
    { folder: 'build', relPath: 'Makefile', name: 'Makefile' },
    { folder: 'deploy', relPath: 'Dockerfile', name: 'Dockerfile' },
    { folder: 'deploy', relPath: 'docker-compose.yml', name: 'docker-compose.yml' },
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

app.get('/api/c-server/plugins', (_req, res) => {
  const rawPlugins = [
      {
        name: 'she_security',
        version: '1.0',
        hooks: ['connection_state_machine', 'response_start'],
        desc: 'Security hardening subsystem: IP token-bucket rate limiter, Host injection guard, smuggling check & defense headers',
        active: true,
      },
      {
        name: 'mod_auth',
        version: '1.0',
        hooks: ['handle_subrequest_start'],
        desc: 'HTTP Basic Authentication (RFC 7617) protecting sensitive directory endpoints (/secure/, /admin/)',
        active: true,
      },
      {
        name: 'mod_vhost',
        version: '1.0',
        hooks: ['init', 'handle_uri_clean'],
        desc: 'Virtual Host routing mapping Host headers (docs.local, api.local, secure.local) to isolated docroots',
        active: true,
      },
      {
        name: 'mod_fastcgi',
        version: '1.0',
        hooks: ['handle_subrequest_start'],
        desc: 'FastCGI 1.0 binary upstream client protocol record generator & telemetry (/fastcgi)',
        active: true,
      },
      {
        name: 'mod_status',
        version: '1.0',
        hooks: ['handle_subrequest_start'],
        desc: 'Internal runtime performance metrics & online HTML/JSON status monitor (/server-status)',
        active: true,
      },
      {
        name: 'mod_indexfile',
        version: '1.0',
        hooks: ['handle_subrequest_start'],
        desc: 'Configurable fallback cascade for index files (index.html, index.htm, default.html)',
        active: true,
      },
      {
        name: 'mod_dirlisting',
        version: '1.0',
        hooks: ['handle_subrequest_start'],
        desc: 'Automatic interactive HTML directory indexing for directories without index files',
        active: true,
      },
      {
        name: 'mod_accesslog',
        version: '1.0',
        hooks: ['init', 'handle_response_done', 'cleanup'],
        desc: 'Apache / Lighttpd standard Combined Log Format (CLF) request logging to logs/access.log',
        active: true,
      },
      {
        name: 'mod_deflate',
        version: '1.0',
        hooks: ['handle_subrequest_start', 'response_start'],
        desc: 'RFC 1952 dynamic Gzip Content-Encoding HTTP compression via zlib (reduces payload size by up to 75%)',
        active: true,
      },
      {
        name: 'mod_rewrite',
        version: '1.0',
        hooks: ['init', 'handle_uri_clean'],
        desc: 'URL rewriting engine supporting transparent internal rewrites and HTTP 301/302 redirects with Location header',
        active: true,
      },
      {
        name: 'mod_proxy',
        version: '1.0',
        hooks: ['handle_subrequest_start'],
        desc: 'Reverse Proxy Gateway with X-Forwarded-For, X-Forwarded-Host, and X-Forwarded-Proto header interception',
        active: true,
      },
      {
        name: 'mod_websocket',
        version: '1.0',
        hooks: ['handle_subrequest_start'],
        desc: 'RFC 6455 WebSocket Handshake Engine: Sec-WebSocket-Accept token hashing (SHA-1+Base64) & 101 Switching Protocols (/ws)',
        active: true,
      },
      {
        name: 'mod_ssl',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'OpenSSL 3.0 TLS 1.3 / 1.2 Transport Security & ALPN protocol negotiation (advertises h2 and http/1.1)',
        active: true,
      },
      {
        name: 'mod_http2',
        version: '1.0',
        hooks: ['handle_subrequest_start'],
        desc: 'HTTP/2 (RFC 9113) 24-byte client connection preface parser & 9-byte binary frame header engine (/h2-status)',
        active: true,
      },
      {
        name: 'mod_wasm',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'WebAssembly Serverless Edge Function Runtime (WASM 1.0 embedded sandbox for microservices & transforms)',
        active: true,
      },
      {
        name: 'mod_ebpf',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'eBPF / XDP Kernel Bypass Packet Acceleration & DDoS Mitigation Shield with dynamic BPF IP maps (/ebpf-status)',
        active: true,
      },
      {
        name: 'mod_acme',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'RFC 8555 Automated Certificate Management Environment Engine (Let\'s Encrypt http-01 challenge responder & auto-renew)',
        active: true,
      },
      {
        name: 'mod_quic',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'RFC 9000 QUIC Transport Protocol & RFC 9114 HTTP/3 Multiplexer with QPACK compression and Alt-Svc negotiation (/quic-status)',
        active: true,
      },
      {
        name: 'mod_wireguard',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Zero-Trust Noise Protocol VPN & WireGuard Mesh Subsystem with in-kernel cryptokey routing table (/wireguard-status)',
        active: true,
      },
      {
        name: 'mod_grpc',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'gRPC over HTTP/2 & Protocol Buffers Binary Transcoding Gateway with 5-byte length-prefixed framing (/grpc-status, /grpc/transcode)',
        active: true,
      },
      {
        name: 'mod_ai_gateway',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Multi-Tenant AI Gateway & LLM Streaming Proxy (SSE /v1/chat/completions, token quotas & TTFT telemetry /ai-gateway-status)',
        active: true,
      },
      {
        name: 'mod_raft',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Raft Distributed Consensus State Machine with in-memory replicated log sync & cluster leader election (/raft-status, /raft/propose)',
        active: true,
      },
      {
        name: 'mod_otel',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'OpenTelemetry Distributed Tracing with W3C Trace Context (traceparent) injection, span recorder & OTLP export (/otel-status)',
        active: true,
      },
      {
        name: 'mod_dpdk',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'DPDK 100GbE Line-Rate Kernel Bypass PMD Subsystem (Poll Mode Driver, RSS Multi-Queue & Hardware Offload /dpdk-status)',
        active: true,
      },
      {
        name: 'mod_tc_flower',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Linux eBPF TC (Traffic Control) Flower Classifier & Micro-burst Sub-Nanosecond Policer (/tc-status, /tc/rule)',
        active: true,
      },
      {
        name: 'mod_hw_mesh',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Hardware-Accelerated Linux kTLS Crypto Offload & Distributed BGP EVPN Anycast Mesh Routing (/mesh-status, /mesh/announce)',
        active: true,
      },
      {
        name: 'mod_pqc',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'NIST FIPS 203/204 Post-Quantum Hybrid Cryptography (ML-KEM-768/1024 Kyber & ML-DSA-65 Dilithium /pqc-status, /pqc/encapsulate)',
        active: true,
      },
      {
        name: 'mod_http4',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Experimental HTTP/4 Multi-Carrier Carrier-Aggregation Engine (Fiber, 5G mmWave, LEO Satellite, WiFi-7 /http4-status, /http4/send)',
        active: true,
      },
      {
        name: 'mod_terabit_fabric',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: '1.6 Tbps Multi-Wavelength DWDM Optical Bypass Fabric & Sub-10ms Protection Switchover (/fabric-status, /fabric/switch-path)',
        active: true,
      },
      {
        name: 'mod_qkd',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'BB84/E91 Quantum Key Distribution Single-Photon Mesh with Real-Time QBER Eavesdropping Detection (/qkd-status, /qkd/consume-key)',
        active: true,
      },
      {
        name: 'mod_nanocore',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Sub-Atomic Lock-Free Nanocore Slab Allocator with Sub-10ns Latency & Zero Lock Contention (/nanocore-status, /nanocore/bench)',
        active: true,
      },
      {
        name: 'mod_neural_routing',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Neural Predictive Congestion Routing Engine with INT8 SIMD Real-Time Rerouting (/neural-routing-status, /neural/predict)',
        active: true,
      },
      {
        name: 'mod_waveguide',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Holonomic Silicon Photonic Waveguide Spatial Routing with Picosecond Zero-E/O Switching (/waveguide-status, /waveguide/route)',
        active: true,
      },
      {
        name: 'mod_dtn_bundle',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'RFC 5050 / BPv7 Disruption-Tolerant Networking Interplanetary Store-and-Forward Gateway (/dtn-status, /dtn/dispatch)',
        active: true,
      },
      {
        name: 'mod_planetary_grid',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Terawatt Clean-Energy Load-Following Compute Placement & Surface Code QEC Attestation (/grid-status, /grid/balance)',
        active: true,
      },
      {
        name: 'mod_self_heal',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Autonomous Self-Healing Watchdog, Zero-Downtime SIGHUP Config Hot-Reload & Graceful Drain (/self-heal-status, /self-heal/reload)',
        active: true,
      },
      {
        name: 'mod_sandbox',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'seccomp-bpf & Landlock ABI Syscall Capability Sandboxing & /proc/self/status Audit (/sandbox-status, /sandbox/audit)',
        active: true,
      },
      {
        name: 'mod_metrics',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Real-Time Prometheus OpenMetrics (/metrics) Exporter & Live Telemetry Snapshot (/metrics, /metrics-json)',
        active: true,
      },
      {
        name: 'mod_proxy_pool',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Persistent Upstream Keep-Alive TCP Connection Pool & eBPF SOCKMAP Kernel Socket Splice (/proxy-pool-status, /proxy-pool/acquire)',
        active: true,
      },
      {
        name: 'mod_mtls',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'OpenSSL 3.0 Mutual TLS (mTLS) SPIFFE/X.509 Client Certificate Chain Verifier (/mtls-status, /mtls/verify)',
        active: true,
      },
      {
        name: 'mod_cloud_mesh',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Containerized Cloud Mesh Sidecar & Kubernetes Healthz/Readyz Probe Controller (/cloud-mesh-status, /cloud-mesh/healthz, /cloud-mesh/readyz)',
        active: true,
      },
      {
        name: 'mod_io_uring',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Linux io_uring SQPOLL Asynchronous Ring & Registered Fixed-Buffer Zero-Copy I/O Backend (/uring-status, /uring/submit)',
        active: true,
      },
      {
        name: 'mod_xds',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Autonomous Multi-Region xDS Control Plane, Canary Splitting & Circuit-Breaker Engine (/xds-status, /xds/sync, /xds/canary)',
        active: true,
      },
      {
        name: 'mod_profiler',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Real-Time eBPF Folded-Stack Flamegraph Profiler & Alertmanager Webhook Evaluator (/profiler-status, /profiler/capture)',
        active: true,
      },
      {
        name: 'mod_dpu_offload',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Hardware SmartNIC DPU (BlueField-3 DOCA) Regex WAF & TLS Flow Table Offload (/dpu-status, /dpu/offload)',
        active: true,
      },
      {
        name: 'mod_zk_attest',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Sovereign Zero-Knowledge (zk-SNARK / Groth16) Request Compliance Attestation Engine (/zk-status, /zk/prove)',
        active: true,
      },
      {
        name: 'mod_rdma',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'RDMA RoCEv2 Zero-Copy Cross-Rack Chunkqueue DMA Transfer Engine (/rdma-status, /rdma/post-send)',
        active: true,
      },
      {
        name: 'mod_cpo',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Co-Packaged Optics (CPO) 3.2 Tbps Rack-Scale Silicon Photonics Interconnect & Laser Tuner (/cpo-status, /cpo/tune)',
        active: true,
      },
      {
        name: 'mod_bbrv3',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Autonomous eBPF BBRv3 + Neural Pacing Hybrid Congestion Controller (/bbr-status, /bbr/pace)',
        active: true,
      },
      {
        name: 'mod_formal_fsm',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start', 'handle_response_done'],
        desc: 'Autonomous Connection FSM Runtime Invariant Checker & Formal Proof Kernel (/formal-status, /formal/verify)',
        active: true,
      },
      {
        name: 'mod_afxdp',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'AF_XDP Zero-Copy User-Space Ring Bridge with 4K UMEM Descriptor Recycling (/afxdp-status, /afxdp/bind)',
        active: true,
      },
      {
        name: 'mod_federation',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Cross-Cluster Raft-Backed Declarative Policy Federation & Autonomous SLA Failover (/federation-status, /federation/sync)',
        active: true,
      },
      {
        name: 'mod_replay',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start', 'handle_response_done'],
        desc: 'End-to-End Deterministic Request & FSM Replay Tracer for Post-Mortem Verification (/replay-status, /replay/verify)',
        active: true,
      },
      {
        name: 'mod_enclave',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Confidential Compute Enclave Attestation (AMD SEV-SNP / Intel TDX) with OpenSSL SHA-256 Quote Measurements (/enclave-status, /enclave/attest)',
        active: true,
      },
      {
        name: 'mod_neuro_edge',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Neuromorphic Spike-Timing (STDP) Event-Driven L7 Anomaly Classifier (/neuro-status, /neuro/spike)',
        active: true,
      },
      {
        name: 'mod_keyvault',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Hardware-Sealed Ephemeral TLS Session Key Enclave Vault using OpenSSL RAND_bytes & SHA-256 Sealing (/keyvault-status, /keyvault/seal)',
        active: true,
      },
      {
        name: 'mod_gpu_tee',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Confidential GPU TEE Tensor Pipeline Attestation & NVLink Isolation for H100/B200 Inference (/gpu-tee-status, /gpu-tee/attest)',
        active: true,
      },
      {
        name: 'mod_mldsa_mesh',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Hybrid ML-DSA-87 + Ed25519 Zero-Trust Control Plane Signatures via OpenSSL EVP_PKEY_ED25519 (/mldsa-status, /mldsa/verify)',
        active: true,
      },
      {
        name: 'mod_rdma_snap',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Deterministic Cross-Region RDMA State Snapshot Replication & SHA-256 Merkle Checkpoints (/rdma-snap-status, /rdma-snap/commit)',
        active: true,
      },
      {
        name: 'mod_cxl_fabric',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'CXL 3.1 Coherent Rack-Scale Memory Pool & Zero-Copy KV Cache Fabric (/cxl-status, /cxl/alloc)',
        active: true,
      },
      {
        name: 'mod_orbital_mesh',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Optical LEO/MEO Inter-Satellite Laser Link (OISL) Mesh with Doppler Compensation (/orbital-status, /orbital/route)',
        active: true,
      },
      {
        name: 'mod_mpc_telemetry',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Hardware-Enforced Confidential 3-Party SPDZ Telemetry Aggregator via OpenSSL RAND_bytes & SHA-256 (/mpc-status, /mpc/aggregate)',
        active: true,
      },
      {
        name: 'mod_cxl_rdma',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Zero-Copy CXL 3.1 + 800G RoCEv2 RDMA Coherent Cross-Rack Tensor Bridge (/cxl-rdma-status, /cxl-rdma/bridge)',
        active: true,
      },
      {
        name: 'mod_orbital_qkd',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Orbital-to-Terrestrial BB84 Quantum Key Distribution Relay Handoff via OpenSSL CSPRNG & SHA-256 (/orbital-qkd-status, /orbital-qkd/handoff)',
        active: true,
      },
      {
        name: 'mod_policy_synth',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Autonomous Zero-Trust Formal Policy Synthesis & Live eBPF Verifier with SHA-256 QED Proofs (/policy-synth-status, /policy-synth/compile)',
        active: true,
      },
      {
        name: 'mod_photonic_allreduce',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Silicon Photonic Coherent Ring-AllReduce Collective Engine across 1.6 Tbps CPO/CXL Fabrics (/photonic-allreduce-status, /photonic-allreduce/step)',
        active: true,
      },
      {
        name: 'mod_tee_ledger',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Hardware-Attested Sovereign TEE Immutable SHA-256 Merkle Audit Ledger (/tee-ledger-status, /tee-ledger/append)',
        active: true,
      },
      {
        name: 'mod_chaos_governor',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Autonomous eBPF Chaos Injection & Zero-Loss Live Traffic Draining Governor with 50% Blast Cap (/chaos-governor-status, /chaos-governor/inject)',
        active: true,
      },
      {
        name: 'mod_photonic_hv',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Photonic Bare-Metal Hypervisor Slicing Zero-Copy CXL/CPO Virtual Fabrics per Tenant (/photonic-hv-status, /photonic-hv/slice)',
        active: true,
      },
      {
        name: 'mod_threshold_bft',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Threshold ML-DSA-87 + BFT Consensus Checkpoints Across LEO/Terrestrial Edge POPs (/threshold-bft-status, /threshold-bft/seal)',
        active: true,
      },
      {
        name: 'mod_carbon_sla',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Hardware Telemetry Carbon-Footprint SLA Optimizer with Real-Time Eco Throttling (/carbon-sla-status, /carbon-sla/route)',
        active: true,
      },
      {
        name: 'mod_zk_optical',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Line-Rate Zero-Knowledge Optical Packet Switch with SHA-256 Policy Proofs (/zk-optical-status, /zk-optical/route)',
        active: true,
      },
      {
        name: 'mod_sovereign_migrate',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Autonomous Cross-Jurisdiction Sovereign Enclave Workload Migration Mesh (/sovereign-migrate-status, /sovereign-migrate/move)',
        active: true,
      },
      {
        name: 'mod_thermal_guard',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Closed-Loop Hardware Power & Thermal Telemetry Anomaly Guard (/thermal-guard-status, /thermal-guard/check)',
        active: true,
      },
      {
        name: 'mod_qrepeater',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Multi-Hop Cislunar Quantum Entanglement Repeater & Bell-Pair Fidelity Broker (/qrepeater-status, /qrepeater/swap)',
        active: true,
      },
      {
        name: 'mod_photonic_sched',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Deterministic Photonic Kernel Time-Slot Scheduler with Picosecond Jitter Bounds (/photonic-sched-status, /photonic-sched/tick)',
        active: true,
      },
      {
        name: 'mod_verifiable_ai',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Hardware-Rooted Chained SHA-256 Verifiable AI Inference Receipt Engine (/verifiable-ai-status, /verifiable-ai/attest)',
        active: true,
      },
      {
        name: 'mod_orbital_cluster',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Autonomous Solar Orbital Optical AI Training Cluster Consensus & Checkpoint Router (/orbital-cluster-status, /orbital-cluster/sync)',
        active: true,
      },
      {
        name: 'mod_microcode_evolve',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Self-Evolving Formal-Verified FPGA/eBPF Dataplane Microcode Synthesizer (/microcode-evolve-status, /microcode-evolve/synth)',
        active: true,
      },
      {
        name: 'mod_bio_quorum',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Multi-Party Post-Quantum Biometric Hardware Root Quorum Governor (/bio-quorum-status, /bio-quorum/authorize)',
        active: true,
      },
      {
        name: 'mod_agi_fabric',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Planetary AGI Sovereign Tensor Fabric Coherence & Boundary Router (/agi-fabric-status, /agi-fabric/dispatch)',
        active: true,
      },
      {
        name: 'mod_silicon_heal',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Self-Healing Photonic Silicon Interconnect Lane Sparing & Femtosecond Clock Recovery (/silicon-heal-status, /silicon-heal/recover)',
        active: true,
      },
      {
        name: 'mod_zk_invariance',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Continuous Zero-Knowledge Formal Policy Invariance Prover (/zk-invariance-status, /zk-invariance/prove)',
        active: true,
      },
      {
        name: 'mod_cryo_switch',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Sub-Kelvin Cryogenic Superconducting Optical Packet Switching Controller (/cryo-switch-status, /cryo-switch/route)',
        active: true,
      },
      {
        name: 'mod_lagrange_relay',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Deep-Space Lagrange-Point Coherent DTN/HTTP Optical Relay Scheduler (/lagrange-relay-status, /lagrange-relay/sync)',
        active: true,
      },
      {
        name: 'mod_cheri_mte',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Hardware-Enforced Post-Quantum CHERI/MTE Capability Memory Tagging Engine (/cheri-mte-status, /cheri-mte/seal)',
        active: true,
      },
      {
        name: 'mod_swarm_beam',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Heliopause Dyson-Swarm Optical Beam-Steering & Inter-AU HTTP Frame Scheduler (/swarm-beam-status, /swarm-beam/steer)',
        active: true,
      },
      {
        name: 'mod_neutrino_ledger',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Radiation-Hardened Triple-Modular Post-Quantum Consensus Ledger (/neutrino-ledger-status, /neutrino-ledger/commit)',
        active: true,
      },
      {
        name: 'mod_rtl_equiv',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Continuous Hardware RTL-to-C11 Formal Equivalence Self-Verification Engine (/rtl-equiv-status, /rtl-equiv/verify)',
        active: true,
      },
      {
        name: 'mod_oort_lens',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Solar Gravitational-Lens Coherent Laser Relay Alignment & Doppler Framing (/oort-lens-status, /oort-lens/align)',
        active: true,
      },
      {
        name: 'mod_adiabatic_gate',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Reversible Adiabatic Superconducting Logic Power-Envelope Governor (/adiabatic-gate-status, /adiabatic-gate/budget)',
        active: true,
      },
      {
        name: 'mod_micro_hv_synth',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Autonomous Zero-Defect C11 Micro-Hypervisor Synthesis with Coq/SMT Proofs (/micro-hv-status, /micro-hv/synth)',
        active: true,
      },
      {
        name: 'mod_pulsar_clock',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Relativistic Millisecond-Pulsar Barycentric Clock Synchronization & Doppler-Free Framing (/pulsar-clock-status, /pulsar-clock/sync)',
        active: true,
      },
      {
        name: 'mod_vacuum_tdm',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Vacuum-Squeezed Quantum-Noise-Limited Attosecond Optical TDM Arbiter (/vacuum-tdm-status, /vacuum-tdm/allocate)',
        active: true,
      },
      {
        name: 'mod_causal_cone',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Light-Cone Causal-Order Formal HTTP State Replication Ledger (/causal-cone-status, /causal-cone/commit)',
        active: true,
      },
      {
        name: 'mod_anyon_braid',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Non-Abelian Fibonacci Anyon Topological Braiding Cryptographic Handoff Router (/anyon-braid-status, /anyon-braid/seal)',
        active: true,
      },
      {
        name: 'mod_holographic_mirror',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Zero-Entropy Holographic Bulk-Boundary HTTP State Mirroring Fabric (/holographic-mirror-status, /holographic-mirror/sync)',
        active: true,
      },
      {
        name: 'mod_lean_prover',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Continuous SMT/Lean4 Formal Verification across Multi-Parsec Relays (/lean-prover-status, /lean-prover/check)',
        active: true,
      },
      {
        name: 'mod_floquet_qec',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Floquet Honeycomb Dynamic Quantum Error-Correcting Lattice Router (/floquet-qec-status, /floquet-qec/stabilize)',
        active: true,
      },
      {
        name: 'mod_kramers_shaper',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Kramers-Kronig Causal Dispersion-Engineered Zero-Latency Optical Shaper (/kramers-shaper-status, /kramers-shaper/shape)',
        active: true,
      },
      {
        name: 'mod_hott_kernel',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Homotopy Type Theory Univalent HTTP State Equivalence Kernel Prover (/hott-kernel-status, /hott-kernel/prove)',
        active: true,
      },
      {
        name: 'mod_yang_mills',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Yang-Mills Non-Abelian Gauge-Invariant Multipath Flux-Tube Router (/yang-mills-status, /yang-mills/confine)',
        active: true,
      },
      {
        name: 'mod_casimir_switch',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Casimir-Vacuum Repulsive Zero-Friction Nanophotonic Switch Matrix (/casimir-switch-status, /casimir-switch/actuate)',
        active: true,
      },
      {
        name: 'mod_topos_ledger',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Grothendieck Topos Sheaf-Cohomological Distributed HTTP State Consensus (/topos-ledger-status, /topos-ledger/glue)',
        active: true,
      },
      {
        name: 'mod_string_net',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Levin-Wen Non-Perturbative String-Net Condensed Optical Routing Fabric (/string-net-status, /string-net/fuse)',
        active: true,
      },
      {
        name: 'mod_bekenstein_buf',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Bekenstein-Bound Horizon Entropy-Absorbing Zero-Drop Packet Buffer (/bekenstein-buf-status, /bekenstein-buf/absorb)',
        active: true,
      },
      {
        name: 'mod_omega_prover',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Inductive Omega Fixed-Point Self-Verifying C11 Dataplane Prover (/omega-prover-status, /omega-prover/prove)',
        active: true,
      },
      {
        name: 'mod_mera_router',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'MERA Multi-Scale Entanglement Renormalization Holographic Optical Router (/mera-router-status, /mera-router/renormalize)',
        active: true,
      },
      {
        name: 'mod_schwinger_amp',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Schwinger-Pair QED Vacuum Zero-Attenuation Optical Relay Matrix (/schwinger-amp-status, /schwinger-amp/amplify)',
        active: true,
      },
      {
        name: 'mod_martinlof_kernel',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Constructive Martin-Lof Dependent Type Theory C11 Dataplane Kernel Verifier (/martinlof-kernel-status, /martinlof-kernel/check)',
        active: true,
      },
      {
        name: 'mod_tqft_cobordism',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'TQFT Atiyah-Segal Topological Cobordism HTTP Stream Stitching Fabric (/tqft-cobordism-status, /tqft-cobordism/glue)',
        active: true,
      },
      {
        name: 'mod_symplectic_noether',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Noether-Conserved Symplectic Phase-Space Zero-Loss Packet Router (/symplectic-noether-status, /symplectic-noether/conserve)',
        active: true,
      },
      {
        name: 'mod_cubical_modal',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Modal HoTT Cubical Coherence-Verified C11 Dataplane State Prover (/cubical-modal-status, /cubical-modal/prove)',
        active: true,
      },
      {
        name: 'mod_segal_space',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Grothendieck Infinity-Groupoid Segal-Space Homotopy-Coherent Routing Fabric (/segal-space-status, /segal-space/route)',
        active: true,
      },
      {
        name: 'mod_landauer_buf',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Landauer-Limit Zero-Joule Reversible Ballistic Packet Switching Array (/landauer-buf-status, /landauer-buf/switch)',
        active: true,
      },
      {
        name: 'mod_bisim_guard',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Coinductive Guarded Bisimulation Equivalence C11 Dataplane Verifier (/bisim-guard-status, /bisim-guard/prove)',
        active: true,
      },
      {
        name: 'mod_operad_router',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Dendroidal Infinity-Operad Multi-Tree Optical HTTP Routing Hypergraph (/operad-router-status, /operad-router/route)',
        active: true,
      },
      {
        name: 'mod_hawking_page',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Hawking-Page Holographic Bulk-Phase Adaptive Congestion Balancer (/hawking-page-status, /hawking-page/balance)',
        active: true,
      },
      {
        name: 'mod_directed_univ',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Directed Univalence Computational Equivalence C11 Dataplane Verifier (/directed-univ-status, /directed-univ/prove)',
        active: true,
      },
      {
        name: 'mod_derived_stack',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Derived Algebraic-Geometry Etale Descent Optical HTTP Routing Mesh (/derived-stack-status, /derived-stack/route)',
        active: true,
      },
      {
        name: 'mod_keldysh_buf',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Schwinger-Keldysh Closed-Time-Path Zero-Action Optical Packet Buffer (/keldysh-buf-status, /keldysh-buf/buffer)',
        active: true,
      },
      {
        name: 'mod_synthetic_diff',
        version: '1.0',
        hooks: ['init', 'cleanup', 'handle_subrequest_start'],
        desc: 'Synthetic Differential Infinity-Sheaf Tangent-Bundle C11 Dataplane Verifier (/synthetic-diff-status, /synthetic-diff/prove)',
        active: true,
      },
  ];
  const plugins = rawPlugins.map((p) => ({
    ...p,
    tier: CORE_ENGINE_MODULES.has(p.name) ? 'core' : 'simulated',
    simulated: !CORE_ENGINE_MODULES.has(p.name),
  }));
  res.json({ plugins });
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

startServer();
