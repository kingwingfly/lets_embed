#!/usr/bin/env node
/**
 * Local 3-Worker Miniflare dev & E2E server:
 *   gateway_worker + user_worker + admin_dashboard_worker
 *
 * Uses a single master SITE_SECRET (RFC 5869 HKDF-SHA256) matching the managed
 * lets-embed-web origin and runs D1 migrations + Policy v3 rev #1 bootstrap.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { resolveCargoTargetDir } from './target-dir.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '../..');
const TARGET_DIR = resolveCargoTargetDir(ROOT);

const require = createRequire(import.meta.url);
const { Miniflare, convertV4MiniflareOptions } = require(
  path.join(ROOT, 'node_modules/miniflare')
);

// SQLite `sqlite3_complete` statement-splitting DFA so D1 migrations containing
// `CREATE TRIGGER ... BEGIN ... ; END;`, comments, and quoted strings split cleanly.
const SQL_TRANSITIONS = {
  INVALID: { tkSEMI: 'START', tkWS: 'INVALID', tkOTHER: 'NORMAL', tkEXPLAIN: 'EXPLAIN', tkCREATE: 'CREATE', tkTEMP: 'NORMAL', tkTRIGGER: 'NORMAL', tkEND: 'NORMAL' },
  START:   { tkSEMI: 'START', tkWS: 'START',   tkOTHER: 'NORMAL', tkEXPLAIN: 'EXPLAIN', tkCREATE: 'CREATE', tkTEMP: 'NORMAL', tkTRIGGER: 'NORMAL', tkEND: 'NORMAL' },
  NORMAL:  { tkSEMI: 'START', tkWS: 'NORMAL',  tkOTHER: 'NORMAL', tkEXPLAIN: 'NORMAL',  tkCREATE: 'NORMAL', tkTEMP: 'NORMAL', tkTRIGGER: 'NORMAL', tkEND: 'NORMAL' },
  EXPLAIN: { tkSEMI: 'START', tkWS: 'EXPLAIN', tkOTHER: 'EXPLAIN', tkEXPLAIN: 'NORMAL', tkCREATE: 'CREATE', tkTEMP: 'NORMAL', tkTRIGGER: 'NORMAL', tkEND: 'NORMAL' },
  CREATE:  { tkSEMI: 'START', tkWS: 'CREATE',  tkOTHER: 'NORMAL', tkEXPLAIN: 'NORMAL',  tkCREATE: 'NORMAL', tkTEMP: 'CREATE', tkTRIGGER: 'TRIGGER', tkEND: 'NORMAL' },
  TRIGGER: { tkSEMI: 'SEMI',  tkWS: 'TRIGGER', tkOTHER: 'TRIGGER', tkEXPLAIN: 'TRIGGER', tkCREATE: 'TRIGGER', tkTEMP: 'TRIGGER', tkTRIGGER: 'TRIGGER', tkEND: 'TRIGGER' },
  SEMI:    { tkSEMI: 'SEMI',  tkWS: 'SEMI',    tkOTHER: 'TRIGGER', tkEXPLAIN: 'TRIGGER', tkCREATE: 'TRIGGER', tkTEMP: 'TRIGGER', tkTRIGGER: 'TRIGGER', tkEND: 'END' },
  END:     { tkSEMI: 'START', tkWS: 'END',     tkOTHER: 'TRIGGER', tkEXPLAIN: 'TRIGGER', tkCREATE: 'TRIGGER', tkTEMP: 'TRIGGER', tkTRIGGER: 'TRIGGER', tkEND: 'TRIGGER' },
};

function classifySqlKeyword(ident) {
  switch (ident.toLowerCase()) {
    case 'explain': return 'tkEXPLAIN';
    case 'create': return 'tkCREATE';
    case 'temp':
    case 'temporary': return 'tkTEMP';
    case 'trigger': return 'tkTRIGGER';
    case 'end': return 'tkEND';
    default: return 'tkOTHER';
  }
}

function splitSqlStatements(sql) {
  const statements = [];
  let start = 0;
  while (start < sql.length) {
    let state = 'INVALID';
    let hasUsefulToken = false;
    let end;
    for (let i = start; i < sql.length; i++) {
      const ch = sql[i];
      let token;
      if (ch === ';') {
        token = 'tkSEMI';
      } else if (ch === ' ' || ch === '\r' || ch === '\t' || ch === '\n' || ch === '\f') {
        token = 'tkWS';
      } else if (ch === '/' && sql[i + 1] === '*') {
        const close = sql.indexOf('*/', i + 2);
        if (close === -1) break;
        i = close + 1;
        token = 'tkWS';
      } else if (ch === '-' && sql[i + 1] === '-') {
        const nl = sql.indexOf('\n', i + 2);
        if (nl === -1) break;
        i = nl;
        token = 'tkWS';
      } else if (ch === '[') {
        const close = sql.indexOf(']', i + 1);
        if (close === -1) {
          hasUsefulToken = true;
          break;
        }
        i = close;
        token = 'tkOTHER';
      } else if (ch === "'" || ch === '"' || ch === '`') {
        let j = i + 1;
        while (j < sql.length) {
          if (sql[j] === ch) {
            if (sql[j + 1] === ch) {
              j += 2;
              continue;
            }
            break;
          }
          j++;
        }
        if (j >= sql.length) {
          hasUsefulToken = true;
          break;
        }
        i = j;
        token = 'tkOTHER';
      } else if (/[A-Za-z0-9_$\u0080-\uffff]/.test(ch)) {
        const identStart = i;
        while (i + 1 < sql.length && /[A-Za-z0-9_$\u0080-\uffff]/.test(sql[i + 1])) i++;
        token = classifySqlKeyword(sql.slice(identStart, i + 1));
      } else {
        token = 'tkOTHER';
      }
      if (token !== 'tkSEMI' && token !== 'tkWS') hasUsefulToken = true;
      state = SQL_TRANSITIONS[state][token];
      if (state === 'START') {
        end = i + 1;
        break;
      }
    }
    if (end === undefined) {
      if (hasUsefulToken) {
        const tail = sql.slice(start).trim();
        if (tail.length > 0) statements.push(tail);
      }
      break;
    }
    if (hasUsefulToken) {
      const stmt = sql.slice(start, end - 1).trim();
      if (stmt.length > 0) statements.push(stmt);
    }
    start = end;
  }
  return statements;
}

const MEDIA_ROOT = process.env.MEDIA_ROOT || '/tmp/lets_embed_dev_media';
const PORT = Number(process.env.WORKER_PORT || 8787);
const HOST = process.env.WORKER_HOST || '127.0.0.1';
const WEB_MANAGED_ORIGIN = process.env.WEB_MANAGED_ORIGIN || 'http://127.0.0.1:3001';
const SITE_SECRET =
  process.env.SITE_SECRET ||
  'local-dev-master-site-secret-0123456789abcdef0123456789abcdef';

function builtWorker(crate) {
  const dir = path.join(ROOT, crate, 'build');
  const jsPath = path.join(dir, 'index.js');
  const wasmPath = path.join(dir, 'index_bg.wasm');
  if (!fs.existsSync(jsPath) || !fs.existsSync(wasmPath)) {
    throw new Error(
      `Missing built worker artifacts for '${crate}' in ${dir}. Run: (cd ${crate} && worker-build --release)`
    );
  }
  return {
    compatibilityDate: '2026-06-01',
    modulesRoot: dir,
    modules: [
      { type: 'ESModule', path: jsPath, contents: fs.readFileSync(jsPath) },
      { type: 'CompiledWasm', path: wasmPath, contents: fs.readFileSync(wasmPath) },
    ],
  };
}

function contentTypeFor(filePath) {
  switch (path.extname(filePath).toLowerCase()) {
    case '.webp': return 'image/webp';
    case '.png': return 'image/png';
    case '.jpg':
    case '.jpeg': return 'image/jpeg';
    case '.gif': return 'image/gif';
    case '.mp4': return 'video/mp4';
    case '.webm': return 'video/webm';
    default: return 'application/octet-stream';
  }
}

function mockBlurredPreviewSvg(rel) {
  const safeLabel = rel.replace(/[<>&"']/g, '');
  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="360" height="270" viewBox="0 0 360 270">
  <defs>
    <linearGradient id="g" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#c7d2fe"/>
      <stop offset="50%" stop-color="#fbcfe8"/>
      <stop offset="100%" stop-color="#bae6fd"/>
    </linearGradient>
    <filter id="b"><feGaussianBlur stdDeviation="24"/></filter>
  </defs>
  <rect width="360" height="270" fill="url(#g)"/>
  <circle cx="110" cy="110" r="75" fill="#818cf8" opacity="0.55" filter="url(#b)"/>
  <circle cx="255" cy="165" r="85" fill="#f472b6" opacity="0.5" filter="url(#b)"/>
  <rect x="24" y="102" width="312" height="66" rx="14" fill="rgba(15,23,42,0.55)"/>
  <text x="180" y="130" text-anchor="middle" fill="#f8fafc" font-family="system-ui,sans-serif" font-size="13" font-weight="600">Server-Side Blurred Preview (cf.image blur=80)</text>
  <text x="180" y="150" text-anchor="middle" fill="#cbd5e1" font-family="ui-monospace,monospace" font-size="10">${safeLabel.slice(0, 44)}</text>
</svg>`;
}

async function outboundService(request) {
  const url = new URL(request.url);
  if (url.hostname === 'api.local.test') {
    const target = `${WEB_MANAGED_ORIGIN}${url.pathname}${url.search}`;
    const headers = new Headers();
    for (const [k, v] of request.headers.entries()) {
      const lower = k.toLowerCase();
      if (lower === 'host' || lower === 'content-length') continue;
      headers.append(k, v);
    }
    const init = {
      method: request.method,
      headers,
      redirect: 'manual',
    };
    if (request.method !== 'GET' && request.method !== 'HEAD') {
      init.body = await request.arrayBuffer();
    }
    const upstream = await fetch(target, init);
    const respHeaders = new Headers();
    for (const [k, v] of upstream.headers.entries()) {
      const lower = k.toLowerCase();
      if (lower === 'transfer-encoding' || lower === 'connection') continue;
      respHeaders.append(k, v);
    }
    return new Response(upstream.body, {
      status: upstream.status,
      headers: respHeaders,
    });
  }

  if (url.hostname === 'image.local.test' || url.hostname === 'video.local.test') {
    let rel;
    try {
      rel = decodeURIComponent(url.pathname).replace(/^\/+/, '');
    } catch {
      return new Response('Bad media path', { status: 400 });
    }
    const full = path.resolve(MEDIA_ROOT, rel);
    const base = path.resolve(MEDIA_ROOT) + path.sep;
    if (!full.startsWith(base) || !fs.existsSync(full) || !fs.statSync(full).isFile()) {
      return new Response('Media not found', { status: 404 });
    }
    // Simulate locked Cloudflare Images server-side blur derivative when cf.image is set
    if (request.cf && request.cf.image) {
      const svg = mockBlurredPreviewSvg(rel);
      const headers = new Headers({
        'content-type': 'image/svg+xml; charset=utf-8',
        'cache-control': 'private, no-store',
        'cf-resized': 'internal=ok/q=30 n=360+270 c=360',
        'x-local-cf-image': JSON.stringify(request.cf.image),
      });
      return new Response(request.method === 'HEAD' ? null : svg, {
        status: 200,
        headers,
      });
    }
    const buf = fs.readFileSync(full);
    const headers = new Headers({
      'content-type': contentTypeFor(full),
      'cache-control': 'private, no-store',
    });
    return new Response(request.method === 'HEAD' ? null : buf, {
      status: 200,
      headers,
    });
  }

  return new Response(`Blocked local outbound host: ${url.hostname}`, { status: 502 });
}

const MF_PERSIST_BASE = path.join(TARGET_DIR, 'tmp');
fs.mkdirSync(MF_PERSIST_BASE, { recursive: true });
const ownsPersistDir = !process.env.MF_PERSIST_DIR;
const MF_PERSIST_DIR =
  process.env.MF_PERSIST_DIR ||
  fs.mkdtempSync(path.join(MF_PERSIST_BASE, 'mf-dev-'));

const gatewaySharedConfig = {
  outboundService,
  bindings: {
    SITE_SECRET,
    CF_ACCESS_AUD: 'local-admin',
    ADMIN_ALLOWED_EMAILS: 'admin@localhost',
    CF_ACCESS_CLIENT_ID: 'local-dev-client',
    CF_ACCESS_CLIENT_SECRET: 'local-dev-secret',
    API_UPSTREAM: 'https://api.local.test',
    IMAGE_UPSTREAM: 'https://image.local.test',
    VIDEO_UPSTREAM: 'https://video.local.test',
  },
  serviceBindings: {
    USER_WORKER: 'lets-embed-user-worker',
    ADMIN_DASHBOARD_WORKER: {
      name: 'lets-embed-admin-dashboard-worker',
      props: { gallery_admin: true },
    },
  },
  durableObjects: {
    USER_ACCOUNT: {
      className: 'UserAccount',
      scriptName: 'lets-embed-user-worker',
      useSQLite: true,
    },
    SITE_POLICY: {
      className: 'SitePolicyDO',
      scriptName: 'lets-embed-user-worker',
      useSQLite: true,
    },
  },
};

const mf = new Miniflare({
  ...convertV4MiniflareOptions({
    cf: false,
    host: HOST,
    port: PORT,
    workers: [
      // Match production Cloudflare Access scoping (F31): ONLY `/admin` and `/admin/*`
      // receive a Cloudflare Access identity (`admin@localhost`); all public gallery,
      // `/user/*`, `/media/*`, and `/api/safety/reveal` routes run unprivileged so guest
      // sessions (`__Host-le_guest_sid`) and metering are exercised faithfully!
      {
        ...builtWorker('gateway_worker'),
        ...gatewaySharedConfig,
        name: 'lets-embed-gateway-admin',
        routes: ['*/admin', '*/admin/*'],
        access: { aud: 'local-admin', identity: { email: 'admin@localhost' } },
      },
      {
        ...builtWorker('gateway_worker'),
        ...gatewaySharedConfig,
        name: 'lets-embed-gateway-worker',
        routes: ['*/*'],
      },
      {
        ...builtWorker('user_worker'),
        name: 'lets-embed-user-worker',
        assets: {
          directory: path.join(ROOT, 'user_worker/assets'),
          binding: 'ASSETS',
          run_worker_first: true,
          routerConfig: { has_user_worker: true },
          assetConfig: { html_handling: 'none' },
        },
        bindings: {
          SITE_SECRET,
          SIWE_DOMAIN: `127.0.0.1:${PORT}`,
          PUBLIC_URL: `http://127.0.0.1:${PORT}`,
          DEPLOYMENT_ID: 'lets-embed-local',
          CHAIN_ID: '1',
          RPC_URL: 'https://ethereum-rpc.publicnode.com,https://eth.drpc.org,https://1rpc.io/eth',
          SOL_RPC_URL: 'https://api.mainnet-beta.solana.com,https://solana-rpc.publicnode.com',
        },
        d1Databases: { DB: 'lets-embed-local-db' },
        durableObjects: {
          USER_ACCOUNT: { className: 'UserAccount', useSQLite: true },
          AUTH_CHALLENGE: { className: 'AuthChallengeDO', useSQLite: true },
          SITE_POLICY: { className: 'SitePolicyDO', useSQLite: true },
        },
      },
      {
        ...builtWorker('admin_dashboard_worker'),
        name: 'lets-embed-admin-dashboard-worker',
        outboundService,
        assets: {
          directory: path.join(ROOT, 'admin_dashboard_worker/assets'),
          binding: 'ASSETS',
          run_worker_first: true,
          routerConfig: { has_user_worker: true },
          assetConfig: { html_handling: 'none' },
        },
        bindings: {
          SITE_SECRET,
          APP_ORIGIN: 'https://api.local.test',
          CF_ACCESS_CLIENT_ID: 'local-dev-client',
          CF_ACCESS_CLIENT_SECRET: 'local-dev-secret',
          SIWE_DOMAIN: `127.0.0.1:${PORT}`,
          PUBLIC_URL: `http://127.0.0.1:${PORT}`,
          DEPLOYMENT_ID: 'lets-embed-local',
        },
        d1Databases: { DB: 'lets-embed-local-db' },
        durableObjects: {
          USER_ACCOUNT: {
            className: 'UserAccount',
            scriptName: 'lets-embed-user-worker',
            useSQLite: true,
          },
          SITE_POLICY: {
            className: 'SitePolicyDO',
            scriptName: 'lets-embed-user-worker',
            useSQLite: true,
          },
        },
      },
    ],
  }),
  resourcePersistencePath: MF_PERSIST_DIR,
});

function discoverMigrationFiles(migrationsDir) {
  const files = fs
    .readdirSync(migrationsDir, { withFileTypes: true })
    .filter((entry) => entry.isFile() && /^[0-9].*\.sql$/.test(entry.name))
    .map((entry) => entry.name)
    .sort((a, b) => {
      const numA = parseInt(a, 10);
      const numB = parseInt(b, 10);
      if (numA !== numB) return numA - numB;
      return a < b ? -1 : a > b ? 1 : 0;
    });
  if (files.length === 0) {
    throw new Error(`No numbered SQL migration files found in ${migrationsDir}`);
  }
  return files;
}

const url = await mf.ready;
const db = await mf.getD1Database('DB', 'lets-embed-user-worker');
const migrationsDir = path.join(ROOT, 'user_worker/migrations');
const migrationFiles = discoverMigrationFiles(migrationsDir);

const createTrackerRes = await db
  .prepare(
    'CREATE TABLE IF NOT EXISTS _local_e2e_migrations (filename TEXT PRIMARY KEY, applied_at INTEGER NOT NULL)'
  )
  .run();
if (createTrackerRes && createTrackerRes.success === false) {
  throw new Error(
    `Failed to initialize _local_e2e_migrations table: ${createTrackerRes.error || 'unknown D1 error'}`
  );
}

const appliedQuery = await db.prepare('SELECT filename FROM _local_e2e_migrations').all();
if (appliedQuery && appliedQuery.success === false) {
  throw new Error(
    `Failed to query _local_e2e_migrations: ${appliedQuery.error || 'unknown D1 error'}`
  );
}
const appliedMigrations = new Set((appliedQuery.results || []).map((row) => row.filename));

// Baseline already-applied migrations on pre-existing unjournaled `MF_PERSIST_DIR` databases
// created before `_local_e2e_migrations` existed so `0004_policy_v3.sql` / `0006_account_merges.sql`
// don't fail on duplicate `ALTER TABLE` columns while any newer migrations (e.g. `0007`) still run.
const baselined = [];
if (appliedMigrations.size === 0) {
  const tablesQuery = await db
    .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
    .all();
  const existingTables = new Set((tablesQuery.results || []).map((row) => row.name));
  const usersV2Cols = new Set();
  if (existingTables.has('users_v2')) {
    const colsQuery = await db.prepare('PRAGMA table_info(users_v2)').all();
    for (const row of colsQuery.results || []) {
      if (row && typeof row.name === 'string') {
        usersV2Cols.add(row.name);
      }
    }
  }
  const settingsCols = existingTables.has('site_settings')
    ? (await db.prepare('PRAGMA table_info(site_settings)').all()).results.map((row) => row.name)
    : [];
  const hasExistingSchema =
    existingTables.has('users') ||
    existingTables.has('site_settings') ||
    existingTables.has('users_v2') ||
    existingTables.has('provider_secret_versions') ||
    existingTables.has('account_merges') ||
    existingTables.has('user_hidden_items') ||
    existingTables.has('pending_unlink_revocations');
  if (hasExistingSchema) {
    const isAlreadyApplied = (filename) => {
      if (filename.startsWith('0001_')) return existingTables.has('users');
      if (filename.startsWith('0002_')) return existingTables.has('site_settings');
      if (filename.startsWith('0003_')) return existingTables.has('users_v2');
      if (filename.startsWith('0004_')) return usersV2Cols.has('pref_version');
      if (filename.startsWith('0005_')) return existingTables.has('provider_secret_versions');
      if (filename.startsWith('0006_')) {
        return usersV2Cols.has('merged_into') || existingTables.has('account_merges');
      }
      if (filename.startsWith('0007_')) return existingTables.has('user_hidden_items');
      if (filename.startsWith('0008_')) return existingTables.has('pending_unlink_revocations');
      if (filename.startsWith('0009_')) return existingTables.has('merge_tickets');
      if (filename.startsWith('0010_')) return settingsCols.includes('activated_at');
      return false;
    };
    const nowSecs = Math.floor(Date.now() / 1000);
    const baselineStmts = [];
    for (const file of migrationFiles) {
      if (isAlreadyApplied(file)) {
        baselineStmts.push(
          db
            .prepare('INSERT OR IGNORE INTO _local_e2e_migrations (filename, applied_at) VALUES (?, ?)')
            .bind(file, nowSecs)
        );
        appliedMigrations.add(file);
        baselined.push(file);
      }
    }
    if (baselineStmts.length > 0) {
      await db.batch(baselineStmts);
    }
  }
}

const newlyApplied = [];
let skippedCount = 0;
for (const file of migrationFiles) {
  if (appliedMigrations.has(file)) {
    skippedCount += 1;
    continue;
  }
  const fullPath = path.join(migrationsDir, file);
  const stmts = splitSqlStatements(fs.readFileSync(fullPath, 'utf8'));
  const nowSecs = Math.floor(Date.now() / 1000);
  const batch = [
    ...stmts.map((s) => db.prepare(s)),
    db
      .prepare('INSERT INTO _local_e2e_migrations (filename, applied_at) VALUES (?, ?)')
      .bind(file, nowSecs),
  ];
  let results;
  try {
    results = await db.batch(batch);
  } catch (err) {
    throw new Error(`D1 migration '${file}' failed: ${err?.message || err}`, { cause: err });
  }
  const failedResult = Array.isArray(results) ? results.find((r) => r && r.success === false) : null;
  if (failedResult) {
    throw new Error(
      `D1 migration '${file}' failed: ${failedResult.error || 'statement returned success=false'}`
    );
  }
  newlyApplied.push(file);
}
console.log(
  `[local-dev-workers] D1 migrations ready: applied=${newlyApplied.length}${
    newlyApplied.length ? ` [${newlyApplied.join(', ')}]` : ''
  }, baselined=${baselined.length}${
    baselined.length ? ` [${baselined.join(', ')}]` : ''
  }, skipped=${skippedCount}, total=${migrationFiles.length}`
);

// Bootstrap Policy v3 rev 1 with open public browsing & unlimited local dev allowance
// via the real /admin API pipeline (validates AdminAssertion v2 + D1 + SitePolicyDO ACK).
const origin = `http://127.0.0.1:${PORT}`;
const overviewResp = await mf.dispatchFetch(`${origin}/admin/api/overview`);
if (!overviewResp.ok) {
  throw new Error(
    `Bootstrap /admin/api/overview failed: ${overviewResp.status} ${await overviewResp.text()}`
  );
}
const overview = await overviewResp.json();
const access = {
  ...overview.access,
  login_required: false,
  items: (overview.access.items || []).map((item) => ({ ...item, daily_free: -1 })),
};
const saveResp = await mf.dispatchFetch(`${origin}/admin/api/settings/access`, {
  method: 'POST',
  headers: {
    'content-type': 'application/json',
    origin,
    'x-admin-csrf': '1',
    'x-requested-with': 'fetch',
  },
  body: JSON.stringify({
    revision: overview.revision,
    access,
  }),
});
if (!saveResp.ok) {
  throw new Error(
    `Bootstrap /admin/api/settings/access failed: ${saveResp.status} ${await saveResp.text()}`
  );
}
const saved = await saveResp.json();
console.log(
  `[local-dev-workers] Bootstrapped Policy v3 rev=${saved.revision} activation_status=${saved.activation_status} digest=${String(saved.policy_digest || '').slice(0, 12)}...`
);
console.log(`[local-dev-workers] READY origin=${origin} upstream=${WEB_MANAGED_ORIGIN} listen=${url.origin}`);

let shuttingDown = false;
async function shutdown(code = 0) {
  if (shuttingDown) return;
  shuttingDown = true;
  try {
    await mf.dispose();
  } catch {
    // Ignore dispose race on shutdown
  }
  if (ownsPersistDir) {
    try {
      fs.rmSync(MF_PERSIST_DIR, { recursive: true, force: true });
    } catch {
      // Ignore cleanup race
    }
  }
  process.exit(code);
}

process.on('SIGINT', () => shutdown(0));
process.on('SIGTERM', () => shutdown(0));
