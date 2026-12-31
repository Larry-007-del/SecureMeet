import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { assertRuntimeSecrets } from './crypto.js';
import { JsonStore } from './store.js';
import { SecureMeetService, HttpError } from './service.js';
import { seedDemoData } from './seed.js';
import { renderMinutesPrintableHtml, buildMinutesPdfBuffer, PDF_LAYOUT_CONFIG } from './pdf-layout.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');
const MAX_BODY_BYTES = 1024 * 1024; // 1 MB
const SESSION_COOKIE = 'sm_session';

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
};

function applySecurityHeaders(res, isApi = false) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
  );
  if (isApi) {
    res.setHeader('Cache-Control', 'no-store');
  }
}

function readJsonBody(req, maxBytes = MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let totalBytes = 0;
    let aborted = false;
    req.on('data', (chunk) => {
      if (aborted) return;
      totalBytes += chunk.length;
      if (totalBytes > maxBytes) {
        aborted = true;
        req.resume();
        reject(new HttpError(413, 'Request body too large.'));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (aborted) return;
      if (chunks.length === 0) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(new HttpError(400, 'Invalid JSON request body.'));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, data) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(data));
}

function parseCookies(req) {
  const raw = req.headers.cookie || '';
  const cookies = {};
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    cookies[key] = decodeURIComponent(val);
  }
  return cookies;
}

function setSessionCookie(res, token) {
  const secureFlag =
    process.env.NODE_ENV === 'production' || process.env.SECUREMEET_COOKIE_SECURE === 'true'
      ? '; Secure'
      : '';
  res.setHeader(
    'Set-Cookie',
    `${SESSION_COOKIE}=${encodeURIComponent(token)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200${secureFlag}`
  );
}

function clearSessionCookie(res) {
  res.setHeader('Set-Cookie', `${SESSION_COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0`);
}

function getAuthToken(req) {
  const auth = req.headers.authorization || '';
  if (auth.startsWith('Bearer ')) {
    return { token: auth.slice(7).trim(), viaCookie: false };
  }
  const cookies = parseCookies(req);
  if (cookies[SESSION_COOKIE]) {
    return { token: cookies[SESSION_COOKIE], viaCookie: true };
  }
  return { token: null, viaCookie: false };
}

export function createAppServer({ dbPath, seed = false } = {}) {
  if (process.env.NODE_ENV === 'production') {
    assertRuntimeSecrets();
  }
  const store = new JsonStore(dbPath);
  const service = seed ? seedDemoData(store) : new SecureMeetService(store);

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
      const pathname = url.pathname;
      const method = req.method || 'GET';
      const isApi = pathname.startsWith('/api/');
      applySecurityHeaders(res, isApi);

      // Health check
      if (method === 'GET' && pathname === '/api/health') {
        return sendJson(res, 200, {
          status: 'ok',
          pdf_layout_status: PDF_LAYOUT_CONFIG.status,
        });
      }

      // Public Login
      if (method === 'POST' && pathname === '/api/auth/login') {
        const body = await readJsonBody(req);
        const result = service.login(body);
        setSessionCookie(res, result.token);
        return sendJson(res, 200, result);
      }

      // Register (Admin-only by default; forces Guest if public register env flag is enabled)
      if (method === 'POST' && pathname === '/api/auth/register') {
        const body = await readJsonBody(req);
        const { token } = getAuthToken(req);
        const actor = token ? service.authenticate(token) : null;
        const user = service.registerUser(actor, body);
        return sendJson(res, 201, { user });
      }

      // Authenticated API routes
      if (isApi) {
        const { token, viaCookie } = getAuthToken(req);
        const actor = token ? service.authenticate(token) : null;
        if (!actor) {
          return sendJson(res, 401, { error: 'Authentication required.' });
        }

        // Origin check for state-changing cookie-authenticated requests (CSRF defense)
        if (viaCookie && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method) && req.headers.origin) {
          let originHost = null;
          try {
            originHost = new URL(req.headers.origin).host;
          } catch {
            originHost = null;
          }
          if (originHost !== req.headers.host) {
            return sendJson(res, 403, { error: 'Cross-origin request blocked.' });
          }
        }

        if (method === 'POST' && pathname === '/api/auth/logout') {
          service.logout(actor, token);
          clearSessionCookie(res);
          return sendJson(res, 200, { ok: true });
        }

        if (method === 'GET' && pathname === '/api/me') {
          const { password_hash, ...safeUser } = actor;
          return sendJson(res, 200, { user: safeUser });
        }

        if (method === 'GET' && pathname === '/api/users') {
          return sendJson(res, 200, { users: service.listUsers(actor) });
        }

        if (method === 'GET' && pathname === '/api/meetings') {
          return sendJson(res, 200, { meetings: service.listMeetings(actor) });
        }

        if (method === 'POST' && pathname === '/api/meetings') {
          const body = await readJsonBody(req);
          const meeting = service.createMeeting(actor, body);
          return sendJson(res, 201, { meeting });
        }

        const meetingMatch = pathname.match(/^\/api\/meetings\/([^/]+)$/);
        if (method === 'GET' && meetingMatch) {
          return sendJson(res, 200, service.getMeetingForUser(actor, meetingMatch[1]));
        }

        const minutesMatch = pathname.match(/^\/api\/meetings\/([^/]+)\/minutes$/);
        if (method === 'PUT' && minutesMatch) {
          const body = await readJsonBody(req);
          const version = service.updateMinutes(actor, minutesMatch[1], body.content || body, body.summary_note);
          return sendJson(res, 200, { version });
        }

        const redactionMatch = pathname.match(/^\/api\/meetings\/([^/]+)\/redactions$/);
        if (method === 'POST' && redactionMatch) {
          const body = await readJsonBody(req);
          const redaction = service.addManualRedaction(actor, redactionMatch[1], body);
          return sendJson(res, 201, { redaction });
        }

        const versionsMatch = pathname.match(/^\/api\/meetings\/([^/]+)\/versions$/);
        if (method === 'GET' && versionsMatch) {
          return sendJson(res, 200, { versions: service.listVersions(actor, versionsMatch[1]) });
        }

        const rollbackMatch = pathname.match(/^\/api\/meetings\/([^/]+)\/rollback$/);
        if (method === 'POST' && rollbackMatch) {
          const body = await readJsonBody(req);
          const version = service.rollbackMinutes(actor, rollbackMatch[1], body.target_version);
          return sendJson(res, 200, { version });
        }

        const exportHtmlMatch = pathname.match(/^\/api\/meetings\/([^/]+)\/export\/html$/);
        if (method === 'GET' && exportHtmlMatch) {
          const view = service.getMeetingForUser(actor, exportHtmlMatch[1]);
          const exportMeta = service.getExportMetadata(actor, view);
          const html = renderMinutesPrintableHtml(view, exportMeta);
          service.logAudit({
            actor,
            action: 'minutes.export_html',
            resourceType: 'meeting',
            resourceId: exportHtmlMatch[1],
            metadata: {
              version: view.minutes?.version ?? null,
              access_tier: view.minutes?.access_tier ?? null,
              document_hash: exportMeta.documentHash,
              disclosed_redaction_ids: view.minutes?.disclosed_redaction_ids || [],
              disclosure_ids: exportMeta.disclosures.map((d) => d.id),
            },
          });
          res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
          return res.end(html);
        }

        const exportPdfMatch = pathname.match(/^\/api\/meetings\/([^/]+)\/export\/pdf$/);
        if (method === 'GET' && exportPdfMatch) {
          const view = service.getMeetingForUser(actor, exportPdfMatch[1]);
          const exportMeta = service.getExportMetadata(actor, view);
          const pdfBuffer = buildMinutesPdfBuffer(view, exportMeta);
          const safeId = exportPdfMatch[1].replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 64) || 'meeting';
          service.logAudit({
            actor,
            action: 'minutes.export_pdf',
            resourceType: 'meeting',
            resourceId: exportPdfMatch[1],
            metadata: {
              version: view.minutes?.version ?? null,
              access_tier: view.minutes?.access_tier ?? null,
              document_hash: exportMeta.documentHash,
              disclosed_redaction_ids: view.minutes?.disclosed_redaction_ids || [],
              disclosure_ids: exportMeta.disclosures.map((d) => d.id),
            },
          });
          res.writeHead(200, {
            'Content-Type': 'application/pdf',
            'Content-Disposition': `attachment; filename="securemeet-minutes-${safeId}.pdf"`,
          });
          return res.end(pdfBuffer);
        }

        if (method === 'GET' && pathname === '/api/disclosures') {
          return sendJson(res, 200, { disclosures: service.listDisclosures(actor) });
        }

        if (method === 'POST' && pathname === '/api/disclosures') {
          const body = await readJsonBody(req);
          const disclosure = service.requestDisclosure(actor, body);
          return sendJson(res, 201, { disclosure });
        }

        const decideMatch = pathname.match(/^\/api\/disclosures\/([^/]+)\/decide$/);
        if (method === 'POST' && decideMatch) {
          const body = await readJsonBody(req);
          const disclosure = service.decideDisclosure(actor, decideMatch[1], body);
          return sendJson(res, 200, { disclosure });
        }

        const revokeMatch = pathname.match(/^\/api\/disclosures\/([^/]+)\/revoke$/);
        if (method === 'POST' && revokeMatch) {
          const body = await readJsonBody(req);
          const disclosure = service.revokeDisclosure(actor, revokeMatch[1], body);
          return sendJson(res, 200, { disclosure });
        }

        if (method === 'GET' && pathname === '/api/audit-logs') {
          return sendJson(res, 200, { audit_logs: service.listAuditLogs(actor) });
        }

        return sendJson(res, 404, { error: 'API route not found.' });
      }

      // Hardened static file serving
      const safeRelPath = pathname === '/' ? 'index.html' : decodeURIComponent(pathname).replace(/^\/+/, '');
      const fullPath = path.resolve(PUBLIC_DIR, safeRelPath);
      if (!fullPath.startsWith(PUBLIC_DIR + path.sep)) {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        return res.end('Not found');
      }
      let stat;
      try {
        stat = fs.statSync(fullPath);
      } catch {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        return res.end('Not found');
      }
      if (!stat.isFile()) {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        return res.end('Not found');
      }
      const ext = path.extname(fullPath);
      res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' });
      fs.createReadStream(fullPath).pipe(res);
    } catch (err) {
      const status = err instanceof HttpError ? err.status : 500;
      const message = err instanceof HttpError ? err.message : 'Internal server error';
      if (!(err instanceof HttpError)) console.error('[SecureMeet]', err);
      sendJson(res, status, { error: message });
    }
  });

  return { server, store, service };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  assertRuntimeSecrets();
  const port = Number(process.env.PORT || 3000);
  const seed = process.env.SECUREMEET_SEED === 'true';
  const { server } = createAppServer({ seed });
  server.listen(port, () => {
    console.log(`SecureMeet server running at http://localhost:${port}`);
    if (!seed) {
      console.log('Tip: Run "npm run seed" (or start with SECUREMEET_SEED=true) on a fresh dev DB.');
    }
  });
}
