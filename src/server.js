import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { JsonStore } from './store.js';
import { SecureMeetService, HttpError } from './service.js';
import { seedDemoData } from './seed.js';
import { renderMinutesPrintableHtml, buildMinutesPdfBuffer, PDF_LAYOUT_CONFIG } from './pdf-layout.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
};

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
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

function getBearerToken(req, url) {
  const auth = req.headers.authorization || '';
  if (auth.startsWith('Bearer ')) return auth.slice(7).trim();
  const queryToken = url.searchParams.get('token');
  return queryToken || null;
}

export function createAppServer({ dbPath } = {}) {
  const store = new JsonStore(dbPath);
  const service = seedDemoData(store);

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
      const pathname = url.pathname;
      const method = req.method || 'GET';

      // Health check
      if (method === 'GET' && pathname === '/api/health') {
        return sendJson(res, 200, {
          status: 'ok',
          pdf_layout_status: PDF_LAYOUT_CONFIG.status,
        });
      }

      // Public Auth endpoints
      if (method === 'POST' && pathname === '/api/auth/login') {
        const body = await readJsonBody(req);
        return sendJson(res, 200, service.login(body));
      }

      if (method === 'POST' && pathname === '/api/auth/register') {
        const body = await readJsonBody(req);
        const user = service.createUser({
          name: body.name,
          email: body.email,
          password: body.password,
          roleLevel: body.role_level ?? 3,
          department: body.department,
        });
        return sendJson(res, 201, { user });
      }

      // Authenticated API routes
      if (pathname.startsWith('/api/')) {
        const token = getBearerToken(req, url);
        const actor = service.authenticate(token);
        if (!actor) {
          return sendJson(res, 401, { error: 'Authentication required.' });
        }

        if (method === 'GET' && pathname === '/api/me') {
          const { password_hash, ...safeUser } = actor;
          return sendJson(res, 200, { user: safeUser });
        }

        if (method === 'GET' && pathname === '/api/users') {
          return sendJson(res, 200, { users: service.listUsers(actor) });
        }

        if (method === 'GET' && pathname === '/api/meetings') {
          return sendJson(res, 200, { meetings: service.listMeetings() });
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
          service.logAudit({
            actor,
            action: 'minutes.export_html',
            resourceType: 'meeting',
            resourceId: exportHtmlMatch[1],
          });
          res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
          return res.end(renderMinutesPrintableHtml(view));
        }

        const exportPdfMatch = pathname.match(/^\/api\/meetings\/([^/]+)\/export\/pdf$/);
        if (method === 'GET' && exportPdfMatch) {
          const view = service.getMeetingForUser(actor, exportPdfMatch[1]);
          service.logAudit({
            actor,
            action: 'minutes.export_pdf',
            resourceType: 'meeting',
            resourceId: exportPdfMatch[1],
          });
          const pdfBuffer = buildMinutesPdfBuffer(view);
          res.writeHead(200, {
            'Content-Type': 'application/pdf',
            'Content-Disposition': `attachment; filename="securemeet-minutes-${exportPdfMatch[1]}.pdf"`,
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

        if (method === 'GET' && pathname === '/api/audit-logs') {
          return sendJson(res, 200, { audit_logs: service.listAuditLogs(actor) });
        }

        return sendJson(res, 404, { error: 'API route not found.' });
      }

      // Static frontend files
      const safeRelPath = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
      const fullPath = path.resolve(PUBLIC_DIR, safeRelPath);
      if (!fullPath.startsWith(PUBLIC_DIR) || !fs.existsSync(fullPath)) {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        return res.end('Not found');
      }
      const ext = path.extname(fullPath);
      res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' });
      fs.createReadStream(fullPath).pipe(res);
    } catch (err) {
      const status = err instanceof HttpError ? err.status : 500;
      const message = err instanceof HttpError ? err.message : 'Internal server error';
      sendJson(res, status, { error: message });
    }
  });

  return { server, store, service };
}

if (import.meta.url === `file:///${process.argv[1].replace(/\\/g, '/')}`) {
  const port = Number(process.env.PORT || 3000);
  const { server } = createAppServer();
  server.listen(port, () => {
    console.log(`SecureMeet server running at http://localhost:${port}`);
  });
}
