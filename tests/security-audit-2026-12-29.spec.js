import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import { createZoomEmbedServer } from '../zoom-embed/host.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const root = path.resolve(__dirname, '..');

describe('Security Audit Report Fixes Verification (2026-12-29)', () => {
  const serverSrc = fs.readFileSync(path.join(root, 'server', 'server.js'), 'utf8');
  const authMwSrc = fs.readFileSync(path.join(root, 'server', 'middleware', 'auth.js'), 'utf8');
  const authRouteSrc = fs.readFileSync(path.join(root, 'server', 'routes', 'auth.js'), 'utf8');
  const indexHtml = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
  const appJsx = fs.readFileSync(path.join(root, 'src', 'App.jsx'), 'utf8');
  const certDesigner = fs.readFileSync(path.join(root, 'src', 'pages', 'admin', 'CertificateDesigner.jsx'), 'utf8');
  const certUtils = fs.readFileSync(path.join(root, 'src', 'utils', 'certificates.js'), 'utf8');

  test('server.js enforces HTTPS redirect in production behind proxy', () => {
    assert.match(serverSrc, /forwardedProto === 'http'/);
    assert.match(serverSrc, /res\.redirect\(301, `https:\/\//);
    assert.match(serverSrc, /allowedHosts\.has\(reqHost\)/);
  });

  test('server.js CSP removes trycloudflare, bare wss:, and cdn.jsdelivr.net', () => {
    assert.doesNotMatch(serverSrc, /trycloudflare\.com/);
    assert.doesNotMatch(serverSrc, /"wss:"/);
    assert.doesNotMatch(serverSrc, /cdn\.jsdelivr\.net/);
    assert.match(serverSrc, /allowedWsOrigins/);
  });

  test('server.js sets Permissions-Policy, CORP same-site, and scopes CORS to API routes', () => {
    assert.match(serverSrc, /crossOriginResourcePolicy:\s*\{\s*policy:\s*"same-site"\s*\}/);
    assert.match(serverSrc, /'Permissions-Policy'/);
    assert.match(serverSrc, /app\.use\(\['\/api', '\/bfi-classroom\/api'\], cors\(corsOptions\)\);/);
    assert.doesNotMatch(serverSrc, /^\s*app\.use\(cors\(corsOptions\)\);/m);
  });

  test('server.js reduces Socket.IO maxHttpBufferSize to 1MB and sanitizes new_post', () => {
    assert.match(serverSrc, /maxHttpBufferSize:\s*1e6/);
    assert.doesNotMatch(serverSrc, /maxHttpBufferSize:\s*1e7/);
    assert.match(serverSrc, /const allowedActions = new Set\(\['delete', 'pin', 'create', 'update'\]\)/);
  });

  test('server.js serves .well-known/security.txt with dotfiles allow and returns 404 for unknown file-like paths', () => {
    assert.match(serverSrc, /app\.get\(\['\/\.well-known\/security\.txt', '\/bfi-classroom\/\.well-known\/security\.txt'\]/);
    assert.match(serverSrc, /sendFile\(securityTxt,\s*\{\s*dotfiles:\s*'allow'\s*\}\)/);
    assert.match(serverSrc, /NON_SPA_FILE_EXT_REGEX/);
  });

  test('passwordResetRequestLimiter counts HTTP 200 responses and protects forgot-password endpoints', () => {
    assert.match(authMwSrc, /export const passwordResetRequestLimiter = rateLimit\(\{[\s\S]*?skipSuccessfulRequests:\s*false/);
    assert.match(authRouteSrc, /router\.post\('\/forgot-password',\s*passwordResetRequestLimiter/);
    assert.match(authRouteSrc, /router\.post\('\/admin-forgot-password',\s*passwordResetRequestLimiter/);
  });

  test('passwordResetRequestLimiter actually decrements RateLimit-Remaining on HTTP 200', async () => {
    const prevEnv = process.env.NODE_ENV;
    process.env.NODE_ENV = 'production';
    try {
      const { passwordResetRequestLimiter } = await import('../server/middleware/auth.js');
      const app = express();
      app.post('/test-reset', passwordResetRequestLimiter, (_req, res) => res.status(200).json({ ok: true }));
      const srv = await new Promise((resolve) => {
        const s = app.listen(0, '127.0.0.1', () => resolve(s));
      });
      try {
        const url = `http://127.0.0.1:${srv.address().port}/test-reset`;
        const r1 = await fetch(url, { method: 'POST' });
        const r2 = await fetch(url, { method: 'POST' });
        assert.equal(r1.status, 200);
        assert.equal(r2.status, 200);
        const rem1 = Number(r1.headers.get('ratelimit-remaining'));
        const rem2 = Number(r2.headers.get('ratelimit-remaining'));
        assert.ok(Number.isFinite(rem1) && Number.isFinite(rem2), 'RateLimit-Remaining header must be present');
        assert.equal(rem2, rem1 - 1, 'RateLimit-Remaining must decrement even on HTTP 200 responses');
      } finally {
        await new Promise((resolve) => srv.close(resolve));
      }
    } finally {
      process.env.NODE_ENV = prevEnv;
    }
  });

  test('robots.txt and .well-known/security.txt exist with required directives', () => {
    const robots = fs.readFileSync(path.join(root, 'public', 'robots.txt'), 'utf8');
    const security = fs.readFileSync(path.join(root, 'public', '.well-known', 'security.txt'), 'utf8');
    assert.match(robots, /Disallow:\s*\/api\//);
    assert.match(robots, /Disallow:\s*\/admin\//);
    assert.match(security, /Contact:\s*mailto:/);
    assert.match(security, /Expires:/);
  });

  test('index.html removes dead jsDelivr docx-preview.css link', () => {
    assert.doesNotMatch(indexHtml, /cdn\.jsdelivr\.net/);
    assert.doesNotMatch(indexHtml, /docx-preview\.css/);
  });

  test('CertificateDesigner and certificates.js sanitize HTML with DOMPurify', () => {
    assert.match(certDesigner, /import DOMPurify from 'dompurify'/);
    assert.match(certDesigner, /DOMPurify\.sanitize\(rawHtml\)/);
    assert.match(certDesigner, /DOMPurify\.sanitize\(value \|\| ''\)/);
    assert.match(certUtils, /import DOMPurify from 'dompurify'/);
    assert.match(certUtils, /DOMPurify\.sanitize\(textContent\)/);
  });

  test('App.jsx lazy-loads all 12 admin routes inside Suspense', () => {
    const lazyAdmins = [
      'StudentManager', 'BatchManager', 'BatchDetail', 'TeacherManager',
      'CertificateDesigner', 'CourseMaterialsManager', 'Analytics', 'Reports',
      'AdditionalOptions', 'CourseMaker', 'AdminManagement', 'BroadcastManager',
    ];
    for (const comp of lazyAdmins) {
      assert.match(appJsx, new RegExp(`const ${comp} = lazy\\(\\(\\) => import\\('./pages/admin/${comp}'\\)\\);`));
    }
    assert.match(appJsx, /<Suspense fallback=/);
  });

  test('zoom-embed/host.js adds HSTS, Permissions-Policy, and CORP same-site', async () => {
    const tmpDir = fs.mkdtempSync(path.join(root, '.tmp-zoom-sec-'));
    fs.writeFileSync(path.join(tmpDir, 'index.html'), '<h1>ok</h1>');
    const server = createZoomEmbedServer({ root: tmpDir, parentOrigin: 'https://classroom.bfibd.org' });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const res = await fetch(`http://127.0.0.1:${server.address().port}/index.html`);
      assert.equal(res.status, 200);
      assert.equal(res.headers.get('strict-transport-security'), 'max-age=31536000; includeSubDomains');
      assert.equal(res.headers.get('cross-origin-resource-policy'), 'same-site');
      assert.match(res.headers.get('permissions-policy'), /camera=\(self\)/);
      assert.match(res.headers.get('content-security-policy'), /frame-ancestors https:\/\/classroom\.bfibd\.org/);
    } finally {
      await new Promise((resolve) => server.close(resolve));
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test('server.js sets Cache-Control: no-store on /api routes', () => {
    assert.match(
      serverSrc,
      /res\.setHeader\('Cache-Control',\s*'no-store, no-cache, must-revalidate, private'\);/
    );
    assert.match(
      serverSrc,
      /res\.setHeader\('Pragma',\s*'no-cache'\);/
    );
  });

  test('server.js global error handler returns 400 for malformed JSON and 413 for oversized payloads', () => {
    assert.match(serverSrc, /err\.type === 'entity\.parse\.failed'/);
    assert.match(serverSrc, /err instanceof SyntaxError && err\.status === 400 && 'body' in err/);
    assert.match(serverSrc, /res\.status\(400\)\.json\(\{\s*error:\s*'Invalid JSON payload'\s*\}\)/);
    assert.match(serverSrc, /err\.type === 'entity\.too\.large'/);
    assert.match(serverSrc, /res\.status\(413\)\.json\(\{\s*error:\s*'Payload too large'\s*\}\)/);
  });

  test('malformed JSON payload returns HTTP 400 instead of 500 at runtime', async () => {
    const app = express();
    app.use(express.json({ limit: '10kb' }));
    app.post('/echo', (req, res) => res.json(req.body));
    app.use((err, _req, res, _next) => {
      if (err && (err.type === 'entity.parse.failed' || (err instanceof SyntaxError && err.status === 400 && 'body' in err))) {
        return res.status(400).json({ error: 'Invalid JSON payload' });
      }
      if (err && err.type === 'entity.too.large') {
        return res.status(413).json({ error: 'Payload too large' });
      }
      return res.status(500).json({ error: 'Internal server error' });
    });

    const server = await new Promise((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });
    try {
      const res = await fetch(`http://127.0.0.1:${server.address().port}/echo`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{"broken":',
      });
      assert.equal(res.status, 400);
      const data = await res.json();
      assert.deepEqual(data, { error: 'Invalid JSON payload' });
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });

  test('AdminManagement.jsx keeps sudo_token in memory and never stores it in sessionStorage', () => {
    const adminMgmtSrc = fs.readFileSync(path.join(root, 'src', 'pages', 'admin', 'AdminManagement.jsx'), 'utf8');
    assert.doesNotMatch(adminMgmtSrc, /sessionStorage[\s\S]{0,40}sudo_token/);
    assert.doesNotMatch(adminMgmtSrc, /sudo_token/);
  });

  test('server.js checks Cloudflare CF-Visitor scheme for HTTP->HTTPS 301 redirect', () => {
    assert.match(serverSrc, /req\.headers\['cf-visitor'\]/);
    assert.match(serverSrc, /forwardedProto === 'http' \|\| cfScheme === 'http'/);
  });

  test('auth.js issues and clears HttpOnly bfi_access_token cookie alongside refresh cookie', () => {
    assert.match(authRouteSrc, /const ACCESS_COOKIE_NAME = 'bfi_access_token'/);
    assert.match(authRouteSrc, /function setAccessCookie\(req, res, token\)[\s\S]*?httpOnly:\s*true[\s\S]*?sameSite:\s*'lax'/);
    assert.match(authRouteSrc, /setAccessCookie\(req, res, accessToken\)/);
    assert.match(authRouteSrc, /setAccessCookie\(req, res, loginResult\.accessToken\)/);
    assert.match(authRouteSrc, /setAccessCookie\(req, res, newAccessToken\)/);
    assert.match(authRouteSrc, /clearAuthCookies\(res\)/);
  });

  test('authenticateToken and Socket.IO accept HttpOnly bfi_access_token cookie and reject literal null Bearer', () => {
    assert.match(authMwSrc, /bearerRaw !== 'null' && bearerRaw !== 'undefined'/);
    assert.match(authMwSrc, /req\.cookies\?\.bfi_access_token/);
    assert.match(serverSrc, /function readCookieFromHeader\(cookieHeader, name\)/);
    assert.match(serverSrc, /readCookieFromHeader\(socket\.handshake\.headers\.cookie, 'bfi_access_token'\)/);
  });

  test('Zero frontend source files persist or read JWT token in localStorage', () => {
    const srcRoot = path.join(root, 'src');
    const offending = [];
    const walk = (dir) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(full);
        else if (/\.(jsx?|tsx?)$/.test(entry.name)) {
          const text = fs.readFileSync(full, 'utf8');
          if (/localStorage\.(getItem|setItem|removeItem)\(['"]token['"]/.test(text)) {
            offending.push(path.relative(root, full));
          }
        }
      }
    };
    walk(srcRoot);
    assert.deepEqual(offending, []);
  });
});
