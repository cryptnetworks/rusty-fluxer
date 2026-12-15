// SPDX-License-Identifier: AGPL-3.0-or-later
'use strict';

const {createHash} = require('node:crypto');
const {createReadStream, promises: fs} = require('node:fs');
const http = require('node:http');
const path = require('node:path');

const LOOPBACK = '127.0.0.1';
const AUTH_ROOTS = new Set(['login', 'register', 'forgot', 'reset', 'verify', 'authorize-ip', 'wasntme']);
const AUTH_CODES = new Set(['invite', 'gift', 'theme']);
const ADMIN_API = new Set([
  '/api/v1/oauth2/applications/1234567890123456789/public',
  '/api/v1/oauth2/authorize/consent', '/api/v1/oauth2/token', '/api/v1/oauth2/token/revoke',
  '/api/v1/admin/users', '/api/v1/admin/users/@me', '/api/v1/admin/guilds',
]);
const METHODS = new Set(['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE']);
const HOP_HEADERS = new Set([
  'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'proxy-connection',
  'te', 'trailer', 'transfer-encoding', 'upgrade', 'forwarded',
]);
const ASSET_TYPES = new Map(Object.entries({
  '.avif': 'image/avif', '.css': 'text/css; charset=utf-8', '.gif': 'image/gif',
  '.ico': 'image/x-icon', '.jpeg': 'image/jpeg', '.jpg': 'image/jpeg', '.json': 'application/json',
  '.js': 'text/javascript; charset=utf-8', '.map': 'application/json', '.mjs': 'text/javascript; charset=utf-8',
  '.mp3': 'audio/mpeg', '.mp4': 'video/mp4', '.ogg': 'audio/ogg', '.otf': 'font/otf',
  '.png': 'image/png', '.svg': 'image/svg+xml', '.ttf': 'font/ttf', '.txt': 'text/plain; charset=utf-8',
  '.wasm': 'application/wasm', '.wav': 'audio/wav', '.webm': 'video/webm', '.webmanifest': 'application/manifest+json',
  '.webp': 'image/webp', '.woff': 'font/woff', '.woff2': 'font/woff2',
}));

function readPort(value) {
  if (!/^[1-9][0-9]{0,4}$/.test(value) || Number(value) > 65535) throw new Error('Invalid companion port');
  return Number(value);
}

function readOrigin(value) {
  const url = new URL(value);
  if (url.protocol !== 'http:' || ![LOOPBACK, 'localhost'].includes(url.hostname) || url.origin !== value) {
    throw new Error('Invalid companion origin');
  }
  return url;
}

function parseTarget(value) {
  if (!value?.startsWith('/') || /[\u0000-\u0020\u007f#\\]/.test(value)) return null;
  const question = value.indexOf('?');
  const pathname = question < 0 ? value : value.slice(0, question);
  if (pathname.includes('//') || /%(?:2f|5c|2e|00)|(?:^|\/)\.{1,2}(?:\/|$)/i.test(pathname)) return null;
  return {pathname, query: question < 0 ? '' : value.slice(question)};
}

function safeHeaders(headers) {
  const connection = new Set((headers.connection ?? '').toLowerCase().split(',').map((name) => name.trim()));
  return Object.fromEntries(Object.entries(headers).filter(([name]) => (
    !HOP_HEADERS.has(name) && !connection.has(name) && !name.startsWith('x-forwarded-')
  )));
}

function requestAllowed(req, origin) {
  return req.headersDistinct.host?.length === 1 && req.headers.host === origin.host
    && (req.headers.origin === undefined || req.headers.origin === origin.origin)
    && (req.headers['sec-fetch-site'] === undefined
      || ['none', 'same-origin'].includes(req.headers['sec-fetch-site']));
}

function empty(response, status, headers = {}) {
  response.writeHead(status, {'Content-Length': 0, ...headers}).end();
}

function rejectUpgrade(socket, status) {
  socket.end(`HTTP/1.1 ${status} ${http.STATUS_CODES[status]}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
}

async function shell(file, origin) {
  const body = await fs.readFile(file);
  const html = body.toString('utf8').replace(/\r\n?/g, '\n');
  if (/\{\{(?:STATIC_CDN_ENDPOINT|MEDIA_ENDPOINT|CSP_NONCE_PLACEHOLDER)\}\}/.test(html)) {
    throw new Error('The lab requires a runtime-adapted stock HTML shell');
  }
  const scripts = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/gi)]
    .filter(([, code]) => code.length > 0)
    .map(([, code]) => `'sha256-${createHash('sha256').update(code).digest('base64')}'`);
  const csp = [
    "default-src 'self'", "base-uri 'none'", "object-src 'none'", "frame-ancestors 'none'",
    "form-action 'self'", "style-src 'self' 'unsafe-inline'", "font-src 'self' data:",
    "img-src 'self' data: blob:", "media-src 'self' data: blob:", "worker-src 'self' blob:",
    `connect-src 'self' ws://${origin.host}`,
    ["script-src 'self' 'wasm-unsafe-eval'", ...new Set(scripts)].join(' '),
  ].join('; ');
  return {body, csp};
}

function isAuthPath(pathname) {
  const [, first, code, ...tail] = pathname.replace(/\/$/, '').split('/');
  return AUTH_ROOTS.has(first) || (AUTH_CODES.has(first) && code &&
    (tail.length === 0 || (tail.length === 1 && tail[0] === 'login')));
}

async function localAsset(root, pathname) {
  let relative;
  try { relative = decodeURIComponent(pathname.slice(1)); } catch { return null; }
  if (!relative || /[\u0000-\u001f\u007f:\\]/.test(relative)
      || relative.split('/').some((part) => part.startsWith('.'))) return null;
  const type = pathname === '/manifest.json' ? 'application/manifest+json' : ASSET_TYPES.get(path.extname(relative));
  if (!type) return null;
  try {
    const file = await fs.realpath(path.join(root, relative));
    const inside = path.relative(root, file);
    if (inside === '..' || inside.startsWith('..' + path.sep) || path.isAbsolute(inside)) return null;
    const stat = await fs.stat(file);
    return stat.isFile() ? {file, size: stat.size, type} : null;
  } catch (error) {
    if (['ENOENT', 'ENOTDIR', 'ELOOP'].includes(error.code)) return null;
    throw error;
  }
}

function api(req, res, rustPort, target) {
  const backend = http.request({
    host: LOOPBACK, port: rustPort, method: req.method, path: target,
    headers: safeHeaders(req.headers), timeout: 15_000, agent: false,
  }, (response) => {
    const base = target.split('?')[0];
    if (rustPort === 8089 && (ADMIN_API.has('/api'+base) || base === '/v1/users/@me')) {
      // Request criteria, callback parameters and credentials are never logged.
    }
    res.writeHead(response.statusCode, safeHeaders(response.headers));
    response.on('error', () => res.destroy());
    response.pipe(res);
  });
  backend.on('timeout', () => backend.destroy());
  backend.on('error', () => res.headersSent ? res.destroy() : empty(res, 502));
  req.on('aborted', () => backend.destroy());
  res.on('close', () => {
    if (!res.writableFinished) backend.destroy();
  });
  req.pipe(backend);
}

function upgrade(req, socket, head, rustPort, origin) {
  socket.on('error', () => {});
  if (!requestAllowed(req, origin)) return rejectUpgrade(socket, 403);
  const target = parseTarget(req.url);
  if (!['/gateway'].includes(target?.pathname) || req.method !== 'GET' || req.httpVersion !== '1.1'
      || req.headers.upgrade?.toLowerCase() !== 'websocket') return rejectUpgrade(socket, 400);
  const backend = http.request({host: LOOPBACK, port: rustPort, path: req.url,
    headers: {...safeHeaders(req.headers), connection: 'Upgrade', upgrade: 'websocket'},
    timeout: 5000, agent: false});
  socket.pause();
  socket.once('close', () => backend.destroy());
  backend.once('timeout', () => backend.destroy());
  backend.once('error', () => rejectUpgrade(socket, 502));
  backend.once('response', (response) => {
    response.resume();
    rejectUpgrade(socket, response.statusCode);
  });
  backend.once('upgrade', (response, peer, upstreamHead) => {
    backend.setTimeout(0);
    const reply = ['HTTP/1.1 101 Switching Protocols'];
    for (let index = 0; index < response.rawHeaders.length; index += 2) {
      reply.push(`${response.rawHeaders[index]}: ${response.rawHeaders[index + 1]}`);
    }
    socket.write(reply.join('\r\n') + '\r\n\r\n', 'latin1');
    if (upstreamHead.length) socket.write(upstreamHead);
    if (head.length) peer.write(head);
    peer.on('error', () => socket.destroy());
    peer.on('close', () => socket.destroy());
    socket.on('close', () => peer.destroy());
    socket.setTimeout(120_000, () => socket.destroy());
    socket.pipe(peer).pipe(socket);
  });
  backend.end();
}

async function makeRelay({root, index, authIndex, origin, rustPort}) {
  root = await fs.realpath(root);
  const app = await shell(index ?? path.join(root, 'index.html'), origin);
  const auth = authIndex ? await shell(authIndex, origin) : app;
  async function serve(req, res) {
    if (!requestAllowed(req, origin)) return empty(res, 403);
    const target = parseTarget(req.url);
    if (!target) return empty(res, 400);
    const {pathname, query} = target;
    if (pathname === '/gateway' || pathname.startsWith('/gateway/')) return empty(res, 426);
    if (!METHODS.has(req.method)) return empty(res, 405);
    if ((req.method === 'GET' || req.method === 'HEAD') && ['/api/v1/admin/reports', '/api/v1/admin/report-groups', '/api/v1/admin/report-reasons', '/api/v1/admin/audit-logs'].includes(pathname)
      || ADMIN_API.has(pathname) || /^\/api\/v1\/admin\/guilds\/[0-9]+$/.test(pathname)
      || req.method === 'PATCH' && /^\/api\/v1\/admin\/reports\/[0-9]+$/.test(pathname)
      || (req.method === 'GET' || req.method === 'HEAD')
      && /^\/api\/v1\/admin\/(?:users\/[0-9]+(?:\/guilds)?|reports\/[0-9]+)$/.test(pathname)
      || (req.method === 'GET' || req.method === 'HEAD') && /^\/api\/v1\/admin\/audit-logs\/[0-9]+$/.test(pathname)
      || pathname === '/api/v1/users/@me'
      && req.headers.authorization?.startsWith('Bearer rf_stock_access_')) {
      return api(req, res, 8089, pathname.slice(4)+query);
    }
    if (pathname === '/admin' || pathname.startsWith('/admin/')) {
      return api(req, res, 3020, (pathname.slice(6) || '/')+query);
    }
    if (pathname === '/.well-known/fluxer' || pathname.startsWith('/api/')) {
      return api(req, res, rustPort, (pathname.startsWith('/api/') ? pathname.slice(4) : pathname)+query);
    }
    if (req.method !== 'GET' && req.method !== 'HEAD') return empty(res, 405, {Allow: 'GET, HEAD'});
    if (req.headers['transfer-encoding'] || (req.headers['content-length'] ?? '0') !== '0') return empty(res, 400);
    const direct = ['/', '/index.html', '/auth-index.html'].includes(pathname);
    const asset = direct ? null : await localAsset(root, pathname);
    if (asset) {
      res.writeHead(200, {'Content-Type': asset.type, 'Content-Length': asset.size,
        'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'public, max-age=3600'});
      if (req.method === 'HEAD') return res.end();
      const stream = createReadStream(asset.file);
      stream.on('error', () => res.destroy());
      res.once('close', () => stream.destroy());
      return stream.pipe(res);
    }
    const isPage = !path.posix.extname(pathname) && !pathname.startsWith('/.')
      && !/^\/(?:assets|avatars|badges|desktop|emoji|libs|marketing|media|web)(?:\/|$)/.test(pathname)
      && /(?:^|,|\s)text\/html(?:;|,|\s|$)/i.test(req.headers.accept ?? '');
    if (!direct && !isPage) return empty(res, 404);
    const selected = pathname === '/auth-index.html' || isAuthPath(pathname) ? auth : app;
    res.writeHead(200, {'Content-Type': 'text/html; charset=utf-8', 'Content-Length': selected.body.length,
      'Content-Security-Policy': selected.csp, 'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer', 'Cache-Control': 'no-store'});
    return res.end(req.method === 'HEAD' ? undefined : selected.body);
  }
  const server = http.createServer({headersTimeout: 10_000, requestTimeout: 30_000,
    connectionsCheckingInterval: 1000}, (req, res) => {
    serve(req, res).catch(() => res.headersSent ? res.destroy() : empty(res, 500));
  });
  server.maxConnections = 256;
  server.on('upgrade', (req, socket, head) => upgrade(req, socket, head, rustPort, origin));
  server.on('connect', (_req, socket) => rejectUpgrade(socket, 405));
  return server;
}

async function main(env) {
  const bind = env.RUSTY_ADMIN_BIND ?? LOOPBACK;
  if (![LOOPBACK, '0.0.0.0'].includes(bind)) throw new Error('Invalid companion bind');
  const origin = readOrigin(env.RUSTY_ADMIN_ORIGIN ?? `http://${LOOPBACK}:18188`);
  const port = readPort(env.RUSTY_ADMIN_PORT ?? (origin.port || '80'));
  const server = await makeRelay({root: env.RUSTY_ADMIN_ROOT ?? '/app/renderer/web',
    index: '/app/renderer/config/index.html', authIndex: '/app/renderer/config/auth.html',
    origin, rustPort: readPort(env.RUSTY_ADMIN_RUST_PORT ?? '8088')});
  server.on('error', (error) => {
    console.error('Admin companion listener failed (' + (error.code ?? 'unknown') + ')');
    process.exitCode = 1;
  });
  server.listen(port, bind, () => console.log('Admin companion relay listening'));
}

if (require.main === module) {
  main(process.env).catch(() => {
    console.error('Admin companion startup failed. Check the local relay configuration and adapted stock shells.');
    process.exitCode = 1;
  });
}
module.exports = {makeRelay};
