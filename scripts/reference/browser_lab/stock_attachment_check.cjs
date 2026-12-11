// SPDX-License-Identifier: AGPL-3.0-or-later
'use strict';

const {spawn} = require('node:child_process');
const {createHash, randomUUID} = require('node:crypto');
const {once} = require('node:events');
const fs = require('node:fs');
const fsp = require('node:fs/promises');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const {setTimeout: delay} = require('node:timers/promises');
const {parseArgs} = require('node:util');
const {constants: zstd, createZstdDecompress} = require('node:zlib');

const MAX_FILE_BYTES = 8 * 1024 * 1024;
const MAX_IMAGE_EDGE = 4096;
const MAX_IMAGE_PIXELS = 8 * 1024 * 1024;
const JPEG_HEADER_LIMIT = 256 * 1024;
const PROFILE_PREFIX = 'rusty-attachment-chrome-';
const composer = 'flx-channel-textarea-composer [data-lexical-editor="true"][contenteditable="true"],' +
  '[data-flx="channel.lexical-channel-textarea-content.lexical-composer-input.editor-change"][contenteditable="true"]';
const uploadButton = 'flx-channel-textarea-upload-column button';
const uploadItem = '[role="menuitem"]:has([data-flx="channel.textarea.textarea-plus-menu.paperclip-icon"])';
const draft = 'ul[data-flx="channel.channel-attachment-area.channel-attachment-area"]';
const downloadButton = 'button[data-flx="channel.embeds.attachments.attachment-file.button.download"]';
const downloadMore = 'button[data-flx="channel.embeds.attachments.textual-attachment-preview-footer.control-button.more-options"]';
const downloadItem = '[role="menuitem"]:has([data-flx="channel.embeds.attachments.textual-preview-context-menu.download-simple-icon"])';
const inlineImage = 'img[data-flx="channel.embeds.media.embed-image.image-element"]';
const openImage = 'button[data-flx="channel.embeds.media.embed-image.image-preview-handler.image-preview-handler.open-image-preview.button"]';
const viewerImage = 'img[data-flx="messaging.media-viewer-modal.render-media.image"]';
const viewerDownload = 'button:has([data-flx="messaging.media-modal.media-overlay-actions.download-icon"])';
const login = {
  name: 'form[name="login"] input[autocomplete^="username"],' +
    '[data-flx*="identifier-first"] input[autocomplete^="username"]',
  password: 'form[name="login"] input[type="password"],[data-flx*="identifier-first"] input[type="password"]',
  submit: 'form[name="login"] button[type="submit"],[data-flx="auth.flow.identifier-first.button.password-submit"]',
  next: '[data-flx="auth.flow.identifier-first.button.continue"]',
  choose: '[data-flx="auth.flow.auth-login-core.auth-login-method-picker.button.email"]',
};

class CheckFailure extends Error {}

function requireCheck(condition, message) {
  if (!condition) throw new CheckFailure(message);
}

function evidence(event, fields = {}) {
  console.log(JSON.stringify({event, ...fields}));
}

function urlOf(value) {
  try { return new URL(value); } catch { return null; }
}

function snowflake(value) {
  return typeof value === 'string' && /^[1-9][0-9]{0,19}$/.test(value);
}

function jpegDimensions(header) {
  if (header.length < 4 || header.readUInt16BE(0) !== 0xffd8) return null;
  let offset = 2;
  while (offset + 4 < header.length) {
    if (header[offset++] !== 0xff) return null;
    while (header[offset] === 0xff) offset++;
    const marker = header[offset++];
    if (!marker || marker === 0xda || marker === 0xd9 || offset + 2 > header.length) return null;
    const length = header.readUInt16BE(offset);
    if (length < 2 || offset + length > header.length) return null;
    // Ordinary generator-produced sequential and progressive JPEGs.
    if ([0xc0, 0xc1, 0xc2].includes(marker) && length >= 8 && header[offset + 2] === 8) {
      return {height: header.readUInt16BE(offset + 3), width: header.readUInt16BE(offset + 5)};
    }
    offset += length;
  }
  return null;
}

async function fixtureImage(file, extension, widthText, heightText) {
  if (extension === 'txt') {
    requireCheck(widthText === undefined && heightText === undefined, 'image dimensions apply only to PNG and JPEG fixtures');
    return null;
  }
  const width = Number(widthText);
  const height = Number(heightText);
  requireCheck(/^[1-9][0-9]{0,3}$/.test(widthText ?? '') && /^[1-9][0-9]{0,3}$/.test(heightText ?? '') &&
    width <= MAX_IMAGE_EDGE && height <= MAX_IMAGE_EDGE && width * height <= MAX_IMAGE_PIXELS,
  'PNG and JPEG fixtures require bounded generator dimensions in --width and --height');
  const png = extension === 'png';
  const handle = await fsp.open(file.path, 'r');
  let dimensions;
  try {
    const prefix = Buffer.alloc(Math.min(file.bytes, png ? 24 : JPEG_HEADER_LIMIT));
    const {bytesRead} = await handle.read(prefix, 0, prefix.length, 0);
    const header = prefix.subarray(0, bytesRead);
    if (png) {
      const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
      if (header.length === 24 && header.subarray(0, 8).equals(signature) &&
        header.readUInt32BE(8) === 13 && header.toString('ascii', 12, 16) === 'IHDR') {
        dimensions = {width: header.readUInt32BE(16), height: header.readUInt32BE(20)};
      }
    } else {
      dimensions = jpegDimensions(header);
    }
  } finally {
    await handle.close();
  }
  requireCheck(dimensions?.width === width && dimensions.height === height,
    'fixture header format or dimensions do not match the generator inputs');
  return {width, height, contentType: png ? 'image/png' : 'image/jpeg'};
}

async function input() {
  let args;
  try {
    ({values: args} = parseArgs({options: {
      base: {type: 'string'}, credentials: {type: 'string'}, fixture: {type: 'string'},
      guild: {type: 'string'}, channel: {type: 'string'}, browser: {type: 'string'},
      width: {type: 'string'}, height: {type: 'string'},
      timeout: {type: 'string', default: '120000'}, help: {type: 'boolean'},
    }}));
  } catch {
    throw new CheckFailure('invalid arguments; see --help');
  }
  if (args.help) {
    console.log('Usage: node stock_attachment_check.cjs --base http://127.0.0.1:<edge> ' +
      '--credentials <private JSON> --guild <id> --channel <id> --fixture <synthetic .txt|.png|.jpg|.jpeg>' +
      ' [--width <pixels> --height <pixels>] [--browser <Chrome executable>] [--timeout 120000]');
    console.log('Credentials file: login, password, optional profile.id. FLUXER_BROWSER_CREDENTIALS_FILE can supply its path.');
    console.log('PNG and JPEG runs require both generator dimensions. Every run verifies the exact uploaded bytes on download.');
    return null;
  }
  const target = urlOf(args.base);
  requireCheck(target && ['http:', 'https:'].includes(target.protocol) &&
    target.hostname === '127.0.0.1' && target.port && target.pathname === '/' &&
    !target.search && !target.hash && !target.username && !target.password,
  'base must be an explicit numeric loopback origin with a port');
  requireCheck(snowflake(args.guild) && snowflake(args.channel), 'guild and channel must be disposable numeric IDs');
  const budget = Number(args.timeout);
  requireCheck(Number.isSafeInteger(budget) && budget >= 5000 && budget <= 180000, 'timeout must be 5000 through 180000 ms');

  let account;
  try {
    const credentialPath = args.credentials || process.env.FLUXER_BROWSER_CREDENTIALS_FILE;
    const file = await fsp.lstat(credentialPath);
    requireCheck(file.isFile() && file.size <= 4096, 'invalid credential file');
    if (process.platform !== 'win32') {
      requireCheck((file.mode & 0o077) === 0, 'credential file permissions must be private');
    }
    const raw = JSON.parse(await fsp.readFile(credentialPath, 'utf8'));
    account = raw.ordinary ? {login: raw.ordinary.username, password: raw.ordinary.password, id: raw.ordinary.id} :
      {login: raw.login ?? raw.username, password: raw.password, id: raw.profile?.id ?? raw.id};
  } catch {
    throw new CheckFailure('cannot read the private disposable credential file');
  }
  requireCheck(typeof account.login === 'string' && account.login.length > 0 && account.login.length <= 320 &&
    typeof account.password === 'string' && account.password.length > 0 && account.password.length <= 1024 &&
    (account.id === undefined || snowflake(account.id)), 'disposable credential file has invalid fields');

  let fixturePath, stat;
  try {
    const declared = await fsp.lstat(args.fixture);
    requireCheck(declared.isFile(), 'fixture is not a regular file');
    fixturePath = await fsp.realpath(args.fixture);
    stat = await fsp.stat(fixturePath);
  } catch {
    throw new CheckFailure('cannot open the synthetic attachment fixture');
  }
  const fixtureName = path.basename(fixturePath);
  const extension = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}\.(txt|png|jpe?g)$/.exec(fixtureName)?.[1];
  requireCheck(extension && stat.isFile() && stat.size > 0 && stat.size <= MAX_FILE_BYTES,
    'fixture must be a bounded, plainly named synthetic .txt, .png, .jpg, or .jpeg file');
  const fixture = {path: fixturePath, name: fixtureName, bytes: stat.size};
  fixture.image = await fixtureImage(fixture, extension, args.width, args.height);
  const browser = args.browser || (process.platform === 'win32' ?
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe' : '/usr/bin/google-chrome');
  requireCheck(fs.existsSync(browser), 'Chrome executable unavailable');
  return {
    target, budget, account, browser, fixture,
    guild: args.guild, channel: args.channel, marker: 'Rusty attachment proof ' + randomUUID(),
  };
}

// All Chrome destinations except the single lab edge use this local sink. It
// never resolves a name, connects upstream, or allows CONNECT tunneling.
async function denyingProxy() {
  const connections = new Set();
  let blocked = 0;
  const server = net.createServer((socket) => {
    blocked++;
    connections.add(socket);
    socket.on('close', () => connections.delete(socket));
    socket.on('error', () => socket.destroy());
    socket.setTimeout(2000, () => socket.destroy());
    socket.once('data', () => socket.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n'));
  });
  server.listen({host: '127.0.0.1', port: 0, exclusive: true});
  await once(server, 'listening');
  return {
    port: server.address().port,
    blocked: () => blocked,
    close: () => new Promise((resolve) => {
      for (const connection of connections) connection.destroy();
      server.close(resolve);
    }),
  };
}

async function eventually(deadline, operation, failure) {
  while (Date.now() < deadline) {
    const result = await operation();
    if (result) return result;
    await delay(100);
  }
  throw new CheckFailure(failure);
}

class Cdp {
  constructor(socket) {
    this.socket = socket;
    this.sequence = 0;
    this.pending = new Map();
    this.events = new Map();
    socket.addEventListener('message', ({data}) => {
      const message = JSON.parse(data);
      const request = this.pending.get(message.id);
      if (request) {
        clearTimeout(request.timer);
        this.pending.delete(message.id);
        if (message.error) {
          const failure = new CheckFailure('Chrome command failed: ' + request.method);
          failure.transitioning = request.method === 'Runtime.evaluate' && message.error.code === -32000;
          request.reject(failure);
        } else request.resolve(message.result);
      } else {
        for (const callback of this.events.get(message.method) ?? []) callback(message.params);
      }
    });
    socket.addEventListener('close', () => {
      for (const request of this.pending.values()) {
        clearTimeout(request.timer);
        request.reject(new CheckFailure('Chrome debugging channel closed'));
      }
      this.pending.clear();
    });
  }

  on(method, callback) {
    if (!this.events.has(method)) this.events.set(method, []);
    this.events.get(method).push(callback);
  }

  send(method, params = {}) {
    return new Promise((resolve, reject) => {
      const id = ++this.sequence;
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new CheckFailure('Chrome command timed out: ' + method));
      }, 5000);
      this.pending.set(id, {resolve, reject, timer, method});
      try {
        this.socket.send(JSON.stringify({id, method, params}));
      } catch {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(new CheckFailure('Chrome debugging channel unavailable'));
      }
    });
  }
}

async function connect(address, port, kind) {
  const url = urlOf(address);
  requireCheck(url?.origin === 'ws://127.0.0.1:' + port &&
    url.pathname.startsWith('/devtools/' + kind + '/') && !url.search && !url.hash,
  'unexpected Chrome debugging address');
  const socket = new WebSocket(address);
  const ready = new Promise((resolve, reject) => {
    socket.addEventListener('open', resolve, {once: true});
    socket.addEventListener('error', () => reject(new CheckFailure('Chrome debugging handshake failed')), {once: true});
  });
  try {
    await Promise.race([ready, delay(5000, null, {ref: false}).then(() => {
      throw new CheckFailure('Chrome debugging handshake timed out');
    })]);
  } catch (error) {
    socket.close();
    throw error;
  }
  return new Cdp(socket);
}

class GatewayDecoder {
  constructor() {
    this.chunks = [];
    this.size = 0;
    this.queue = Promise.resolve();
    this.pendingCount = 0;
    this.stream = createZstdDecompress({params: {[zstd.ZSTD_d_windowLogMax]: 21}});
    this.stream.on('data', (chunk) => {
      this.size += chunk.length;
      if (this.size <= 1024 * 1024) this.chunks.push(chunk);
      else this.broken = true;
    });
    this.stream.on('error', () => { this.broken = true; });
  }

  read(encoded, consume) {
    if (this.broken) return;
    if (encoded.length > 350000 || this.pendingCount >= 32) {
      this.broken = true;
      return;
    }
    this.pendingCount++;
    this.queue = this.queue.then(async () => {
      if (this.broken) return;
      const bytes = Buffer.from(encoded, 'base64');
      await new Promise((resolve, reject) => {
        this.stream.write(bytes, (error) => error ? reject(error) : resolve());
      });
      if (!this.broken) consume(Buffer.concat(this.chunks, this.size).toString('utf8'));
      this.chunks = [];
      this.size = 0;
    }).catch(() => { this.broken = true; }).finally(() => this.pendingCount--);
  }
}

function observe(page, browser, options) {
  const origin = options.target.origin;
  const wsOrigin = origin.replace(/^http/, 'ws');
  const messagePath = '/channels/' + options.channel + '/messages';
  const assetPath = new RegExp('^/channels/' + options.channel + '/attachments/[1-9][0-9]{0,19}/[^/]+$');
  const apiPath = (url) => url.pathname.replace(/^\/api(?:\/v1)?(?=\/)/, '');
  const state = {
    responses: [], handshakes: [], messageIds: new Set(), downloads: new Map(),
    blocked: 0, authId: options.account.id, posted: null, chooser: null, downloadArmed: false,
  };
  const requests = new Map();
  const sockets = new Map();
  const localAsset = (raw) => {
    const url = urlOf(raw);
    return url?.origin === origin && assetPath.test(apiPath(url)) ? url : null;
  };
  const route = (request) => {
    const url = urlOf(request.url);
    if (url?.origin !== origin) return null;
    const pathname = apiPath(url);
    if (pathname === '/auth/login') return 'login';
    if (pathname === messagePath) return 'channel-messages';
    if (pathname === '/users/@me/attachment-token') return 'file-token';
    if (pathname === '/.well-known/fluxer') return 'discovery';
    if (localAsset(request.url)) return url.searchParams.has('mt') ? 'download-by-token' : 'attachment-preview';
    return null;
  };
  const matchingMessage = (message) => {
    const attachment = message?.attachments?.[0];
    const asset = localAsset(attachment?.proxy_url ?? attachment?.url);
    const image = options.fixture.image;
    const checkedImage = !image || (
      attachment?.content_type === image.contentType && attachment.width === image.width && attachment.height === image.height
    );
    return snowflake(message?.id) && message.channel_id === options.channel &&
      message.author?.id === state.authId && message.content === options.marker &&
      message.attachments?.length === 1 && attachment?.filename === options.fixture.name &&
      attachment.size === options.fixture.bytes && checkedImage && asset &&
      asset.pathname.includes('/attachments/' + attachment.id + '/') && asset.searchParams.get('mid') === message.id
      ? {id: message.id, pathname: asset.pathname} : null;
  };

  page.on('Fetch.requestPaused', ({requestId, request}) => {
    const url = urlOf(request.url);
    const allow = url && (url.origin === origin || url.origin === wsOrigin ||
      url.protocol === 'data:' || url.protocol === 'about:');
    if (!allow) state.blocked++;
    void page.send(allow ? 'Fetch.continueRequest' : 'Fetch.failRequest',
      allow ? {requestId} : {requestId, errorReason: 'BlockedByClient'}).catch(() => {});
  });
  page.on('Page.fileChooserOpened', ({backendNodeId}) => { state.chooser = backendNodeId; });
  page.on('Network.requestWillBeSent', ({requestId, request}) => {
    const name = route(request);
    if (!name) return;
    const headers = Object.entries(request.headers ?? {});
    requests.set(requestId, {route: name, method: request.method,
      authenticated: headers.some(([key]) => key.toLowerCase() === 'authorization'),
      multipart: headers.some(([key, value]) => key.toLowerCase() === 'content-type' && /^multipart\/form-data/i.test(value)),
      status: null});
  });
  page.on('Network.responseReceived', ({requestId, response}) => {
    const request = requests.get(requestId);
    if (!request) return;
    request.status = response.status;
    if (options.fixture.image && request.route === 'attachment-preview' &&
      ['image/png', 'image/jpeg', 'image/webp'].includes(response.mimeType)) {
      request.imageRepresentation = response.mimeType;
    }
    state.responses.push(request);
    evidence('http', request);
  });
  page.on('Network.loadingFailed', ({requestId}) => { requests.delete(requestId); });
  page.on('Network.loadingFinished', ({requestId}) => {
    const request = requests.get(requestId);
    requests.delete(requestId);
    if (request?.method !== 'POST' || request.status !== 200 ||
      !['login', 'channel-messages'].includes(request.route)) return;
    void page.send('Network.getResponseBody', {requestId}).then(({body, base64Encoded}) => {
      try {
        const data = JSON.parse(base64Encoded ? Buffer.from(body, 'base64').toString('utf8') : body);
        if (request.route === 'login') {
          if (!state.authId && snowflake(data.user_id)) state.authId = data.user_id;
          // Keep the test session credential in memory only for loopback logout.
          if (/^flx_[A-Za-z0-9]{36}$/.test(data.token)) state.logoutToken = data.token;
        } else if (request.authenticated && request.multipart) {
          state.posted = matchingMessage(data);
        }
      } catch {}
    }).catch(() => {});
  });

  page.on('Network.webSocketCreated', ({requestId, url: raw}) => {
    const url = urlOf(raw);
    if (url?.origin !== wsOrigin || url.pathname !== '/gateway') return;
    const compressed = url.searchParams.get('compress') === 'zstd-stream' &&
      ['1', 'true'].includes(url.searchParams.get('stream'));
    const socket = {status: null, compressed, hello: false, identify: false, ready: false, selected: false};
    if (compressed) socket.decoder = {incoming: new GatewayDecoder(), outgoing: new GatewayDecoder()};
    sockets.set(requestId, socket);
    state.handshakes.push(socket);
    evidence('socket-created', {versionOne: url.searchParams.get('v') === '1', zstdStream: compressed});
  });
  page.on('Network.webSocketHandshakeResponseReceived', ({requestId, response}) => {
    const socket = sockets.get(requestId);
    if (socket) {
      socket.status = response.status;
      evidence('socket-upgrade', {status: socket.status});
    }
  });
  function frame(direction, socket, text) {
    let data;
    try { data = JSON.parse(text); } catch { return; }
    if (direction === 'outgoing' && data.op === 2) {
      socket.identify = true;
      evidence('gateway', {opcode: 'IDENTIFY'});
    } else if (direction === 'incoming' && data.op === 10) {
      socket.hello = true;
      evidence('gateway', {opcode: 'HELLO'});
    } else if (direction === 'incoming' && data.op === 0 && data.t === 'READY') {
      socket.ready = data.s === 1 && snowflake(data.d?.user?.id);
      socket.userId = data.d?.user?.id;
      socket.selected = data.d?.guilds?.some((guild) => guild?.id === options.guild &&
        guild.channels?.some((channel) => channel?.id === options.channel)) ?? false;
      evidence('gateway', {opcode: 'READY', firstSequence: data.s === 1, selectedGuildAndChannel: socket.selected,
        userMatches: Boolean(state.authId && socket.userId === state.authId)});
    } else if (direction === 'incoming' && data.op === 0 && data.t === 'MESSAGE_CREATE') {
      const match = matchingMessage(data.d);
      if (match) state.messageIds.add(match.id);
    }
  }
  for (const [event, direction] of [
    ['Network.webSocketFrameSent', 'outgoing'], ['Network.webSocketFrameReceived', 'incoming'],
  ]) {
    page.on(event, ({requestId, response}) => {
      const socket = sockets.get(requestId);
      if (!socket || typeof response?.payloadData !== 'string') return;
      const consume = (text) => frame(direction, socket, text);
      if (response.opcode === 1) consume(response.payloadData);
      if (response.opcode === 2) socket.decoder?.[direction].read(response.payloadData, consume);
    });
  }

  browser.on('Browser.downloadWillBegin', ({guid, url: raw, suggestedFilename}) => {
    const url = localAsset(raw);
    const tokenScope = Boolean(url && url.pathname === state.posted?.pathname &&
      url.searchParams.has('mt') && url.searchParams.get('mid') === state.posted?.id);
    const expectedName = suggestedFilename === options.fixture.name;
    const safeGuid = /^[a-f0-9-]{36}$/i.test(guid ?? '');
    evidence('download-start', {tokenScope, expectedName});
    if (state.downloadArmed && tokenScope && expectedName && safeGuid) state.downloads.set(guid, {completed: false});
  });
  browser.on('Browser.downloadProgress', ({guid, state: kind, receivedBytes}) => {
    if (!state.downloads.has(guid)) return;
    if (kind === 'completed' || kind === 'canceled') {
      evidence('download-progress', {finished: kind === 'completed', receivedBytes});
      state.downloads.set(guid, {completed: kind === 'completed', canceled: kind === 'canceled'});
    }
  });
  return state;
}

async function evaluate(page, expression, userGesture = false) {
  let reply;
  try {
    reply = await page.send('Runtime.evaluate', {expression, userGesture, returnByValue: true, awaitPromise: true});
  } catch (error) {
    if (error.transitioning) return null;
    throw error;
  }
  requireCheck(!reply?.exceptionDetails, 'stock document observation failed');
  return reply?.result?.value;
}

async function find(page, selector, action, includeDisabled = false, userGesture = false) {
  return evaluate(page, '(() => { const e = Array.from(document.querySelectorAll(' + JSON.stringify(selector) +
    ')).find(item => item.getClientRects().length && (' + includeDisabled +
    ' || (!item.disabled && item.getAttribute("aria-disabled") !== "true")));' +
    'if (!e) return null; ' + action + ' })()', userGesture);
}

async function click(page, selector) {
  return find(page, selector, 'e.click(); return true;', false, true);
}

async function fill(page, selector, value) {
  if (!await find(page, selector, 'e.focus(); e.select(); return true;')) return false;
  await page.send('Input.insertText', {text: value});
  return true;
}

function status(state, route, method, expected, authenticated = false) {
  return state.responses.some((response) => response.route === route && response.method === method &&
    response.status === expected && (!authenticated || response.authenticated));
}

async function signIn(page, state, options, deadline) {
  const result = await page.send('Page.navigate', {url: options.target.origin + '/login'});
  requireCheck(!result.errorText, 'stock login page failed to load from the local edge');
  let chosePassword = false;
  let submittedIdentifier = false;
  let submittedPassword = false;
  await eventually(deadline, async () => {
    if (state.responses.some((response) => response.route === 'login' && response.status >= 400)) {
      throw new CheckFailure('the stock login POST returned an error');
    }
    if (status(state, 'login', 'POST', 200)) return true;
    if (submittedPassword) return false;
    if (await find(page, login.password, 'return true;')) {
      await fill(page, login.name, options.account.login);
      await fill(page, login.password, options.account.password);
      submittedPassword = await find(page, login.submit, 'e.click(); return true;');
      return false;
    }
    if (!submittedIdentifier && await find(page, login.next, 'return true;', true) &&
      await fill(page, login.name, options.account.login)) {
      submittedIdentifier = await find(page, login.next, 'e.click(); return true;');
    } else if (!chosePassword) {
      chosePassword = await find(page, login.choose, 'e.click(); return true;');
    }
    return false;
  }, 'the stock password form did not submit');
  const gatewayReady = () => state.handshakes.some((socket) => socket.status === 101 &&
    socket.hello && socket.identify && socket.ready && socket.userId === state.authId && socket.selected);
  await eventually(deadline, async () => status(state, 'login', 'POST', 200) && gatewayReady() &&
    await evaluate(page, 'location.pathname.startsWith("/channels/")'),
  'the stock account did not sign in with a matching populated Gateway READY');
  const location = '/channels/' + options.guild + '/' + options.channel;
  const channel = await page.send('Page.navigate', {url: options.target.origin + location});
  requireCheck(!channel.errorText, 'the stock guild channel could not be opened');
  await eventually(deadline, async () => status(state, 'channel-messages', 'GET', 200, true) &&
    await evaluate(page, 'location.pathname === ' + JSON.stringify(location)) &&
    await find(page, composer, 'return true;'), 'the authorized channel history or stock composer did not load');
  evidence('stock-channel', {login: true, matchedGatewayReady: true, authenticatedHistory: true});
}

async function sendAttachment(page, state, options, deadline) {
  await eventually(deadline, () => click(page, uploadButton), 'stock composer attachment menu did not open');
  await eventually(deadline, () => click(page, uploadItem), 'stock Upload File action did not appear');
  evidence('attachment-menu-selected');
  const backendNodeId = await eventually(deadline, async () => state.chooser, 'Chrome did not open the stock file chooser');
  const fileInput = (await page.send('DOM.describeNode', {backendNodeId})).node;
  const attributes = fileInput?.attributes ?? [];
  const type = attributes.findIndex((attribute, index) => index % 2 === 0 && attribute === 'type');
  requireCheck(fileInput?.nodeName === 'INPUT' && type >= 0 && attributes[type + 1] === 'file',
    'stock file chooser did not originate from a file input');
  await page.send('DOM.setFileInputFiles', {backendNodeId, files: [options.fixture.path]});
  await eventually(deadline, () => find(page, draft, 'return e.textContent.includes(' + JSON.stringify(options.fixture.name) +
    ') || Boolean(e.querySelector(\'button[data-flx$=".remove-attachment"]\'));'),
  'the stock composer did not stage the selected file');
  evidence('file-selected', {chromeFileChooser: true, visibleStockDraft: true, bytes: options.fixture.bytes});
  requireCheck(await find(page, composer, 'e.focus(); return true;'), 'stock composer could not accept focus');
  await page.send('Input.insertText', {text: options.marker});
  await page.send('Input.dispatchKeyEvent', {type: 'keyDown', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13});
  await page.send('Input.dispatchKeyEvent', {type: 'keyUp', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13});
  await eventually(deadline, async () => {
    if (state.responses.some((response) => response.route === 'channel-messages' &&
      response.method === 'POST' && response.status >= 400)) {
      throw new CheckFailure('stock attachment message POST returned an error');
    }
    return state.posted && state.messageIds.has(state.posted.id);
  }, 'stock send did not return a matching attachment message and live Gateway dispatch');
  const message = '[data-message-id="' + state.posted.id + '"] ';
  if (options.fixture.image) {
    await eventually(deadline, () => find(page, message + openImage, 'e.scrollIntoView({block: "center"}); return true;'),
      'the sent image did not render a stock full-view control');
    const {contentType, width, height} = options.fixture.image;
    evidence('attachment-sent', {authenticatedMultipartPost: true, matchingGatewayMessageCreate: true,
      renderedFile: true, originalImageMetadata: {contentType, width, height}});
  } else {
    await eventually(deadline, async () => await find(page, message + downloadButton, 'return true;') ||
      await find(page, message + downloadMore, 'return true;'), 'the sent attachment did not render a stock Download control');
    evidence('attachment-sent', {authenticatedMultipartPost: true, matchingGatewayMessageCreate: true, renderedFile: true});
  }
  return message;
}

async function decodedImage(page, selector) {
  return evaluate(page, [
    '(async () => {',
    '  const images = document.querySelectorAll(' + JSON.stringify(selector) + ');',
    '  for (const img of images) {',
    '    if (!(img instanceof HTMLImageElement) || !img.complete || !img.naturalWidth || !img.naturalHeight) continue;',
    '    if (!img.checkVisibility({opacityProperty: true, visibilityProperty: true, contentVisibilityAuto: true})) continue;',
    '    const source = img.currentSrc;',
    '    if (new URL(source, location.href).origin !== location.origin) continue;',
    '    try { await img.decode(); } catch { continue; }',
    '    if (!img.isConnected || img.currentSrc !== source) continue;',
    '    const box = img.getBoundingClientRect();',
    '    if (box.width <= 0 || box.height <= 0 || box.right <= 0 || box.bottom <= 0 ||',
    '      box.left >= innerWidth || box.top >= innerHeight) continue;',
    '    return {naturalWidth: img.naturalWidth, naturalHeight: img.naturalHeight,',
    '      layoutWidth: Math.round(box.width * 100) / 100, layoutHeight: Math.round(box.height * 100) / 100};',
    '  }',
    '  return null;',
    '})()',
  ].join('\n'));
}

async function proveImage(page, image, message, deadline) {
  const preview = await eventually(deadline, () => decodedImage(page, message + inlineImage),
    'the stock message image never decoded visibly in the channel');
  const {naturalWidth, naturalHeight} = preview;
  const fitAspect = Math.abs(naturalWidth * image.height - naturalHeight * image.width) <= image.width + image.height;
  requireCheck(naturalWidth <= image.width && naturalHeight <= image.height && fitAspect,
    'the decoded inline preview exceeded the original size or changed its aspect ratio');
  evidence('inline-image', {decodedVisible: true, ...preview,
    representationResized: naturalWidth !== image.width || naturalHeight !== image.height});
  requireCheck(await click(page, message + openImage), 'the stock inline image could not open the full viewer');
  const full = await eventually(deadline, () => decodedImage(page, viewerImage), 'the stock full-view image never decoded visibly');
  requireCheck(full.naturalWidth === image.width && full.naturalHeight === image.height,
    'the decoded stock full-view dimensions did not match the original image');
  evidence('original-image', {decodedVisible: true, ...full, originalDimensionsMatch: true});
}

async function checksum(file, expectedBytes) {
  const info = await fsp.lstat(file);
  requireCheck(info.isFile() && info.size === expectedBytes, 'fixture or completed download does not match the expected size');
  const hash = createHash('sha256');
  let size = 0;
  for await (const chunk of fs.createReadStream(file, {highWaterMark: 64 * 1024})) {
    size += chunk.length;
    requireCheck(size <= expectedBytes, 'fixture or completed download grew while hashing');
    hash.update(chunk);
  }
  requireCheck(size === expectedBytes, 'fixture or completed download changed while hashing');
  return hash.digest('hex');
}

async function downloadAttachment(page, state, options, directory, original, message, deadline) {
  requireCheck(await evaluate(page, 'typeof window.showSaveFilePicker !== "function"'),
    'Chrome still exposes the native save picker; the stock browser download fallback cannot be observed');
  state.downloadArmed = true;
  if (options.fixture.image) {
    await eventually(deadline, () => click(page, viewerDownload), 'the stock full-view Download action did not appear');
  } else if (!await click(page, message + downloadButton)) {
    requireCheck(await click(page, message + downloadMore), 'stock attachment More Options control did not open');
    await eventually(deadline, () => click(page, downloadItem), 'stock attachment Download action did not appear');
  }
  const guid = await eventually(deadline, async () => {
    for (const [id, progress] of state.downloads) {
      requireCheck(!progress.canceled, 'Chrome canceled the expected attachment download');
      if (progress.completed) return id;
    }
    return null;
  }, 'Chrome never completed the selected token-scoped attachment download');
  requireCheck(status(state, 'file-token', 'POST', 200, true), 'stock Download did not obtain a scoped token from the API');
  const file = path.join(directory, guid);
  await eventually(deadline, () => fsp.lstat(file).catch(() => null), 'Chrome did not persist its completed download in the disposable profile');
  const actual = await checksum(file, options.fixture.bytes);
  requireCheck(actual === original, 'the browser download does not match the fixture SHA-256');
  evidence('attachment-result', {uploadedAndDownloadedThroughStockUi: true, scopedToken: true,
    tokenGetStatusObserved: status(state, 'download-by-token', 'GET', 200), checksumMatches: true,
    ...(options.fixture.image && {originalImageDecoded: true, inlineImageDecoded: true}),
    bytes: options.fixture.bytes, sha256: actual});
}

async function run(options) {
  const original = await checksum(options.fixture.path, options.fixture.bytes);
  const temp = await fsp.realpath(os.tmpdir());
  const profile = await fsp.mkdtemp(path.join(temp, PROFILE_PREFIX));
  const downloads = path.join(profile, 'downloads');
  let proxy, chrome, browser, state;
  try {
    await fsp.mkdir(downloads, {mode: 0o700});
    proxy = await denyingProxy();
    chrome = spawn(options.browser, [
      '--headless=new', '--no-first-run', '--no-default-browser-check', '--disable-sync',
      '--disable-background-networking', '--disable-component-update', '--disable-default-apps',
      '--disable-extensions', '--disable-quic', '--disable-blink-features=FileSystemAccessAPI,FileSystemAccessLocal',
      '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
      '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',
      '--proxy-server=http://127.0.0.1:' + proxy.port,
      '--proxy-bypass-list=<-loopback>;127.0.0.1:' + options.target.port,
      '--remote-debugging-port=0', '--remote-debugging-address=127.0.0.1',
      '--window-size=1360,900', '--lang=en-US', '--user-data-dir=' + profile, 'about:blank',
    ], {stdio: 'ignore', windowsHide: true});
    let failedToStart = false;
    chrome.on('error', () => { failedToStart = true; });
    const [port, debuggerPath] = await eventually(Date.now() + 12000, async () => {
      requireCheck(!failedToStart, 'Chrome could not start the disposable browser profile');
      const raw = await fsp.readFile(path.join(profile, 'DevToolsActivePort'), 'utf8').catch(() => null);
      const fields = raw?.trim().split(/\r?\n/);
      return fields?.length === 2 && /^[1-9][0-9]{0,4}$/.test(fields[0]) ? fields : null;
    }, 'Chrome did not open its private debugging endpoint');
    browser = await connect('ws://127.0.0.1:' + port + debuggerPath, port, 'browser');
    const version = await browser.send('Browser.getVersion');
    evidence('browser', {product: version.product, protocol: version.protocolVersion});
    const response = await fetch('http://127.0.0.1:' + port + '/json/list',
      {redirect: 'error', signal: AbortSignal.timeout(5000)});
    const tab = (await response.json()).find((entry) => entry.type === 'page' && entry.url === 'about:blank');
    const page = await connect(tab?.webSocketDebuggerUrl, port, 'page');
    await page.send('Page.enable');
    await page.send('DOM.enable');
    await page.send('Network.enable');
    state = observe(page, browser, options);
    await page.send('Fetch.enable', {patterns: [{urlPattern: '*'}]});
    await page.send('Page.setInterceptFileChooserDialog', {enabled: true});
    await browser.send('Browser.setDownloadBehavior', {behavior: 'allowAndName', downloadPath: downloads, eventsEnabled: true});
    const deadline = Date.now() + options.budget;
    await signIn(page, state, options, deadline);
    const message = await sendAttachment(page, state, options, deadline);
    if (options.fixture.image) await proveImage(page, options.fixture.image, message, deadline);
    await downloadAttachment(page, state, options, downloads, original, message, deadline);
  } finally {
    if (state?.logoutToken) {
      try {
        const result = await fetch(options.target.origin + '/api/v1/auth/logout', {
          method: 'POST', headers: {Authorization: state.logoutToken}, redirect: 'error',
          signal: AbortSignal.timeout(3000),
        });
        evidence('cleanup-session', {status: result.status});
      } catch { evidence('cleanup-session', {unreachable: true}); }
      state.logoutToken = null;
    }
    if (browser) await browser.send('Browser.close').catch(() => {});
    if (chrome?.pid && chrome.exitCode === null && chrome.signalCode === null) {
      const exited = once(chrome, 'exit').catch(() => {});
      await Promise.race([exited, delay(2000)]);
      if (chrome.exitCode === null && chrome.signalCode === null) {
        chrome.kill();
        await Promise.race([exited, delay(2000)]);
      }
    }
    if (proxy) {
      evidence('network-guard', {blockedBrowserRequests: state?.blocked ?? 0, deniedProxyConnections: proxy.blocked()});
      await proxy.close();
    }
    requireCheck(!chrome?.pid || chrome.exitCode !== null || chrome.signalCode !== null,
      'the disposable Chrome process did not exit; its profile was retained');
    const owned = await fsp.realpath(profile);
    requireCheck(path.dirname(owned) === temp && path.basename(owned).startsWith(PROFILE_PREFIX),
      'refused to remove an unexpected profile directory');
    await fsp.rm(owned, {recursive: true, force: true, maxRetries: 8, retryDelay: 150});
    evidence('profile-removed');
  }
}

input().then((options) => options && run(options)).catch((error) => {
  evidence('blocked', {reason: error instanceof CheckFailure ? error.message : 'local verification failed',
    ...(typeof error.code === 'string' && /^[A-Z0-9_]{1,30}$/.test(error.code) ? {code: error.code} : {})});
  process.exitCode = 1;
});
