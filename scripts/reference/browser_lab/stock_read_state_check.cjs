// SPDX-License-Identifier: AGPL-3.0-or-later
'use strict';

const {spawn} = require('node:child_process');
const {once} = require('node:events');
const fs = require('node:fs/promises');
const http = require('node:http');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const {setTimeout: delay} = require('node:timers/promises');
const {parseArgs} = require('node:util');
const {constants: zstd, createZstdDecompress} = require('node:zlib');

const PROFILE_PREFIX = 'rusty-read-state-chrome-';
const BODY_LIMIT = 384 * 1024;
const LOGIN = {
  name: 'form[name="login"] input[autocomplete^="username"],[data-flx*="identifier-first"] input[autocomplete^="username"]',
  password: 'form[name="login"] input[type="password"],[data-flx*="identifier-first"] input[type="password"]',
  submit: 'form[name="login"] button[type="submit"],[data-flx="auth.flow.identifier-first.button.password-submit"]',
  next: '[data-flx="auth.flow.identifier-first.button.continue"]',
  choose: '[data-flx="auth.flow.auth-login-core.auth-login-method-picker.button.email"]',
};
class CheckFailure extends Error {}

function check(condition, message) {
  if (!condition) throw new CheckFailure(message);
}

function evidence(event, fields = {}) {
  console.log(JSON.stringify({event, ...fields}));
}

function urlOf(value) {
  try { return new URL(value); } catch { return null; }
}

function parseJSON(raw) {
  if (typeof raw !== 'string' || raw.length > BODY_LIMIT) return null;
  try { return JSON.parse(raw); } catch { return null; }
}

function snowflake(value) {
  return typeof value === 'string' && /^[1-9][0-9]{0,19}$/.test(value);
}

async function options() {
  const {values: args} = parseArgs({options: {
    base: {type: 'string'}, credentials: {type: 'string'}, browser: {type: 'string'},
    guild: {type: 'string'}, channel: {type: 'string'}, before: {type: 'string'}, message: {type: 'string'},
    'mark-unread': {type: 'boolean'}, timeout: {type: 'string', default: '120000'}, help: {type: 'boolean'},
  }});
  if (args.help) {
    console.log('Usage: node stock_read_state_check.cjs --base http://127.0.0.1:<port> --credentials <private.json>' +
      ' --guild <id> --channel <id> --before <older message id> --message <latest message id>' +
      ' [--mark-unread] [--browser <chrome>] [--timeout 120000]');
    console.log('Use one disposable reader with a persisted ACK at the older message. Both messages must be ordinary ' +
      'messages in the selected channel, with the latest authored by someone else. Private JSON has login and password.');
    return null;
  }
  const target = urlOf(args.base);
  check(target?.protocol === 'http:' && target.hostname === '127.0.0.1' && target.port && target.pathname === '/' &&
    !target.username && !target.password && !target.search && !target.hash, 'use the disposable numeric loopback origin');
  check([args.guild, args.channel, args.before, args.message].every(snowflake) &&
    BigInt(args.before) < BigInt(args.message), 'use the disposable guild and channel IDs and two ordered message IDs');
  const budget = Number(args.timeout);
  check(Number.isSafeInteger(budget) && budget >= 10000 && budget <= 180000, 'timeout must be 10000 through 180000 ms');
  const executable = args.browser || (process.platform === 'win32'
    ? 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe' : '/usr/bin/google-chrome');
  check(await fs.stat(executable).then((file) => file.isFile(), () => false), 'Chrome executable unavailable');
  let account;
  try {
    const file = await fs.lstat(args.credentials);
    check(file.isFile() && file.size <= 4096 && (process.platform === 'win32' || (file.mode & 0o077) === 0),
      'credential file must be private');
    account = parseJSON(await fs.readFile(args.credentials, 'utf8'));
  } catch { throw new CheckFailure('cannot read the private disposable credential file'); }
  check(typeof account?.login === 'string' && /^[A-Za-z0-9_.-]{1,32}$/.test(account.login) &&
    typeof account.password === 'string' && account.password.length > 0 && account.password.length <= 1024,
    'use a valid disposable username login and private password');
  return {target, budget, executable, account, guild: args.guild, channel: args.channel, before: args.before,
    message: args.message, markUnread: args['mark-unread'] === true};
}

async function eventually(deadline, operation, failure) {
  while (Date.now() < deadline) {
    const result = await operation();
    if (result) return result;
    await delay(100);
  }
  throw new CheckFailure(failure);
}

async function denyingProxy() {
  let denied = 0;
  const connections = new Set();
  const server = net.createServer((socket) => {
    denied++;
    connections.add(socket);
    socket.setTimeout(2000, () => socket.destroy());
    socket.on('error', () => socket.destroy());
    socket.on('close', () => connections.delete(socket));
    socket.once('data', () => socket.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n'));
  });
  server.listen({host: '127.0.0.1', port: 0, exclusive: true});
  await once(server, 'listening');
  return {
    port: server.address().port,
    denied: () => denied,
    close: () => new Promise((resolve) => {
      for (const socket of connections) socket.destroy();
      server.close(resolve);
    }),
  };
}

async function connect(url, port) {
  const target = urlOf(url);
  check(target?.origin === 'ws://127.0.0.1:' + port && target.pathname.startsWith('/devtools/browser/') &&
    !target.search && !target.hash, 'unexpected Chrome debugger location');
  const socket = new WebSocket(target.href);
  await Promise.race([once(socket, 'open'), delay(5000, null, {ref: false}).then(() => {
    if (socket.readyState !== WebSocket.OPEN) {
      socket.close();
      throw new CheckFailure('Chrome debugger did not open');
    }
  })]);
  let nextId = 0;
  const pending = new Map();
  const events = new Map();
  socket.addEventListener('message', ({data}) => {
    const message = parseJSON(data);
    if (!message) return;
    const request = pending.get(message.id);
    if (!request) return events.get((message.sessionId ?? '') + ':' + message.method)?.(message.params);
    pending.delete(message.id);
    clearTimeout(request.timer);
    if (!message.error) return request.resolve(message.result);
    const error = new CheckFailure('Chrome debugger command failed: ' + request.method);
    error.transitioning = request.method === 'Runtime.evaluate' && message.error.code === -32000;
    request.reject(error);
  });
  socket.addEventListener('close', () => {
    for (const request of pending.values()) {
      clearTimeout(request.timer);
      request.reject(new CheckFailure('Chrome debugger closed'));
    }
    pending.clear();
  });
  const connection = (sessionId) => ({
    on: (event, handler) => events.set((sessionId ?? '') + ':' + event, handler),
    send: (method, params = {}) => new Promise((resolve, reject) => {
      if (socket.readyState !== WebSocket.OPEN) return reject(new CheckFailure('Chrome debugger is unavailable'));
      const id = ++nextId;
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new CheckFailure('Chrome debugger timed out: ' + method));
      }, 5000);
      pending.set(id, {resolve, reject, timer, method});
      socket.send(JSON.stringify({id, method, params, sessionId}));
    }),
  });
  return {...connection(), session: connection};
}

// The stock Gateway flushes one JSON packet per zstd-stream WebSocket frame.
// Match the existing stock attachment probe's bounded streaming decoder.
class GatewayDecoder {
  constructor() {
    this.stream = createZstdDecompress({params: {[zstd.ZSTD_d_windowLogMax]: 21}});
    this.chunks = [];
    this.size = 0;
    this.queue = Promise.resolve();
    this.pending = 0;
    this.stream.on('error', () => { this.broken = true; });
    this.stream.on('data', (chunk) => {
      this.size += chunk.length;
      if (this.size > BODY_LIMIT) this.broken = true;
      else this.chunks.push(chunk);
    });
  }

  read(raw, consume) {
    if (this.broken || raw.length > BODY_LIMIT || this.pending >= 32) {
      this.broken = true;
      return;
    }
    this.pending++;
    this.queue = this.queue.then(async () => {
      if (this.broken) return;
      await new Promise((resolve, reject) => this.stream.write(Buffer.from(raw, 'base64'),
        (error) => error ? reject(error) : resolve()));
      if (!this.broken) consume(Buffer.concat(this.chunks, this.size).toString('utf8'));
      this.chunks = [];
      this.size = 0;
    }).catch(() => { this.broken = true; }).finally(() => this.pending--);
  }
}

function observe(page, target, side, watch = {}) {
  const state = {side, page, requests: [], requestStarts: [], loginStatus: null, sockets: [], events: [], discovery: [], discoveryPublic: [], blocked: 0};
  const origin = target.origin;
  const socketOrigin = origin.replace(/^http/, 'ws');
  const observedRoute = watch.route ?? ((path) => /^\/(?:read-states\/ack|channels\/[1-9][0-9]{0,19}\/messages)$/.test(path));
  const observedEvents = new Set(watch.events ?? ['MESSAGE_ACK']);
  const extraSessionRoutes = new Set(watch.sessionRoutes ?? []);
  const project = watch.project ?? ((_direction, _route, value) => value);
  const pending = new Map();
  const sockets = new Map();
  page.on('Fetch.requestPaused', ({requestId, request}) => {
    const url = urlOf(request.url);
    const allowed = url && (url.origin === origin || url.origin === socketOrigin || url.protocol === 'data:' || url.protocol === 'about:');
    if (!allowed) state.blocked++;
    void page.send(allowed ? 'Fetch.continueRequest' : 'Fetch.failRequest',
      allowed ? {requestId} : {requestId, errorReason: 'BlockedByClient'}).catch(() => {});
  });
  page.on('Network.requestWillBeSent', ({requestId, request}) => {
    const url = urlOf(request.url);
    if (url?.origin !== origin) return;
    const route = url.pathname.replace(/^\/api(?:\/v1)?(?=\/)/, '');
    if (route === '/.well-known/fluxer') {
      pending.set(requestId, {route, discovery: true});
      return;
    }
    if (route !== '/auth/login' && !observedRoute(route)) return;
    const auth = Object.keys(request.headers ?? {}).some((name) => name.toLowerCase() === 'authorization');
    const method = request.method;
    if (watch.captureRequestStarts && state.requestStarts.length < 200) state.requestStarts.push({method, route});
    let data;
    if (route !== '/auth/login' && (request.hasPostData || typeof request.postData === 'string')) {
      const body = typeof request.postData === 'string' ? Promise.resolve(parseJSON(request.postData))
        : page.send('Network.getRequestPostData', {requestId}).then(({postData}) => parseJSON(postData), () => null);
      data = body.then((value) => project('request', route, value));
    }
    pending.set(requestId, {route, method, auth, data, sessionId: url.searchParams.get('session_id')});
  });
  page.on('Network.responseReceived', ({requestId, response, type}) => {
    const url = urlOf(response.url);
    if (url?.origin === origin && url.pathname === '/login' && type === 'Document') {
      state.loginDocumentStatus = response.status;
    }
    const request = pending.get(requestId);
    if (!request) return;
    request.status = response.status;
    if (request.route === '/auth/login') {
      state.loginStatus = request.status;
      const retryHeader = Object.entries(response.headers ?? {}).find(([name]) => name.toLowerCase() === 'retry-after');
      state.loginRetryAfter = /^\d{1,5}$/.test(String(retryHeader?.[1] ?? '')) ? Number(retryHeader[1]) : null;
    }
    if (request.discovery && state.discovery.length < 8) state.discovery.push(response.status);
  });
  page.on('Network.loadingFailed', ({requestId, errorText}) => {
    if (pending.get(requestId)?.discovery && state.discovery.length < 8 && /^net::ERR_[A-Z_]+$/.test(errorText)) {
      state.discovery.push(errorText);
    }
    pending.delete(requestId);
  });
  page.on('Network.loadingFinished', ({requestId}) => {
    const request = pending.get(requestId);
    pending.delete(requestId);
    if (!request || (request.discovery && !watch.captureDiscovery) || state.requests.length >= 200) return;
    void (async () => {
      const result = await page.send('Network.getResponseBody', {requestId}).catch(() => null);
      const body = parseJSON(result?.base64Encoded ? Buffer.from(result.body, 'base64').toString('utf8') : result?.body);
      if (request.discovery) {
        if (body && state.discoveryPublic.length < 12) state.discoveryPublic.push(project('response', request.route, body));
        return;
      }
      if (request.route === '/auth/login' || extraSessionRoutes.has(request.route)) {
        if (snowflake(body?.user_id)) state.userId = body.user_id;
        // Only used to revoke this browser's test session in finally.
        if (/^flx_[A-Za-z0-9]{36}$/.test(body?.token)) state.token = body.token;
        if (request.route === '/auth/login') return;
      }
      state.requests.push({...request, data: await request.data, response: project('response', request.route, body)});
    })();
  });
  page.on('Network.webSocketCreated', ({requestId, url: raw}) => {
    const url = urlOf(raw);
    if (url?.origin !== socketOrigin || url.pathname !== '/gateway' || url.searchParams.get('v') !== '1') return;
    const socket = {};
    if (url.searchParams.get('compress') === 'zstd-stream') {
      socket.decoders = {incoming: new GatewayDecoder(), outgoing: new GatewayDecoder()};
    }
    sockets.set(requestId, socket);
    state.sockets.push(socket);
  });
  page.on('Network.webSocketHandshakeResponseReceived', ({requestId, response}) => {
    const socket = sockets.get(requestId);
    if (socket) socket.upgraded = response.status === 101;
  });
  for (const [event, direction] of [['Network.webSocketFrameReceived', 'incoming'], ['Network.webSocketFrameSent', 'outgoing']]) {
    page.on(event, ({requestId, response}) => {
      const socket = sockets.get(requestId);
      if (!socket || typeof response?.payloadData !== 'string') return;
      const consume = (text) => {
        const packet = parseJSON(text);
        if (!packet) return;
        if (direction === 'outgoing') {
          if (packet.op === 2) socket.identify = true;
          if (packet.op === 6 && typeof packet.d?.session_id === 'string') socket.sessionId = packet.d.session_id;
          return;
        }
        if (packet.op === 10) socket.hello = true;
        if (packet.op !== 0) return;
        if (packet.t === 'READY') {
          socket.ready = packet.d;
          socket.sessionId = packet.d?.session_id;
        }
        if (observedEvents.has(packet.t) &&
          state.events.length < 100) state.events.push({type: packet.t, body: packet.d, sessionId: socket.sessionId});
      };
      if (response.opcode === 1) consume(response.payloadData);
      if (response.opcode === 2) socket.decoders?.[direction].read(response.payloadData, consume);
    });
  }
  return state;
}

async function evaluate(page, expression) {
  try {
    const result = await page.send('Runtime.evaluate', {
      expression, returnByValue: true, awaitPromise: true, userGesture: true,
    });
    if (result.exceptionDetails) {
      const {lineNumber, columnNumber, exception} = result.exceptionDetails;
      const kind = ['SyntaxError', 'TypeError', 'ReferenceError', 'RangeError', 'DOMException'].includes(exception?.className)
        ? exception.className : 'script exception';
      throw new CheckFailure(`stock browser DOM query failed (${kind} at ${lineNumber}:${columnNumber})`);
    }
    return result.result?.value;
  } catch (error) {
    if (error.transitioning) return null;
    throw error;
  }
}

function select(page, selector, operation) {
  return evaluate(page, '(() => { const e = [...document.querySelectorAll(' + JSON.stringify(selector) +
    ')].find(node => node.getClientRects().length && !node.disabled); if (!e) return false; ' + operation + ' })()');
}

function click(page, selector, deadline, failure) {
  return eventually(deadline, () => select(page, selector, 'e.click(); return true;'), failure);
}

async function fill(page, selector, value) {
  if (!await select(page, selector, 'e.focus(); e.select?.(); return true;')) return false;
  await page.send('Input.insertText', {text: value});
  return true;
}

async function signIn(state, config, deadline) {
  const {page, side} = state;
  await page.send('Page.bringToFront');
  if (config.navigateToLogin !== false) {
    const navigation = await page.send('Page.navigate', {url: config.target.origin + '/login'});
    check(!navigation.errorText, side + ' stock login page failed');
  }
  let chose = false;
  let advanced = false;
  await eventually(deadline, async () => {
    check(!(state.loginDocumentStatus >= 400), side + ' stock login shell returned HTTP ' + state.loginDocumentStatus);
    check(!await select(page, '[data-flx="auth.flow.auth-route-load-error.container"]', 'return true;'),
      side + ' stock renderer reported a startup error before login');
    if (await select(page, LOGIN.password, 'return true;')) {
      if (!await fill(page, LOGIN.name, config.account.login) || !await fill(page, LOGIN.password, config.account.password)) return false;
      return select(page, LOGIN.submit, 'e.click(); return true;');
    }
    if (!advanced && await select(page, LOGIN.next, 'return true;') && await fill(page, LOGIN.name, config.account.login)) {
      advanced = await select(page, LOGIN.next, 'e.click(); return true;');
    } else if (!chose) {
      chose = await select(page, LOGIN.choose, 'e.click(); return true;');
    }
    return false;
  }, side + ' stock login form did not submit').catch((error) => {
    evidence('login-form-observed', {side, documentHttp: state.loginDocumentStatus ?? null,
      authenticationHttp: state.loginStatus, discovery: state.discovery});
    throw error;
  });
  const ready = await eventually(deadline, async () => {
    const retry = state.loginStatus === 429 && state.loginRetryAfter !== null ? ` (Retry-After ${state.loginRetryAfter} seconds)` : '';
    check(!(state.loginStatus >= 400), side + ' stock login returned HTTP ' + state.loginStatus + retry);
    const socket = state.sockets.find((item) => item.upgraded && item.hello && item.identify && state.userId &&
      item.ready?.user?.id === state.userId);
    const shell = config.signedInSelector ?? '[data-flx="app.user-area.user-area-inner.user-name"]';
    return state.loginStatus === 200 && socket && await select(page, shell, 'return Boolean(e.textContent.trim());')
      ? socket.ready : null;
  }, side + ' stock login did not reach the live Gateway READY and signed-in shell');
  check(ready.user.username?.toLowerCase() === (config.account.username ?? config.account.login).toLowerCase() &&
    (config.account.tagged ? /^[0-9]{4}$/.test(ready.user.discriminator) && ready.user.discriminator !== '0000'
      : ready.user.discriminator === '0000'),
    side + ' signed-in identity did not match the synthetic account');
  const verified = {side, loginHttp: 200, helloIdentifyReady: true};
  if (config.guild) {
    check(Array.isArray(ready.guilds) && ready.guilds.some((guild) => guild?.id === config.guild),
      side + ' READY did not contain the selected community');
    verified.selectedGuild = true;
  }
  if (config.before) {
    const rows = ready.read_states?.filter((row) => row?.id === config.channel);
    check(rows?.length === 1 && rows[0].last_message_id === config.before && rows[0].mention_count === 0 &&
      rows[0].version === '0', side + ' READY did not contain the exact persisted older read position');
    verified.persistedOlderPosition = true;
  }
  evidence('ready', verified);
}

function messageSelector(id) {
  return '[data-message-id="' + id + '"]';
}

async function openChannel(reader, config, deadline) {
  const {page} = reader;
  await page.send('Page.bringToFront');
  const channel = '/channels/' + config.guild + '/' + config.channel;
  const navigation = await page.send('Page.navigate', {url: config.target.origin + channel});
  check(!navigation.errorText, 'the stock channel failed to open');
  const history = await eventually(deadline, () => reader.requests.find(({route, method}) =>
    route === '/channels/' + config.channel + '/messages' && method === 'GET'),
  'the stock renderer did not request authenticated channel history');
  check(history.auth && history.status === 200 && Array.isArray(history.response),
    'the stock channel history was not an authenticated 200');
  const recent = history.response.filter((message) => message?.id === config.message && message.channel_id === config.channel);
  check(recent.length === 1 && recent[0].author?.id !== undefined && recent[0].author.id !== reader.userId &&
    history.response.some((message) => message?.id === config.before && message.channel_id === config.channel),
  'the stock history did not contain both exact messages or the newer message was authored by the reader');
  await eventually(deadline, async () => await evaluate(page, 'location.pathname === ' + JSON.stringify(channel)) &&
    await select(page, messageSelector(config.message), 'return Boolean(e.innerText.trim());'),
  'the stock renderer did not visibly render the newest fixture message');
  evidence('channel-opened', {authenticatedHistory: true, bothMessagesFound: true, newestMessageRendered: true});
}

function ackRequest(state, start, channel, message, manual) {
  return state.requests.slice(start).find((entry) =>
    entry.route === '/read-states/ack' && entry.method === 'POST' &&
    Array.isArray(entry.data?.read_states) && entry.data.read_states.some((row) =>
      row.channel_id === channel && row.message_id === message && (row.manual === true) === manual));
}

async function checkAck(reader, observer, starts, config, manual, deadline) {
  const wanted = manual ? config.before : config.message;
  const request = await eventually(deadline,
    () => ackRequest(reader, starts.request, config.channel, wanted, manual),
    'the expected stock read-state POST was not observed');
  check(request.auth && request.status === 200, 'the stock read-state POST was not an authenticated 200');
  const rows = request.response?.read_states?.filter((row) => row?.id === config.channel);
  check(rows?.length === 1 && rows[0].last_message_id === wanted && rows[0].mention_count === 0 &&
    rows[0].last_pin_timestamp === null && rows[0].version === '0',
  'the stock HTTP response returned the wrong read-state row or version');
  const version = rows[0].version;
  const matches = (event) => event.type === 'MESSAGE_ACK' && event.body?.channel_id === config.channel &&
    event.body.message_id === wanted && event.body.mention_count === 0 && (event.body.manual === true) === manual &&
    event.body.version === version;
  await eventually(deadline, () => reader.events.slice(starts.reader).some(matches) &&
    observer.events.slice(starts.observer).some(matches), 'both same-user Gateway sessions did not receive the matching MESSAGE_ACK');
  check(!ackRequest(observer, starts.observerRequest, config.channel, wanted, manual),
    'the passive browser unexpectedly wrote its own ACK for the selected channel');
  evidence('read-state-ack', {manual, authenticatedPost: true, status: 200, matchingPosition: true,
    ordinaryVersion: '0', sameVersionOnBothGatewaySessions: true, passiveBrowserDidNotWrite: true});
}

function probeStart(reader, observer) {
  return {request: reader.requests.length, reader: reader.events.length,
    observerRequest: observer.requests.length, observer: observer.events.length};
}

async function advance(reader, observer, config, deadline) {
  const start = probeStart(reader, observer);
  await openChannel(reader, config, deadline);
  let usedMarkAsRead = false;
  await eventually(deadline, async () => {
    if (ackRequest(reader, start.request, config.channel, config.message, false)) return true;
    if (!usedMarkAsRead) {
      const button = '[data-flx="channel.new-messages-bar.new-messages-bar-action.jump-to-new-messages.button"]';
      usedMarkAsRead = await select(reader.page, button, 'e.click(); return true;');
    }
    return false;
  }, 'neither opening the newest history nor the stock Mark as Read button produced an ACK');
  evidence('mark-read-action', {openHistory: true, clickedMarkAsRead: usedMarkAsRead});
  await checkAck(reader, observer, start, config, false, deadline);
}

async function rewind(reader, observer, config, deadline) {
  const start = probeStart(reader, observer);
  const point = await eventually(deadline, () => select(reader.page, messageSelector(config.message),
    'const r = e.getBoundingClientRect(); const x = Math.min(innerWidth - 1, r.left + r.width / 2); ' +
    'const y = Math.min(innerHeight - 1, r.top + r.height / 2); ' +
    'return x > 0 && y > 0 && e.contains(document.elementFromPoint(x, y)) ? {x, y} : false;'),
  'the newest stock message row was not actionable');
  await reader.page.send('Input.dispatchMouseEvent', {type: 'mouseMoved', ...point});
  for (const type of ['mousePressed', 'mouseReleased']) {
    await reader.page.send('Input.dispatchMouseEvent', {type, ...point, button: 'right', clickCount: 1});
  }
  const menuItem = '[role="menuitem"]:has([data-flx="ui.action-menu.context-menu-icons.mark-as-unread-icon.envelope-open-icon"])';
  const toolbar = messageSelector(config.message) +
    ' [data-flx="channel.message-action-bar.message-action-bar-core.message-action-bar-button.mark-as-unread"]';
  await click(reader.page, menuItem + ',' + toolbar, deadline, 'the stock Mark Unread action was unavailable');
  await checkAck(reader, observer, start, config, true, deadline);
  const divider = '[data-divider-slot="unread"][data-visible="1"][data-before-id="' + config.message + '"]';
  await eventually(deadline, () => select(reader.page, divider, 'return getComputedStyle(e).visibility === "visible";'),
    'the stock client did not show the New divider before the selected message');
  evidence('unread-divider', {visible: true, beforeSelectedMessage: true});
}

async function openAccount(browser, target, port, side, watch) {
  const response = await fetch('http://127.0.0.1:' + port + '/json/list',
    {redirect: 'error', signal: AbortSignal.timeout(5000)});
  const tab = (await response.json()).find((entry) => entry.type === 'page' && entry.url === 'about:blank');
  check(typeof tab?.id === 'string' && /^[a-f0-9]{32}$/i.test(tab.id), 'the isolated stock Chrome target was unavailable');
  const {sessionId} = await browser.send('Target.attachToTarget', {targetId: tab.id, flatten: true});
  const page = browser.session(sessionId);
  const state = observe(page, target, side, watch);
  await page.send('Page.enable');
  await page.send('Network.enable', {maxPostDataSize: 4096});
  await page.send('Fetch.enable', {patterns: [{urlPattern: '*'}]});
  return state;
}

async function launch(config, proxy, entry) {
  const {profile, side} = entry;
  const host = config.target.hostname;
  const mapping = host === '127.0.0.1' ? '' : 'MAP ' + host + ' 127.0.0.1, ';
  entry.chrome = spawn(config.executable, [
    '--headless=new', '--no-first-run', '--no-default-browser-check', '--disable-sync', '--disable-default-apps',
    '--disable-background-networking', '--disable-component-update', '--disable-extensions', '--disable-quic',
    '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
    '--host-resolver-rules=' + mapping + 'MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',
    '--proxy-server=http://127.0.0.1:' + proxy.port, '--proxy-bypass-list=<-loopback>;' + config.target.host,
    '--remote-debugging-port=0', '--remote-debugging-address=127.0.0.1', '--window-size=1360,900', '--lang=en-US',
    '--user-data-dir=' + profile, 'about:blank',
  ], {stdio: 'ignore', windowsHide: true});
  let launchFailed = false;
  entry.chrome.on('error', () => { launchFailed = true; });
  const [port, location] = await eventually(Date.now() + 12000, async () => {
    check(!launchFailed, 'could not start the disposable stock Chrome process');
    const data = await fs.readFile(path.join(profile, 'DevToolsActivePort'), 'utf8').catch(() => null);
    const fields = data?.trim().split(/\r?\n/);
    return fields?.length === 2 && /^[1-9][0-9]{0,4}$/.test(fields[0]) ? fields : null;
  }, 'Chrome did not expose a debugger for its isolated profile');
  entry.browser = await connect('ws://127.0.0.1:' + port + location, port);
  const version = await entry.browser.send('Browser.getVersion');
  evidence('browser', {side, product: version.product, freshProfile: true});
  entry.account = await openAccount(entry.browser, config.target, port, side, config.watch);
  entry.account.browserProduct = version.product;
}

function revokeTestSession(target, token) {
  return new Promise((resolve, reject) => {
    const request = http.request({
      hostname: '127.0.0.1', port: target.port, path: '/api/v1/auth/logout', method: 'POST',
      headers: {Host: target.host, Authorization: token}, timeout: 3000,
    }, (response) => {
      response.resume();
      resolve(response.statusCode);
    });
    request.on('timeout', () => request.destroy());
    request.on('error', reject);
    request.end();
  });
}

async function removeBrowser(entry, temp, target) {
  const {account, browser, chrome, profile, side, prefix} = entry;
  if (account?.token) {
    try {
      const status = await revokeTestSession(target, account.token);
      evidence('cleanup-session', {side, status});
    } catch { evidence('cleanup-session', {side, unreachable: true}); }
    account.token = null;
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
  check(!chrome?.pid || chrome.exitCode !== null || chrome.signalCode !== null, 'Chrome did not exit and its disposable profile was retained');
  const owned = await fs.realpath(profile);
  check(path.dirname(owned) === temp && path.basename(owned).startsWith(prefix), 'refused an unexpected profile directory');
  await fs.rm(owned, {recursive: true, force: true, maxRetries: 8, retryDelay: 150});
  evidence('profile-removed', {side});
}

async function withProfiles(config, sides, operation) {
  check(config.target.protocol === 'http:' && (config.target.hostname === '127.0.0.1' ||
    /^[a-z0-9-]+\.(?:localhost|(?:[a-z0-9-]+\.)*test)$/.test(config.target.hostname)),
  'use a numeric loopback or fictional local test host');
  const temp = await fs.realpath(os.tmpdir());
  const prefix = config.profilePrefix ?? PROFILE_PREFIX;
  check(/^rusty-[a-z0-9-]+-chrome-$/.test(prefix), 'invalid disposable Chrome profile prefix');
  const entries = [];
  const proxy = await denyingProxy();
  try {
    const deadline = Date.now() + config.budget;
    for (const side of sides) {
      const entry = {side, prefix, profile: await fs.mkdtemp(path.join(temp, prefix))};
      entries.push(entry);
      await launch(config, proxy, entry);
      if (config.autoSignIn !== false) {
        await signIn(entry.account, {...config, account: config.accounts?.[side] ?? config.account}, deadline);
      }
    }
    await operation(entries.map((entry) => entry.account), deadline);
  } finally {
    const cleanup = await Promise.allSettled(entries.map((entry) => removeBrowser(entry, temp, config.target)));
    evidence('network-guard', {blockedRequests: entries.reduce((count, entry) => count + (entry.account?.blocked ?? 0), 0),
      deniedProxyConnections: proxy.denied()});
    await proxy.close();
    const failure = cleanup.find((result) => result.status === 'rejected');
    if (failure) throw failure.reason;
  }
}

async function run(config) {
  await withProfiles(config, ['reader', 'observer'], async ([reader, observer], deadline) => {
    check(reader.userId === observer.userId && reader.token && observer.token && reader.token !== observer.token,
      'did not establish two independent stock sessions for the same ordinary account');
    await advance(reader, observer, config, deadline);
    if (config.markUnread) await rewind(reader, observer, config, deadline);
    evidence('stock-read-state-result', {separateProfiles: true, sameAccount: true, fetchedHistory: true,
      authoritativeAck: true, peerGatewayAck: true, manualRewind: config.markUnread});
  });
}

module.exports = {CheckFailure, check, evidence, urlOf, snowflake, eventually, evaluate, select, click, fill, signIn, withProfiles};

if (require.main === module) {
  options().then((config) => config && run(config)).catch((error) => {
    evidence('blocked', {reason: error instanceof CheckFailure ? error.message : 'local stock browser check failed'});
    process.exitCode = 1;
  });
}
