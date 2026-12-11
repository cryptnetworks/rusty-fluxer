// SPDX-License-Identifier: AGPL-3.0-or-later
'use strict';

const {spawn} = require('node:child_process');
const {randomUUID} = require('node:crypto');
const {once} = require('node:events');
const fs = require('node:fs/promises');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const {setTimeout: delay} = require('node:timers/promises');
const {parseArgs} = require('node:util');
const {constants: zstd, createZstdDecompress} = require('node:zlib');

const PROFILE_PREFIX = 'rusty-dm-chrome-';
const BODY_LIMIT = 384 * 1024;
const RELATIONSHIP = {friend: 1, incoming: 3, outgoing: 4};
const LOGIN = {
  name: 'form[name="login"] input[autocomplete^="username"],[data-flx*="identifier-first"] input[autocomplete^="username"]',
  password: 'form[name="login"] input[type="password"],[data-flx*="identifier-first"] input[type="password"]',
  submit: 'form[name="login"] button[type="submit"],[data-flx="auth.flow.identifier-first.button.password-submit"]',
  next: '[data-flx="auth.flow.identifier-first.button.continue"]',
  choose: '[data-flx="auth.flow.auth-login-core.auth-login-method-picker.button.email"]',
};
const SELECTOR = {
  add: '#dm-friends-tab-add', pending: '#dm-friends-tab-pending', all: '#dm-friends-tab-all',
  addInput: 'input[data-flx="channel.direct-message.add-friend-form.input.text"],' +
    'form[data-flx="channel.direct-message.add-friend-form.form.submit"] input[type="text"]',
  addSubmit: 'form[data-flx="channel.direct-message.add-friend-form.form.submit"] button[type="submit"]',
  addSuccess: '[data-flx="channel.direct-message.add-friend-form.success-message"]',
  addError: '[data-flx="channel.direct-message.add-friend-form.error-message"]',
  row: '[data-flx="channel.friends.friend-list-item.friend-list-item.open-profile"]',
  name: '[data-flx="channel.friends.friend-list-item.friend-name"]',
  accept: 'button:has([data-flx="channel.friends.friend-list-item.get-friend-actions.check-icon"])',
  message: 'button:has([data-flx="channel.friends.friend-list-item.get-friend-actions.icon-size"])',
  confirm: '[data-flx="app.confirm-modal.button.primary-click"]',
  settings: '[data-flx="app.user-area.user-area-inner.control-button.settings-click"]',
  privacy: '#settings-tab-privacy_safety',
  closeSettings: '[data-flx="app.settings-modal-header.button.close"]',
  composer: 'flx-channel-textarea-composer [data-lexical-editor="true"][contenteditable="true"],' +
    '[data-flx="channel.lexical-channel-textarea-content.lexical-composer-input.editor-change"][contenteditable="true"]',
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
    timeout: {type: 'string', default: '100000'}, help: {type: 'boolean'},
  }});
  if (args.help) {
    console.log('Usage: node stock_dm_check.cjs --base http://127.0.0.1:<port> --credentials <private.json> [--browser <chrome>] [--timeout 100000]');
    console.log('Use two fresh disposable ordinary accounts with default privacy. Private JSON has sender and recipient entries with login and password.');
    return null;
  }
  const target = urlOf(args.base);
  check(target?.protocol === 'http:' && target.hostname === '127.0.0.1' && target.port && target.pathname === '/' &&
    !target.username && !target.password && !target.search && !target.hash, 'use the disposable numeric loopback origin');
  const budget = Number(args.timeout);
  check(Number.isSafeInteger(budget) && budget >= 10000 && budget <= 180000, 'timeout must be 10000 through 180000 ms');
  const executable = args.browser || (process.platform === 'win32'
    ? 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe' : '/usr/bin/google-chrome');
  let accounts;
  try {
    const file = await fs.lstat(args.credentials);
    check(file.isFile() && file.size <= 4096 && (process.platform === 'win32' || (file.mode & 0o077) === 0),
      'credential file must be private');
    accounts = parseJSON(await fs.readFile(args.credentials, 'utf8'));
  } catch { throw new CheckFailure('cannot read the private disposable credential file'); }
  for (const side of ['sender', 'recipient']) {
    const entry = accounts?.[side];
    check(typeof entry?.login === 'string' && /^[A-Za-z0-9_.-]{1,32}$/.test(entry.login) &&
      typeof entry.password === 'string' && entry.password.length > 0 && entry.password.length <= 1024,
    'use valid disposable username logins and private passwords');
  }
  check(accounts.sender.login.toLowerCase() !== accounts.recipient.login.toLowerCase(), 'use two separate disposable accounts');
  return {target, budget, executable, accounts};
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

function observe(page, target, side) {
  const state = {side, page, requests: [], loginStatus: null, sockets: [], events: [], discovery: [], blocked: 0};
  const origin = target.origin;
  const socketOrigin = origin.replace(/^http/, 'ws');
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
    if (!/^\/(?:auth\/login|users\/@me\/(?:settings|channels|relationships(?:\/[1-9][0-9]{0,19})?)|channels\/[1-9][0-9]{0,19}\/messages)$/.test(route)) return;
    const auth = Object.keys(request.headers ?? {}).some((name) => name.toLowerCase() === 'authorization');
    const method = request.method;
    let data;
    if (route !== '/auth/login' && (request.hasPostData || typeof request.postData === 'string')) {
      data = typeof request.postData === 'string' ? Promise.resolve(parseJSON(request.postData))
        : page.send('Network.getRequestPostData', {requestId}).then(({postData}) => parseJSON(postData), () => null);
    }
    pending.set(requestId, {route, method, auth, data});
  });
  page.on('Network.responseReceived', ({requestId, response, type}) => {
    const url = urlOf(response.url);
    if (url?.origin === origin && url.pathname === '/login' && type === 'Document') {
      state.loginDocumentStatus = response.status;
    }
    const request = pending.get(requestId);
    if (!request) return;
    request.status = response.status;
    if (request.route === '/auth/login') state.loginStatus = request.status;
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
    if (!request || request.discovery || state.requests.length >= 200) return;
    void (async () => {
      const result = await page.send('Network.getResponseBody', {requestId}).catch(() => null);
      const body = parseJSON(result?.base64Encoded ? Buffer.from(result.body, 'base64').toString('utf8') : result?.body);
      if (request.route === '/auth/login') {
        if (snowflake(body?.user_id)) state.userId = body.user_id;
        // Only used to revoke this browser's test session in finally.
        if (/^flx_[A-Za-z0-9]{36}$/.test(body?.token)) state.token = body.token;
        return;
      }
      state.requests.push({...request, data: await request.data, response: body});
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
          return;
        }
        if (packet.op === 10) socket.hello = true;
        if (packet.op !== 0) return;
        if (packet.t === 'READY') socket.ready = packet.d;
        if (['RELATIONSHIP_ADD', 'RELATIONSHIP_UPDATE', 'CHANNEL_CREATE', 'MESSAGE_CREATE'].includes(packet.t) &&
          state.events.length < 100) state.events.push({type: packet.t, body: packet.d});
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
    check(!result.exceptionDetails, 'stock browser DOM query failed');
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

async function signIn(state, target, account, deadline) {
  const {page, side} = state;
  await page.send('Page.bringToFront');
  const navigation = await page.send('Page.navigate', {url: target.origin + '/login'});
  check(!navigation.errorText, side + ' stock login page failed');
  let chose = false;
  let advanced = false;
  await eventually(deadline, async () => {
    check(!(state.loginDocumentStatus >= 400), side + ' stock login shell returned HTTP ' + state.loginDocumentStatus);
    check(!await select(page, '[data-flx="auth.flow.auth-route-load-error.container"]', 'return true;'),
      side + ' stock renderer reported a startup error before login');
    if (await select(page, LOGIN.password, 'return true;')) {
      if (!await fill(page, LOGIN.name, account.login) || !await fill(page, LOGIN.password, account.password)) return false;
      return select(page, LOGIN.submit, 'e.click(); return true;');
    }
    if (!advanced && await select(page, LOGIN.next, 'return true;') && await fill(page, LOGIN.name, account.login)) {
      advanced = await select(page, LOGIN.next, 'e.click(); return true;');
    } else if (!chose) {
      chose = await select(page, LOGIN.choose, 'e.click(); return true;');
    }
    return false;
  }, side + ' stock login form did not submit').catch((error) => {
    evidence('login-form-observed', {side, documentHttp: state.loginDocumentStatus ?? null, authenticationHttp: state.loginStatus,
      discovery: state.discovery});
    throw error;
  });
  const ready = await eventually(deadline, async () => {
    check(!(state.loginStatus >= 400), side + ' stock login returned HTTP ' + state.loginStatus);
    const socket = state.sockets.find((item) => item.upgraded && item.hello && item.identify && state.userId &&
      item.ready?.user?.id === state.userId);
    return state.loginStatus === 200 && socket && await select(page, SELECTOR.add, 'return true;') ? socket.ready : null;
  }, side + ' stock login did not reach the live Gateway READY and Friends view');
  check(Array.isArray(ready.relationships) && ready.relationships.length === 0 && Array.isArray(ready.private_channels) &&
    ready.private_channels.length === 0 && ready.user_settings?.friend_source_flags === 3,
  side + ' must be a new disposable account with default friend privacy and no channels or relationships');
  check(ready.user.username?.toLowerCase() === account.login.toLowerCase() && ready.user.discriminator === '0000',
    side + ' signed-in username or username-only discriminator differs');
  state.identity = ready.user;
  evidence('ready', {side, loginHttp: 200, helloIdentifyReady: true, emptyRelationshipsAndChannels: true, friendSourceFlags: 3});
}

function responseAfter(state, start, route, method, deadline, status, label) {
  return eventually(deadline, () => {
    const response = state.requests.slice(start).find((item) => item.route === route && item.method === method);
    if (!response) return null;
    check(response.auth && response.status === status, label + ' returned HTTP ' + response.status);
    return response;
  }, label + ' was not observed on the stock wire');
}

async function sendFriendRequest(sender, recipient, status, deadline) {
  const {page} = sender;
  await page.send('Page.bringToFront');
  await click(page, SELECTOR.add, deadline, 'the stock Add Friend tab did not open');
  const start = sender.requests.length;
  const name = recipient.identity.username;
  await eventually(deadline, () => fill(page, SELECTOR.addInput, name), 'the stock Add Friend field did not appear');
  await click(page, SELECTOR.addSubmit, deadline, 'the stock friend request did not submit');
  const request = await responseAfter(sender, start, '/users/@me/relationships', 'POST', deadline, status, 'the friend request');
  check(request.data?.username === name && request.data?.discriminator === '0000' && Object.keys(request.data).length === 2,
    'the stock friend request did not use the expected username and discriminator');
  const expected = status === 200;
  if (expected) {
    check(request.response?.id === recipient.userId && request.response?.type === RELATIONSHIP.outgoing,
      'the friend request response did not represent a pending outgoing request');
  } else {
    check(request.response?.code === 'FRIEND_REQUEST_BLOCKED', 'the default privacy denial did not match the pinned error');
  }
  await eventually(deadline, () => select(page, expected ? SELECTOR.addSuccess : SELECTOR.addError, 'return true;'),
    'the stock Add Friend result did not render');
  evidence(expected ? 'friend-request' : 'default-friend-privacy', {authenticatedPost: true, http: status, visibleResult: true});
}

function switchEveryone(page, action) {
  // FormSwitch emits its own data-flx attributes. The accessible label identifies the real toggle.
  return evaluate(page, '(() => { const e = [...document.querySelectorAll("#connections button[role=switch]")]' +
    '.find(b => b.getClientRects().length && !b.disabled && ' +
    'document.getElementById(b.getAttribute("aria-labelledby"))?.textContent.trim() === "Everyone"); ' +
    'if (!e) return false; ' + action + ' })()');
}

async function allowFriendRequests(recipient, deadline) {
  const {page} = recipient;
  await page.send('Page.bringToFront');
  await click(page, SELECTOR.settings, deadline, 'the recipient settings gear did not open');
  await click(page, SELECTOR.privacy, deadline, 'the recipient Privacy & Safety settings did not open');
  const start = recipient.requests.length;
  await eventually(deadline, () => switchEveryone(page, 'if (e.getAttribute("aria-checked") !== "false") return false; e.click(); return true;'),
    'the recipient Everyone switch was missing or already allowed');
  const update = await responseAfter(recipient, start, '/users/@me/settings', 'PATCH', deadline, 200, 'the recipient privacy toggle');
  check(update.data?.friend_source_flags === 7 && Object.keys(update.data).length === 1 && update.response?.friend_source_flags === 7,
    'the stock settings update did not persist the explicit friend request opt-in');
  await eventually(deadline, () => switchEveryone(page, 'return e.getAttribute("aria-checked") === "true";'),
    'the recipient Everyone switch did not display the accepted setting');
  await click(page, SELECTOR.closeSettings, deadline, 'the recipient settings did not close');
  evidence('recipient-opt-in', {stockToggle: true, authenticatedPatch: true, friendSourceFlags: 7});
}

function friendAction(page, name, action, deadline, failure) {
  return eventually(deadline, () => evaluate(page, '(() => { const rows = [...document.querySelectorAll(' +
    JSON.stringify(SELECTOR.row) + ')].filter(e => e.getClientRects().length && e.querySelector(' +
    JSON.stringify(SELECTOR.name) + ')?.textContent.trim() === ' + JSON.stringify(name) + '); if (rows.length !== 1) return false; ' +
    'const button = rows[0].querySelector(' + JSON.stringify(action) + '); ' +
    'if (!button?.getClientRects().length || button.disabled) return false; button.click(); return true; })()'), failure);
}

function relationEvent(state, peer, type, kinds) {
  return state.events.some((event) => kinds.includes(event.type) && event.body?.id === peer.userId &&
    event.body?.type === type && event.body?.user?.id === peer.userId);
}

function dmChannel(value, peer) {
  return snowflake(value?.id) && value.type === 1 && value.guild_id == null && Array.isArray(value.recipients) &&
    value.recipients.length === 1 && value.recipients[0]?.id === peer.userId;
}

async function acceptFriend(sender, recipient, deadline) {
  const {page} = recipient;
  await page.send('Page.bringToFront');
  await click(page, SELECTOR.pending, deadline, 'the recipient Pending tab did not open');
  await eventually(deadline, () => relationEvent(sender, recipient, RELATIONSHIP.outgoing, ['RELATIONSHIP_ADD']) &&
    relationEvent(recipient, sender, RELATIONSHIP.incoming, ['RELATIONSHIP_ADD']),
  'the two live sessions did not receive their correct pending relationship events');
  const start = recipient.requests.length;
  await friendAction(page, sender.identity.username, SELECTOR.accept, deadline, 'the recipient did not see the incoming request');
  await click(page, SELECTOR.confirm, deadline, 'the recipient did not see the friend consent confirmation');
  const acceptance = await responseAfter(recipient, start, '/users/@me/relationships/' + sender.userId, 'PUT', deadline, 200,
    'the recipient friend acceptance');
  check(!acceptance.data || Object.keys(acceptance.data).length === 0, 'the stock acceptance did not use the ordinary no-options request');
  check(acceptance.response?.id === sender.userId && acceptance.response?.type === RELATIONSHIP.friend,
    'the recipient friend acceptance did not return the new friendship');
  await eventually(deadline, () => relationEvent(sender, recipient, RELATIONSHIP.friend, ['RELATIONSHIP_ADD', 'RELATIONSHIP_UPDATE']) &&
    relationEvent(recipient, sender, RELATIONSHIP.friend, ['RELATIONSHIP_ADD', 'RELATIONSHIP_UPDATE']),
  'the two live sessions did not receive the accepted friendship');
  const channel = await eventually(deadline, () => {
    const outgoing = sender.events.find((event) => event.type === 'CHANNEL_CREATE' && dmChannel(event.body, recipient));
    const incoming = recipient.events.find((event) => event.type === 'CHANNEL_CREATE' && dmChannel(event.body, sender));
    return outgoing && incoming && outgoing.body.id === incoming.body.id ? outgoing.body.id : null;
  }, 'the friendship did not deliver the same direct channel to both live participants');
  evidence('accepted', {confirmedInStock: true, authenticatedPut: true, liveFriendshipBoth: true, liveChannelCreateBoth: true});
  return channel;
}

async function openConversation(state, peer, channel, deadline) {
  const {page, side} = state;
  await page.send('Page.bringToFront');
  await click(page, SELECTOR.all, deadline, side + ' All Friends tab did not open');
  const start = state.requests.length;
  await friendAction(page, peer.identity.username, SELECTOR.message, deadline, side + ' friend did not have a direct message action');
  await eventually(deadline, () => evaluate(page, 'location.pathname === ' + JSON.stringify('/channels/@me/' + channel)),
    side + ' did not open the shared stock conversation route');
  const history = await responseAfter(state, start, '/channels/' + channel + '/messages', 'GET', deadline, 200,
    side + ' initial channel history');
  check(Array.isArray(history.response) && history.response.length === 0, 'the fresh direct channel should have empty history');
  const opened = state.requests.slice(start).find((item) => item.route === '/users/@me/channels' && item.method === 'POST');
  if (opened) {
    check(opened.auth && opened.status === 200 && opened.data?.recipient_id === peer.userId &&
      opened.response?.id === channel && dmChannel(opened.response, peer), side + ' stock DM open returned a different channel');
  }
  evidence('dm-opened', {side, fromFriendAction: true, authenticatedHistory: true, postedChannelOpen: Boolean(opened)});
}

async function messageRendered(page, id, marker, deadline, failure) {
  return eventually(deadline, () => select(page, '[data-message-id="' + id + '"]',
    'return e.innerText.includes(' + JSON.stringify(marker) + ');'), failure);
}

async function sendMessage(sender, recipient, channel, deadline) {
  const marker = 'Rusty direct message ' + randomUUID();
  const {page} = sender;
  await page.send('Page.bringToFront');
  await eventually(deadline, () => select(page, SELECTOR.composer, 'e.focus(); return true;'), 'the direct message composer did not appear');
  const start = sender.requests.length;
  await page.send('Input.insertText', {text: marker});
  for (const type of ['keyDown', 'keyUp']) {
    await page.send('Input.dispatchKeyEvent', {type, key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13});
  }
  const sent = await responseAfter(sender, start, '/channels/' + channel + '/messages', 'POST', deadline, 200, 'the direct message send');
  const message = sent.response;
  check(sent.data?.content === marker && snowflake(message?.id) && message.content === marker && message.channel_id === channel &&
    message.author?.id === sender.userId, 'the authenticated message send returned a different private message');
  await eventually(deadline, () => recipient.events.some((event) => event.type === 'MESSAGE_CREATE' &&
    event.body?.id === message.id && event.body?.channel_id === channel && event.body?.content === marker &&
    event.body?.author?.id === sender.userId), 'the other live stock browser did not receive the matching private Gateway event');
  await messageRendered(recipient.page, message.id, marker, deadline, 'the receiving stock browser did not render the live message');
  evidence('dm-sent', {authenticatedPost: true, otherBrowserGateway: true, otherBrowserRendered: true});
  return {id: message.id, marker};
}

async function reloadHistory(recipient, channel, message, deadline) {
  const {page} = recipient;
  await page.send('Page.bringToFront');
  const start = recipient.requests.length;
  await page.send('Page.reload', {ignoreCache: true});
  const history = await responseAfter(recipient, start, '/channels/' + channel + '/messages', 'GET', deadline, 200,
    'the receiving browser history after reload');
  check(Array.isArray(history.response) && history.response.filter((row) => row?.id === message.id &&
    row.channel_id === channel && row.content === message.marker).length === 1, 'the reloaded history did not contain one exact message');
  await messageRendered(page, message.id, message.marker, deadline, 'the reloaded stock browser did not render the persisted message');
  evidence('dm-history-reloaded', {authenticatedGet: true, exactMessage: true, rendered: true});
}

async function openAccount(browser, target, port, side) {
  const response = await fetch('http://127.0.0.1:' + port + '/json/list',
    {redirect: 'error', signal: AbortSignal.timeout(5000)});
  const tab = (await response.json()).find((entry) => entry.type === 'page' && entry.url === 'about:blank');
  check(typeof tab?.id === 'string' && /^[a-f0-9]{32}$/i.test(tab.id), 'the isolated stock Chrome target was unavailable');
  const {sessionId} = await browser.send('Target.attachToTarget', {targetId: tab.id, flatten: true});
  const page = browser.session(sessionId);
  const state = observe(page, target, side);
  await page.send('Page.enable');
  await page.send('Network.enable', {maxPostDataSize: 4096});
  await page.send('Fetch.enable', {patterns: [{urlPattern: '*'}]});
  return state;
}

async function launch(config, proxy, entry) {
  const {profile, side} = entry;
  entry.chrome = spawn(config.executable, [
    '--headless=new', '--no-first-run', '--no-default-browser-check', '--disable-sync', '--disable-default-apps',
    '--disable-background-networking', '--disable-component-update', '--disable-extensions', '--disable-quic',
    '--force-webrtc-ip-handling-policy=disable_non_proxied_udp', '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',
    '--proxy-server=http://127.0.0.1:' + proxy.port, '--proxy-bypass-list=<-loopback>;127.0.0.1:' + config.target.port,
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
  entry.account = await openAccount(entry.browser, config.target, port, side);
}

async function removeBrowser(entry, temp, target) {
  const {account, browser, chrome, profile, side} = entry;
  if (account?.token) {
    try {
      const result = await fetch(target.origin + '/api/v1/auth/logout', {
        method: 'POST', headers: {Authorization: account.token}, redirect: 'error', signal: AbortSignal.timeout(3000),
      });
      evidence('cleanup-session', {side, status: result.status});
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
  check(path.dirname(owned) === temp && path.basename(owned).startsWith(PROFILE_PREFIX), 'refused an unexpected profile directory');
  await fs.rm(owned, {recursive: true, force: true, maxRetries: 8, retryDelay: 150});
  evidence('profile-removed', {side});
}

async function run(config) {
  const temp = await fs.realpath(os.tmpdir());
  const entries = [];
  const proxy = await denyingProxy();
  try {
    const deadline = Date.now() + config.budget;
    for (const side of ['sender', 'recipient']) {
      const entry = {side, profile: await fs.mkdtemp(path.join(temp, PROFILE_PREFIX))};
      entries.push(entry);
      await launch(config, proxy, entry);
      await signIn(entry.account, config.target, config.accounts[side], deadline);
    }
    const [sender, recipient] = entries.map((entry) => entry.account);
    check(sender.userId !== recipient.userId, 'the browser logins matched one account');
    await sendFriendRequest(sender, recipient, 400, deadline);
    await allowFriendRequests(recipient, deadline);
    await sendFriendRequest(sender, recipient, 200, deadline);
    const channel = await acceptFriend(sender, recipient, deadline);
    await openConversation(sender, recipient, channel, deadline);
    await openConversation(recipient, sender, channel, deadline);
    const message = await sendMessage(sender, recipient, channel, deadline);
    await reloadHistory(recipient, channel, message, deadline);
    evidence('stock-dm-result', {consentedInUi: true, bothUsersOpened: true, liveSendAndRead: true, historyReloaded: true});
  } finally {
    const cleanup = await Promise.allSettled(entries.map((entry) => removeBrowser(entry, temp, config.target)));
    evidence('network-guard', {blockedRequests: entries.reduce((count, entry) => count + (entry.account?.blocked ?? 0), 0),
      deniedProxyConnections: proxy.denied()});
    await proxy.close();
    const failure = cleanup.find((result) => result.status === 'rejected');
    if (failure) throw failure.reason;
  }
}

options().then((config) => config && run(config)).catch((error) => {
  evidence('blocked', {reason: error instanceof CheckFailure ? error.message : 'local stock browser check failed'});
  process.exitCode = 1;
});
