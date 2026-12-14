// SPDX-License-Identifier: AGPL-3.0-or-later
'use strict';

const {spawn} = require('node:child_process');
const {once} = require('node:events');
const fs = require('node:fs/promises');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const {setTimeout: delay} = require('node:timers/promises');
const {parseArgs} = require('node:util');

const PROFILE_PREFIX = 'rusty-search-chrome-';
const PAGE_SIZE = 25;
const BODY_LIMIT = 256 * 1024;
const searchBox = '[data-flx="channel.message-search-bar.message-search-bar.input.text"][contenteditable="true"]';
const channelOption = '[data-flx="channel.message-search-bar.channels-section.channel-name"]';
const resultsList = '[data-flx="channel.channel-search-results.render-content.results-list"]';
const resultsScroller = '[data-flx="channel.channel-search-results.render-content.results-scroller"]';
const pageButtons = 'button[data-flx="channel.channel-search-results.render-content.page-button"]';
const login = {
  name: 'form[name="login"] input[autocomplete^="username"],[data-flx*="identifier-first"] input[autocomplete^="username"]',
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

function parseUrl(value) {
  try { return new URL(value); } catch { return null; }
}

function isSnowflake(value) {
  return typeof value === 'string' && /^[1-9][0-9]{0,19}$/.test(value);
}

function normalize(text) {
  return text.replace(/\s+/g, ' ').trim();
}

function parseBody(text, max = BODY_LIMIT) {
  if (typeof text !== 'string' || text.length > max) return null;
  try { return JSON.parse(text); } catch { return null; }
}

async function input() {
  let args;
  try {
    ({values: args} = parseArgs({options: {
      base: {type: 'string'}, credentials: {type: 'string'}, guild: {type: 'string'}, channel: {type: 'string'},
      'channel-name': {type: 'string', default: 'general'}, query: {type: 'string'},
      expect: {type: 'string', multiple: true, default: []},
      adjacent: {type: 'string'}, control: {type: 'string'}, deleted: {type: 'string'},
      'page2-expect': {type: 'string', multiple: true, default: []}, total: {type: 'string'},
      browser: {type: 'string'}, timeout: {type: 'string', default: '120000'}, help: {type: 'boolean'},
    }}));
  } catch {
    throw new CheckFailure('invalid arguments; see --help');
  }
  if (args.help) {
    console.log('Usage: node stock_search_check.cjs --base http://127.0.0.1:<port> --credentials <private JSON>' +
      ' --guild <id> --channel <id> --channel-name <general> --query <word>' +
      ' --expect <matching row> --adjacent <adjacent row> --control <nonmatching row> --deleted <deleted row>' +
      ' [--page2-expect <matching row>] [--total <expected count>] [--browser <Chrome path>] [--timeout 120000]');
    console.log('--expect and --page2-expect may repeat. FLUXER_BROWSER_CREDENTIALS_FILE can supply the credentials path.');
    return null;
  }
  const target = parseUrl(args.base);
  requireCheck(target && ['http:', 'https:'].includes(target.protocol) && target.hostname === '127.0.0.1' &&
    target.port && target.pathname === '/' && !target.search && !target.hash && !target.username && !target.password,
  'use an explicit numeric loopback origin and port');
  requireCheck(isSnowflake(args.guild) && isSnowflake(args.channel), 'guild and channel must be disposable numeric IDs');
  requireCheck(/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$/.test(args['channel-name']) &&
    /^[a-zA-Z0-9]{3,64}$/.test(args.query ?? ''), 'use a simple channel name and one ordinary term');
  const excluded = [args.adjacent, args.control, args.deleted];
  const expected = {1: args.expect, 2: args['page2-expect']};
  const markers = [...expected[1], ...expected[2], ...excluded];
  requireCheck(expected[1].length > 0 && expected[1].length <= PAGE_SIZE && expected[2].length <= PAGE_SIZE &&
    markers.every((value) => /^[a-zA-Z0-9][a-zA-Z0-9 ._-]{2,148}$/.test(value ?? '') && normalize(value) === value) &&
    new Set(markers).size === markers.length, 'provide distinct, bounded plain-text markers for the matches and all three controls');
  const total = args.total === undefined ? undefined : Number(args.total);
  requireCheck(total === undefined || (/^[1-9][0-9]{0,2}$/.test(args.total) &&
    total >= expected[1].length + expected[2].length && (!expected[2].length || total > PAGE_SIZE)),
  'expected total conflicts with the fixture or paging markers');
  const budget = Number(args.timeout);
  requireCheck(Number.isSafeInteger(budget) && budget >= 5000 && budget <= 180000, 'timeout must be 5000 through 180000 ms');

  let account;
  try {
    const file = args.credentials || process.env.FLUXER_BROWSER_CREDENTIALS_FILE;
    const stat = await fs.lstat(file);
    requireCheck(stat.isFile() && stat.size <= 4096 &&
      (process.platform === 'win32' || (stat.mode & 0o077) === 0), 'credential file is not private and bounded');
    const raw = JSON.parse(await fs.readFile(file, 'utf8'));
    account = raw.ordinary ? {name: raw.ordinary.username, password: raw.ordinary.password} :
      {name: raw.login ?? raw.username, password: raw.password};
  } catch {
    throw new CheckFailure('cannot read the private disposable credential file');
  }
  requireCheck(typeof account.name === 'string' && account.name.length > 0 && account.name.length <= 320 &&
    typeof account.password === 'string' && account.password.length > 0 && account.password.length <= 1024,
  'disposable credential file has invalid fields');
  const browser = args.browser || (process.platform === 'win32'
    ? 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe' : '/usr/bin/google-chrome');
  requireCheck(await fs.stat(browser).then((file) => file.isFile(), () => false), 'Chrome executable unavailable');
  return {target, account, browser, budget, expected, excluded, total, query: args.query,
    guild: args.guild, channel: args.channel, channelName: args['channel-name']};
}

async function eventually(deadline, operation, failure) {
  while (Date.now() < deadline) {
    const result = await operation();
    if (result) return result;
    await delay(100);
  }
  throw new CheckFailure(failure);
}

// Chrome bypasses the sink only for the exact lab edge. The sink never connects upstream.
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

async function chromeConnection(address, port, targetType) {
  const parsed = parseUrl(address);
  requireCheck(parsed?.origin === 'ws://127.0.0.1:' + port &&
    parsed.pathname.startsWith('/devtools/' + targetType + '/') && !parsed.search && !parsed.hash,
  'unexpected private Chrome debugging address');
  const socket = new WebSocket(parsed.href);
  await Promise.race([once(socket, 'open'), delay(5000, null, {ref: false}).then(() => {
    if (socket.readyState !== WebSocket.OPEN) {
      socket.close();
      throw new CheckFailure('the Chrome debugging handshake timed out');
    }
  })]);
  const pending = new Map();
  const handlers = new Map();
  let sequence = 0;
  socket.addEventListener('message', ({data}) => {
    const message = parseBody(data, BODY_LIMIT * 2);
    if (!message) return;
    const call = pending.get(message.id);
    if (!call) return handlers.get(message.method)?.(message.params);
    pending.delete(message.id);
    clearTimeout(call.timer);
    if (!message.error) return call.resolve(message.result);
    const error = new CheckFailure('Chrome command failed: ' + call.method);
    error.transitioning = call.method === 'Runtime.evaluate' && message.error.code === -32000;
    call.reject(error);
  });
  socket.addEventListener('close', () => {
    for (const call of pending.values()) {
      clearTimeout(call.timer);
      call.reject(new CheckFailure('Chrome debugging channel closed'));
    }
    pending.clear();
  });
  return {
    on: (method, callback) => handlers.set(method, callback),
    send: (method, params = {}) => new Promise((resolve, reject) => {
      if (socket.readyState !== WebSocket.OPEN) return reject(new CheckFailure('Chrome debugging channel is closed'));
      const id = ++sequence;
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new CheckFailure('Chrome command timed out: ' + method));
      }, 5000);
      pending.set(id, {resolve, reject, timer, method});
      socket.send(JSON.stringify({id, method, params}));
    }),
  };
}

function observe(page, options) {
  const requests = new Map();
  const sockets = new Set();
  const state = {blocked: 0, gateway: false, login: 0, history: false, searches: []};
  const origin = options.target.origin;
  const socketOrigin = origin.replace(/^http/, 'ws');
  page.on('Fetch.requestPaused', ({requestId, request}) => {
    const url = parseUrl(request.url);
    const allow = url && (url.origin === origin || url.origin === socketOrigin ||
      url.protocol === 'about:' || url.protocol === 'data:');
    if (!allow) state.blocked++;
    void page.send(allow ? 'Fetch.continueRequest' : 'Fetch.failRequest',
      allow ? {requestId} : {requestId, errorReason: 'BlockedByClient'}).catch(() => {});
  });
  page.on('Network.webSocketCreated', ({requestId, url: raw}) => {
    const url = parseUrl(raw);
    if (url?.origin === socketOrigin && url.pathname === '/gateway') sockets.add(requestId);
  });
  page.on('Network.webSocketHandshakeResponseReceived', ({requestId, response}) => {
    if (!sockets.has(requestId)) return;
    state.gateway ||= response.status === 101;
    evidence('gateway-upgrade', {status: response.status});
  });
  page.on('Network.requestWillBeSent', ({requestId, request}) => {
    const url = parseUrl(request.url);
    if (url?.origin !== origin) return;
    const route = url.pathname.replace(/^\/api(?:\/v1)?(?=\/)/, '');
    const name = route === '/auth/login' && request.method === 'POST' ? 'login'
      : route === '/channels/' + options.channel + '/messages' && request.method === 'GET' ? 'history'
      : route === '/search/messages' && request.method === 'POST' ? 'search' : null;
    if (!name) return;
    const authorized = Object.keys(request.headers ?? {}).some((key) => key.toLowerCase() === 'authorization');
    const body = name === 'search'
      ? (typeof request.postData === 'string' ? Promise.resolve(request.postData)
        : page.send('Network.getRequestPostData', {requestId}).then((result) => result.postData, () => null))
      : Promise.resolve(null);
    requests.set(requestId, {name, authorized, body});
  });
  page.on('Network.responseReceived', ({requestId, response}) => {
    const request = requests.get(requestId);
    if (!request) return;
    request.status = response.status;
    if (request.name === 'login') {
      state.login = response.status;
      evidence('login-response', {status: response.status});
    }
    if (request.name === 'history') state.history ||= request.authorized && response.status === 200;
  });
  page.on('Network.loadingFailed', ({requestId}) => requests.delete(requestId));
  page.on('Network.loadingFinished', ({requestId}) => {
    const request = requests.get(requestId);
    requests.delete(requestId);
    if (!request || request.name === 'history') return;
    void (async () => {
      const params = parseBody(await request.body, 4096);
      const response = request.status === 200 ? await page.send('Network.getResponseBody', {requestId}) : null;
      const data = parseBody(response?.base64Encoded
        ? Buffer.from(response.body, 'base64').toString('utf8') : response?.body);
      if (request.name === 'login') {
        if (/^flx_[a-zA-Z0-9]{36}$/.test(data?.token)) state.token = data.token;
        return;
      }
      const selected = (ids) => Array.isArray(ids) && ids.length === 1 && ids[0] === options.channel;
      const flags = {
        status: request.status, authorized: request.authorized,
        contextChannel: params?.context_channel_id === options.channel,
        contextGuild: params?.context_guild_id === options.guild,
        explicitChannel: selected(params?.channel_ids), legacyChannel: selected(params?.channel_id),
        currentScope: params?.scope === 'current', queryMatched: params?.content === options.query,
        page: Number.isInteger(params?.page) && params.page >= 1 && params.page <= 100 ? params.page : null,
        pageSize: params?.hits_per_page === PAGE_SIZE ? PAGE_SIZE : null,
      };
      evidence('search-post', {method: 'POST', route: '/search/messages', ...flags, indexing: data?.indexing === true});
      state.searches.push({flags, data});
    })().catch(() => { state.observationFailed = true; });
  });
  return state;
}

async function evaluate(page, expression, userGesture = false) {
  let reply;
  try { reply = await page.send('Runtime.evaluate', {expression, userGesture, returnByValue: true}); }
  catch (error) { if (error.transitioning) return null; throw error; }
  requireCheck(!reply?.exceptionDetails, 'stock document observation failed');
  return reply?.result?.value;
}

function select(page, selector, action, gesture = false) {
  return evaluate(page, '(() => { const e = [...document.querySelectorAll(' + JSON.stringify(selector) +
    ')].find(item => item.getClientRects().length && !item.disabled); if (!e) return false; ' + action + ' })()', gesture);
}

async function fill(page, selector, value) {
  if (!await select(page, selector, 'e.focus(); e.select(); return true;')) return false;
  await page.send('Input.insertText', {text: value});
  return true;
}

async function signIn(page, state, options, deadline) {
  const loginPage = await page.send('Page.navigate', {url: options.target.origin + '/login'});
  requireCheck(!loginPage.errorText, 'stock login page failed to load');
  let chose = false;
  let advanced = false;
  const click = (selector) => select(page, selector, 'e.click(); return true;', true);
  await eventually(deadline, async () => {
    if (await select(page, login.password, 'return true;')) {
      await fill(page, login.name, options.account.name);
      await fill(page, login.password, options.account.password);
      return click(login.submit);
    }
    if (!advanced && await select(page, login.next, 'return true;') && await fill(page, login.name, options.account.name)) {
      advanced = await click(login.next);
    } else if (!chose) {
      chose = await click(login.choose);
    }
    return false;
  }, 'the stock password form did not submit');
  await eventually(deadline, async () => {
    requireCheck(state.login < 400, 'stock password sign-in failed');
    return state.login === 200 && state.gateway && await evaluate(page, 'location.pathname.startsWith("/channels/@me")') &&
      await select(page, '[data-flx="app.user-area.user-area-inner.user-name"]', 'return Boolean(e.textContent.trim());');
  }, 'the stock account did not open its signed-in shell');
  const channel = '/channels/' + options.guild + '/' + options.channel;
  const navigation = await page.send('Page.navigate', {url: options.target.origin + channel});
  requireCheck(!navigation.errorText, 'the stock channel failed to open');
  await eventually(deadline, async () => state.history && await evaluate(page, 'location.pathname === ' + JSON.stringify(channel)) &&
    await select(page, searchBox, 'return true;'), 'the authorized channel history or stock search bar did not load');
  evidence('stock-channel', {signedIn: true, gatewayUpgrade: true, authenticatedHistory: true});
}

async function submitSearch(page, options, deadline) {
  requireCheck(await select(page, searchBox, 'e.focus(); return true;'), 'stock search input could not take focus');
  // Choosing the autocomplete option also submits. Both text and filter must already
  // be in the editor when activating the stock channel option.
  await page.send('Input.insertText', {text: options.query + ' in:' + options.channelName});
  await eventually(deadline, () => evaluate(page, '(() => { const matches = [...document.querySelectorAll(' +
    JSON.stringify(channelOption) + ')].filter(e => e.getClientRects().length && e.textContent.trim() === ' +
    JSON.stringify(options.channelName) + '); if (matches.length !== 1) return false; const row = matches[0].closest(\'[role="option"]\');' +
    'if (!row) return false; row.click(); return true; })()', true),
  'the exact channel did not appear as an unambiguous stock in: autocomplete option');
  evidence('stock-filter-selected', {inAutocomplete: true});
}

function hasMarker(text, marker) {
  return normalize(text).includes(marker);
}

function requireNoExclusions(rows, options, source) {
  for (const [index, label] of ['adjacent', 'nonmatching', 'deleted'].entries()) {
    requireCheck(rows.every((row) => !hasMarker(row.content, options.excluded[index])), source + ' included the ' + label + ' control');
  }
}

async function verifyPage(page, state, options, number, deadline) {
  const wire = await eventually(deadline, async () => {
    requireCheck(!state.observationFailed, 'the scoped search response could not be observed');
    for (const {flags, data} of state.searches) {
      requireCheck(flags.authorized && flags.contextChannel && flags.contextGuild && flags.explicitChannel &&
        flags.legacyChannel && flags.currentScope && flags.queryMatched && flags.pageSize === PAGE_SIZE,
      'stock POST lacked the exact one-channel scope or ordinary query');
      requireCheck(flags.status === 200, 'stock search POST returned HTTP ' + flags.status);
      if (flags.page === number && data?.indexing !== true) {
        requireCheck(data, 'the scoped search returned an unreadable response body');
        return data;
      }
    }
    return null;
  }, 'the stock client did not complete a scoped search for page ' + number);
  requireCheck(wire.page === number && wire.hits_per_page === PAGE_SIZE && Number.isSafeInteger(wire.total) &&
    wire.total >= 1 && Array.isArray(wire.messages) && wire.messages.length > 0 && wire.messages.length <= PAGE_SIZE &&
    wire.messages.every((row) => isSnowflake(row?.id) && row.channel_id === options.channel && typeof row.content === 'string'),
  'the search response did not contain the expected page and target-channel message rows');
  requireCheck(wire.messages.length === Math.min(PAGE_SIZE, wire.total - (number - 1) * PAGE_SIZE),
    'the search page row count is inconsistent with its reported total');
  requireCheck(options.total === undefined || wire.total === options.total, 'search total differs from the supplied fixture');
  const ids = new Set(wire.messages.map((row) => row.id));
  requireCheck(ids.size === wire.messages.length, 'the search response duplicated a message on a page');
  requireNoExclusions(wire.messages, options, 'the search response');
  const wanted = options.expected[number];
  requireCheck(wanted.every((marker) => wire.messages.filter((row) => hasMarker(row.content, marker)).length === 1),
    'the search response did not include each expected marker exactly once');

  let observed;
  const rendered = await eventually(deadline, async () => {
    // The stock list uses display: contents. Check the scroller and rendered rows for boxes.
    const state = await evaluate(page, '(() => { const scroller = [...document.querySelectorAll(' + JSON.stringify(resultsScroller) +
      ')].find(e => e.getClientRects().length); const list = scroller?.querySelector(' + JSON.stringify(resultsList) +
      '); const rows = list ? [...list.querySelectorAll("[data-message-id]")]' +
      '.filter(e => e.getClientRects().length).slice(0,150).map(e => ({id:e.getAttribute("data-message-id"),' +
      'content:e.innerText.slice(0,4096)})) : [];' +
      'return {rows,list:!!list,showingError:!!document.querySelector(\'[data-flx$="render-content.search-error-state"]\'),' +
      'showingEmpty:!!document.querySelector(\'[data-flx$="render-content.search-empty-state"]\')}; })()');
    if (!state) return null;
    const {rows, ...panel} = state;
    const found = new Set(rows.map((row) => row.id));
    const renderedMarkers = wanted.filter((marker) => rows.some((row) => hasMarker(row.content, marker))).length;
    observed = {...panel, rowCount: found.size, matchingIds: [...found].filter((id) => ids.has(id)).length, renderedMarkers};
    if (found.size !== ids.size || [...ids].some((id) => !found.has(id))) return null;
    requireNoExclusions(rows, options, 'the stock result pane');
    return renderedMarkers === wanted.length ? rows : null;
  }, 'the stock result pane did not render the complete matching page').catch((error) => {
    if (observed) evidence('search-panel-observed', {page: number, ...observed});
    throw error;
  });
  evidence('search-page', {page: number, total: wire.total, resultRows: ids.size, requestedMarkersRendered: wanted.length,
    matchingWireAndUi: Boolean(rendered), adjacentExcluded: true, controlExcluded: true, deletedExcluded: true});
  return {ids, total: wire.total};
}

async function verifyPaging(page, state, options, first, deadline) {
  if (first.total <= PAGE_SIZE) {
    requireCheck(options.expected[2].length === 0, 'the fixture did not fill a second page');
    evidence('search-paging', {exercised: false, pageCount: 1});
    return;
  }
  await eventually(deadline, () => evaluate(page, '(() => { const b = [...document.querySelectorAll(' +
    JSON.stringify(pageButtons) + ')].find(e => e.textContent.trim() === "2" && e.getClientRects().length && !e.disabled);' +
    'if (!b) return false; b.click(); return true; })()', true), 'the stock page-two control did not appear');
  const second = await verifyPage(page, state, options, 2, deadline);
  requireCheck(second.total === first.total && [...second.ids].every((id) => !first.ids.has(id)),
    'the stock page-two request returned overlapping rows or changed the total');
  requireCheck(await evaluate(page, '[...document.querySelectorAll(' + JSON.stringify(pageButtons) +
    ')].some(e => e.textContent.trim() === "2" && e.getAttribute("aria-current") === "page")'),
  'the stock pagination did not mark page two as selected');
  evidence('search-paging', {exercised: true, pageTwoSelected: true, noOverlap: true, pageCount: Math.ceil(first.total / PAGE_SIZE)});
}

async function run(options) {
  const temp = await fs.realpath(os.tmpdir());
  const profile = await fs.mkdtemp(path.join(temp, PROFILE_PREFIX));
  let proxy, chrome, browser, state;
  try {
    proxy = await denyingProxy();
    chrome = spawn(options.browser, [
      '--headless=new', '--no-first-run', '--no-default-browser-check', '--disable-sync', '--disable-default-apps',
      '--disable-background-networking', '--disable-component-update', '--disable-extensions', '--disable-quic',
      '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
      '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',
      '--proxy-server=http://127.0.0.1:' + proxy.port,
      '--proxy-bypass-list=<-loopback>;127.0.0.1:' + options.target.port,
      '--remote-debugging-port=0', '--remote-debugging-address=127.0.0.1',
      '--window-size=1360,900', '--lang=en-US', '--user-data-dir=' + profile, 'about:blank',
    ], {stdio: 'ignore', windowsHide: true});
    let failed = false;
    chrome.on('error', () => { failed = true; });
    const [port, address] = await eventually(Date.now() + 12000, async () => {
      requireCheck(!failed, 'Chrome could not start the disposable profile');
      const raw = await fs.readFile(path.join(profile, 'DevToolsActivePort'), 'utf8').catch(() => null);
      const fields = raw?.trim().split(/\r?\n/);
      return fields?.length === 2 && /^[1-9][0-9]{0,4}$/.test(fields[0]) ? fields : null;
    }, 'Chrome did not expose the private debugger');
    browser = await chromeConnection('ws://127.0.0.1:' + port + address, port, 'browser');
    const version = await browser.send('Browser.getVersion');
    evidence('browser', {product: version.product});
    const tabs = await fetch('http://127.0.0.1:' + port + '/json/list',
      {redirect: 'error', signal: AbortSignal.timeout(5000)});
    const tab = (await tabs.json()).find((entry) => entry.type === 'page' && entry.url === 'about:blank');
    const page = await chromeConnection(tab?.webSocketDebuggerUrl, port, 'page');
    await page.send('Page.enable');
    await page.send('Network.enable', {maxPostDataSize: 4096});
    state = observe(page, options);
    await page.send('Fetch.enable', {patterns: [{urlPattern: '*'}]});
    const deadline = Date.now() + options.budget;
    await signIn(page, state, options, deadline);
    await submitSearch(page, options, deadline);
    const first = await verifyPage(page, state, options, 1, deadline);
    await verifyPaging(page, state, options, first, deadline);
    evidence('stock-search-result', {channelScoped: true, actualStockPost: true, matchingRowsRendered: true, controlsExcluded: true});
  } finally {
    if (state?.token) {
      try {
        const logout = await fetch(options.target.origin + '/api/v1/auth/logout', {
          method: 'POST', headers: {Authorization: state.token}, redirect: 'error', signal: AbortSignal.timeout(3000),
        });
        evidence('cleanup-session', {status: logout.status});
      } catch { evidence('cleanup-session', {unreachable: true}); }
      state.token = null;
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
      'the spawned Chrome process did not exit; its profile was retained');
    const owned = await fs.realpath(profile);
    requireCheck(path.dirname(owned) === temp && path.basename(owned).startsWith(PROFILE_PREFIX),
      'refused to remove an unexpected profile directory');
    await fs.rm(owned, {recursive: true, force: true, maxRetries: 8, retryDelay: 150});
    evidence('profile-removed');
  }
}

input().then((options) => options && run(options)).catch((error) => {
  evidence('blocked', {reason: error instanceof CheckFailure ? error.message : 'local browser verification failed',
    ...(typeof error.code === 'string' && /^[A-Z0-9_]{1,30}$/.test(error.code) ? {code: error.code} : {})});
  process.exitCode = 1;
});
