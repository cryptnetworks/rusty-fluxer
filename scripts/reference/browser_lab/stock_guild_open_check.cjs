// SPDX-License-Identifier: AGPL-3.0-or-later
'use strict';

const fs = require('node:fs/promises');
const {isDeepStrictEqual, parseArgs} = require('node:util');
const {CheckFailure, check, evidence, urlOf, snowflake, eventually, evaluate, select, withProfiles} =
  require('./stock_read_state_check.cjs');
const {stockVersion, validAccount} = require('./stock_open_chat_check.cjs');

const PINNED_WEB_VERSION = '2026.1211.2433';
const SURFACE = '[data-flx="app.generic-channel-item.long-pressable.click"]';
const FOCUS_TARGET = '[data-flx="app.generic-channel-item.focus-target"]';
const CHANNEL_NAME = '[data-flx="app.channel-item-content.channel-name"]';
const CLICK_OBSERVATION = '__rustyParityTrustedGuildClick';

function validChannel(channel) {
  return snowflake(channel?.channel) && snowflake(channel.message) &&
    typeof channel.name === 'string' && /^[a-z0-9][a-z0-9-]{0,63}$/.test(channel.name);
}

async function readFixture(file) {
  let fixture;
  try {
    const metadata = await fs.lstat(file);
    check(metadata.isFile() && metadata.size <= 4096 && (process.platform === 'win32' || (metadata.mode & 0o077) === 0),
      'fixture file must be private');
    fixture = JSON.parse((await fs.readFile(file, 'utf8')).replace(/^\uFEFF/, ''));
  } catch {
    throw new CheckFailure('cannot read the private disposable guild-channel fixture');
  }
  check(fixture?.scope === 'disposable-stock-guild-open' && validAccount(fixture.account) && snowflake(fixture.guild) &&
    validChannel(fixture.start) && validChannel(fixture.target) &&
    ['name', 'channel', 'message'].every((key) => fixture.start[key] !== fixture.target[key]),
  'use one synthetic ordinary account and two distinct permitted text channels with different saved messages');
  return fixture;
}

function testOrigin(raw) {
  const target = urlOf(raw);
  check(target?.protocol === 'http:' && target.hostname === '127.0.0.1' &&
    Number(target.port) >= 18300 && Number(target.port) <= 18399 &&
    target.pathname === '/' && !target.username && !target.password && !target.search && !target.hash,
  'use only independent numeric loopback test origins on ports 18300 through 18399');
  return target;
}

function surface(channel) {
  return SURFACE + '[data-dnd-name="' + channel.name + '"]';
}

function pathname(guild, channel) { return '/channels/' + guild + '/' + channel.channel; }

function rowState(page, channel) {
  return select(page, surface(channel) + ' ' + FOCUS_TARGET,
    'const name=' + JSON.stringify(channel.name) + '; const label=e.getAttribute("aria-label") ?? "";' +
    'return {button:e.getAttribute("role")==="button", tabIndex:e.tabIndex, nameMatches:label.startsWith(name+", "),' +
    'current:e.getAttribute("aria-current")==="page", selectedName:label.split(", ").includes("selected")};');
}

function visibleMessage(page, channel) {
  return select(page, '[data-message-id="' + channel.message + '"]',
    'return Boolean(e.innerText.trim()) && getComputedStyle(e).visibility==="visible";');
}

async function clickChannel(page, channel, deadline) {
  const row = surface(channel);
  const point = await eventually(deadline, () => select(page, row,
    'if (document.querySelectorAll(' + JSON.stringify(row) + ').length!==1) return false;' +
    'const name=e.querySelector(' + JSON.stringify(CHANNEL_NAME) + ');' +
    'if (!name || name.textContent.trim()!==' + JSON.stringify(channel.name) + ') return false;' +
    'name.scrollIntoView({block:"nearest"}); const r=name.getBoundingClientRect();' +
    'const x=r.x+r.width/2,y=r.y+r.height/2;' +
    'return r.width>0 && r.height>0 && name.contains(document.elementFromPoint(x,y)) ? {x,y} : false;'),
  'the intended guild text row name was missing, ambiguous, or not clickable');
  const key = JSON.stringify(CLICK_OBSERVATION);
  check(await select(page, row,
    'delete window[' + key + ']; e.addEventListener("click", event => {' +
    'window[' + key + ']={trusted:event.isTrusted && event.button===0 && ' +
    'Boolean(event.target.closest(' + JSON.stringify(CHANNEL_NAME) + ')),wall:Date.now()};' +
    '},{capture:true, once:true}); return true;'), 'could not observe the click on the intended guild row');
  // A mouse-move event would schedule a stock hover preload. Press and release at the real name instead.
  for (const type of ['mousePressed', 'mouseReleased']) {
    await page.send('Input.dispatchMouseEvent', {type, ...point, button: 'left', clickCount: 1});
  }
  const click = await evaluate(page, 'window[' + key + '] ?? null');
  check(click?.trusted === true && Number.isFinite(click.wall), 'Chrome did not deliver a trusted name click to the intended guild row');
  return click.wall;
}

async function runJourney(config, run) {
  const {fixture} = config;
  const {guild, start, target} = fixture;
  const history = '/channels/' + target.channel + '/messages';
  const watch = {route: () => false, events: []};
  await withProfiles({...config, account: fixture.account, guild, watch, profilePrefix: 'rusty-guild-open-chrome-'},
    ['actor'], async ([actor], deadline) => {
      const {page} = actor;
      run.browserProduct = actor.browserProduct;
      const requests = new Map();
      const withAuth = new Set();
      const hasAuth = (headers) => Object.keys(headers ?? {}).some((name) => name.toLowerCase() === 'authorization');
      page.on('Network.requestWillBeSentExtraInfo', ({requestId, headers}) => {
        if (!hasAuth(headers)) return;
        withAuth.add(requestId);
        if (requests.has(requestId)) requests.get(requestId).authenticated = true;
      });
      page.on('Network.requestWillBeSent', ({request, wallTime, requestId}) => {
        const url = urlOf(request.url);
        if (url?.origin === config.target.origin && request.method === 'GET' &&
          url.pathname.replace(/^\/api(?:\/v1)?(?=\/)/, '') === history) {
          requests.set(requestId, {after: wallTime * 1000, authenticated: withAuth.has(requestId) || hasAuth(request.headers)});
        }
      });
      page.on('Network.responseReceived', ({requestId, response}) => {
        const request = requests.get(requestId);
        if (request) {
          request.status = response.status;
          request.cached = response.fromDiskCache === true || response.fromServiceWorker === true;
        }
      });
      const startPath = pathname(guild, start);
      const targetPath = pathname(guild, target);
      await page.send('Page.bringToFront');
      const navigation = await page.send('Page.navigate', {url: config.target.origin + startPath});
      check(!navigation.errorText, 'the authorized starting channel could not load');
      await eventually(deadline, async () =>
        await evaluate(page, 'location.pathname===' + JSON.stringify(startPath)) &&
        (await rowState(page, start))?.current && await visibleMessage(page, start),
      'the starting guild channel did not show its own selected row and saved message');
      const before = await rowState(page, target);
      // The stock channel list roves keyboard focus, so an unselected row can have tabindex -1.
      check(before?.button && [-1, 0].includes(before.tabIndex) && before.nameMatches && !before.current && !before.selectedName,
        'the different guild text row did not expose its unselected named button');
      check(!requests.size && !await visibleMessage(page, target),
        'the target history was already loaded or requested before the click');
      const clickedAt = await clickChannel(page, target, deadline);
      const selected = await eventually(deadline, async () => {
        if (!await evaluate(page, 'location.pathname===' + JSON.stringify(targetPath)) || !await visibleMessage(page, target)) return null;
        const row = await rowState(page, target);
        return row?.current && row.selectedName && await rowState(page, start).then((item) => item && !item.current) ? row : null;
      }, 'the stock guild row click did not select the target route and visibly render the saved marker');
      run.observations['guild-channel-visual'] = {trustedNameClick: true, selectedRoute: '/channels/<guild>/<target>',
        startDeselected: true, selected, savedMessageVisible: true};
      let result;
      try {
        result = await eventually(deadline, () => [...requests.values()].find((request) =>
          request.authenticated && request.status === 200 && !request.cached),
        'the selected target did not return an authenticated, uncached history HTTP 200');
      } catch (error) {
        run.history = {requestsStarted: requests.size,
          observed: [...requests.values()].map(({authenticated,status,cached}) => ({authenticated,status,cached}))};
        throw error;
      }
      // Chrome exposes network wall time in seconds and the trusted event's Date.now() in milliseconds.
      check(Number.isFinite(result.after) && result.after + 5 >= clickedAt,
        'the authenticated history was warm before the trusted stock row click');
      const focus = await evaluate(page,
        '(() => { const e=document.activeElement;' +
        'if (e===document.body) return "body";' +
        'if (e?.matches(' + JSON.stringify(surface(target) + ' ' + FOCUS_TARGET) + ')) return "target-row";' +
        'if (e?.matches(' + JSON.stringify(surface(start) + ' ' + FOCUS_TARGET) + ')) return "start-row";' +
        'if (e?.matches(\'[contenteditable="true"][data-lexical-editor="true"]\')) return "composer";' +
        'return "other"; })()');
      const observation = {startMessageVisible: true, targetInitiallyUnselected: true, targetRowBeforeClick: before, trustedNameClick: true,
        selectedRoute: '/channels/<guild>/<target>', selected, startDeselected: true, focus,
        historyAfterClick: true, historyAuthenticated: result.authenticated, historyHttp: result.status, savedMessageVisible: true};
      run.observations['guild-channel-pointer'] = observation;
      evidence('guild-channel-pointer', {side: config.name, ...observation});
    });
}

async function options(argv = process.argv.slice(2)) {
  const {values: args} = parseArgs({args: argv, options: {
    reference: {type: 'string'}, 'reference-fixture': {type: 'string'},
    candidate: {type: 'string'}, 'candidate-fixture': {type: 'string'}, report: {type: 'string'},
    timeout: {type: 'string', default: '90000'}, browser: {type: 'string'}, help: {type: 'boolean'},
  }});
  if (args.help) {
    console.log('Usage: node stock_guild_open_check.cjs --reference <loopback-url> --reference-fixture <private.json> ' +
      '--candidate <loopback-url> --candidate-fixture <private.json> --report <new.json> [--timeout 90000] [--browser <chrome>]');
    console.log('Fixture: {scope:"disposable-stock-guild-open",account:{login,password},guild:"<id>",' +
      'start:{channel:"<id>",name:"<name>",message:"<id>"},target:{channel:"<id>",name:"<name>",message:"<id>"}}');
    return null;
  }
  check(args.report, 'provide a new report path');
  const budget = Number(args.timeout);
  check(Number.isSafeInteger(budget) && budget >= 10000 && budget <= 180000, 'timeout must be 10000 through 180000 ms');
  const executable = args.browser ?? (process.platform === 'win32'
    ? 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe' : '/usr/bin/google-chrome');
  const reference = testOrigin(args.reference);
  const candidate = testOrigin(args.candidate);
  check(reference.origin !== candidate.origin, 'use independent reference and candidate origins');
  const targets = [];
  for (const [name, target] of [['reference', reference], ['candidate', candidate]]) {
    check(args[name + '-fixture'], 'provide a private fixture for each deployment');
    targets.push({name, target, fixture: await readFixture(args[name + '-fixture']), budget, executable});
  }
  return {targets, report: args.report};
}

async function runOne(config) {
  const run = {target: config.name, stockRendererVersion: null, browserProduct: null, status: 'blocked', observations: {}};
  try {
    run.stockRendererVersion = await stockVersion(config.target);
    check(run.stockRendererVersion === PINNED_WEB_VERSION, 'serve the pinned stock web renderer build ' + PINNED_WEB_VERSION);
    await runJourney(config, run);
    run.status = 'passed';
  } catch (error) {
    run.reason = error instanceof CheckFailure ? error.message : 'local stock browser journey failed';
  }
  return run;
}

async function main() {
  const config = await options();
  if (!config) return;
  const output = await fs.open(config.report, 'wx', 0o600).catch(() => {
    throw new CheckFailure('could not create the new result file');
  });
  try {
    const runs = [];
    for (const target of config.targets) runs.push(await runOne(target));
    const [reference, candidate] = runs;
    const matched = runs.every((run) => run.status === 'passed') &&
      reference.stockRendererVersion === candidate.stockRendererVersion && reference.browserProduct === candidate.browserProduct &&
      isDeepStrictEqual(reference.observations, candidate.observations);
    await output.writeFile(JSON.stringify({host: {platform: process.platform, architecture: process.arch}, runs, matched}, null, 2) + '\n');
    evidence('guild-open-comparison', {matched, targets: runs.map(({target, status, reason}) => ({target, status, reason}))});
    if (!matched) process.exitCode = 1;
  } finally {
    await output.close();
  }
}

module.exports = {options, readFixture, testOrigin};

if (require.main === module) {
  main().catch((error) => {
    evidence('guild-open-blocked', {reason: error instanceof CheckFailure ? error.message : 'local stock browser journey failed'});
    process.exitCode = 1;
  });
}
