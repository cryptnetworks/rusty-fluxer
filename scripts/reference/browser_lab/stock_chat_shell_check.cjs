// SPDX-License-Identifier: AGPL-3.0-or-later
'use strict';

const fs = require('node:fs/promises');
const {isDeepStrictEqual, parseArgs} = require('node:util');
const {setTimeout: delay} = require('node:timers/promises');
const {CheckFailure, check, evidence, urlOf, snowflake, eventually, evaluate, select, withProfiles} =
  require('./stock_read_state_check.cjs');
const {stockVersion, validAccount} = require('./stock_open_chat_check.cjs');

const HOME = '/channels/@me';
const RAIL = '[data-flx="app.sidebar-nav.fluxer-button.fluxer-button.select"]';
const FRIENDS = '[data-flx="channel.direct-message.dm-friends-view.container"]';
const SEARCH = '[data-flx="channel.direct-message.dm-friends-view.input.set-search-query"]';
const CREATE = '[data-flx="channel.direct-message.dm-list.dm-create-button.open-create-dm-modal"]';
const PICKER = '[role="dialog"]:has([data-flx="channel.create-dm-modal.modal-root"])';
const PICKER_SEARCH = PICKER + ' [data-flx="channel.create-dm-modal.input.set-search-query"]';
const PICKER_CANCEL = PICKER + ' [data-flx="channel.create-dm-modal.button.pop"]';
const PICKER_SUBMIT = PICKER + ' [data-flx="channel.create-dm-modal.button.create"]';
const TAB_IDS = ['online', 'all', 'pending', 'add'];
const TABS = {
  online: ['Online', 'Search online friends', 'FRI-001.pointer'], all: ['All', 'Search friends', 'FRI-002.pointer'],
  pending: ['Pending', 'Search pending requests', 'FRI-003.pointer'], add: ['Add friend', null, 'FRI-004.pointer'],
};
const KEYS = {
  ArrowLeft: 37, ArrowRight: 39, Home: 36, End: 35,
};

function relevantMutation(origin, request) {
  const url = urlOf(request.url);
  if (url?.origin !== origin || !/^\/api(?:\/v1)?\//.test(url.pathname) ||
    !['POST', 'PUT', 'PATCH', 'DELETE'].includes(request.method)) return false;
  const route = url.pathname.replace(/^\/api(?:\/v1)?/, '');
  // The probe checks writes to domain entities, independent of any response.
  return /^\/(?:users\/@me\/(?:channels|relationships|saved-messages|settings(?:-proto)?)(?:\/|$)|channels(?:\/|$)|guilds(?:\/|$)|invites(?:\/|$)|read-states(?:\/|$))/.test(route);
}

function isPreferenceSync(write) {
  return write.method === 'PATCH' && write.route === '/users/@me/settings' &&
    write.fields[0] === 'synced_preferences' && (write.fields.length === 1 ||
      (write.fields.length === 2 && write.fields[1] === 'synced_preferences_base_hash'));
}

function describeWrite(request) {
  const route = urlOf(request.url).pathname.replace(/^\/api(?:\/v1)?/, '').replace(/\/\d+(?=\/|$)/g, '/{id}');
  const fields = [];
  if (route === '/users/@me/settings' && typeof request.postData === 'string') {
    try {
      fields.push(...Object.keys(JSON.parse(request.postData)).filter((key) => /^[a-z_]{1,48}$/.test(key)).sort());
    } catch { /* Only report metadata about the write. */ }
  }
  return {method: request.method, route, fields, status: null};
}

function routeIs(page, route) {
  return evaluate(page, 'location.pathname === ' + JSON.stringify(route));
}

async function pointer(page, selector, deadline, failure) {
  const coordinates = await eventually(deadline, () => select(page, selector,
    'e.scrollIntoView({block:"nearest"}); const r = e.getBoundingClientRect();' +
    'const x = r.x + r.width/2, y = r.y + r.height/2;' +
    'return e.contains(document.elementFromPoint(x, y)) ? {x,y} : false;'), failure);
  await page.send('Input.dispatchMouseEvent', {type: 'mouseMoved', ...coordinates});
  for (const type of ['mousePressed', 'mouseReleased']) {
    await page.send('Input.dispatchMouseEvent', {type, button: 'left', clickCount: 1, ...coordinates});
  }
}

async function key(page, keyName) {
  for (const type of ['keyDown', 'keyUp']) {
    await page.send('Input.dispatchKeyEvent', {type, key: keyName, code: keyName, windowsVirtualKeyCode: KEYS[keyName]});
  }
}

function tabSelector(tab) { return '#dm-friends-tab-' + tab; }

async function tabState(page, tab, focused, deadline) {
  const selector = tabSelector(tab);
  const panel = 'dm-friends-panel-' + tab;
  const [name, search] = TABS[tab];
  const result = await eventually(deadline, async () => {
    if (!await routeIs(page, HOME)) return false;
    const state = await select(page, selector, 'const panel=document.getElementById(' + JSON.stringify(panel) + ');' +
      'const search=document.querySelector(' + JSON.stringify(SEARCH) + ');' +
      'return {label:e.firstElementChild?.firstChild?.textContent.trim(), selected:e.getAttribute("aria-selected"),' +
      'tabIndex:e.tabIndex, role:e.getAttribute("role"), focus:document.activeElement===e,' +
      'panel:panel?.getAttribute("aria-labelledby")===e.id && panel.getAttribute("role")==="tabpanel" && ' +
      'e.getAttribute("aria-controls")===panel.id && Boolean(panel.getClientRects().length),' +
      'search:search?.getAttribute("aria-label") ?? null};');
    return state?.selected === 'true' && state.panel && (focused === null || state.focus === focused) ? state : false;
  }, 'the Friends ' + name + ' tab did not select its associated panel');
  check(result.label === name && result.tabIndex === 0 && result.role === 'tab' && result.search === search,
    'the Friends ' + name + ' label, selected tab stop, or search control differed from the pin');
  const inactive = TAB_IDS.filter((item) => item !== tab);
  for (const item of inactive) {
    check(await select(page, tabSelector(item), 'return e.tabIndex===-1 && e.getAttribute("aria-selected")==="false";'),
      'a nonselected Friends tab stayed in the tab order');
  }
  return result;
}

async function runJourney(config, run) {
  const {fixture} = config;
  const record = (id, fields) => { run.observations[id] = fields; };
  await withProfiles({...config, account: fixture.account, guild: fixture.guild,
    profilePrefix: 'rusty-chat-shell-chrome-', watch: {route: () => false, events: []}}, ['actor'], async ([actor], deadline) => {
    const {page} = actor;
    run.browserProduct = actor.browserProduct;
    const ready = actor.sockets.find((socket) => socket.ready?.user?.id === actor.userId)?.ready;
    check(ready?.read_states?.some((state) => state.id === fixture.channel && state.last_message_id === fixture.message &&
      state.mention_count === 0), 'the stock Gateway READY did not carry the already-read guild position');
    const channelPath = '/channels/' + fixture.guild + '/' + fixture.channel;
    const navigation = await page.send('Page.navigate', {url: config.target.origin + channelPath});
    check(!navigation.errorText, 'the stock guild starting route failed');
    await eventually(deadline, async () => await routeIs(page, channelPath) && await select(page,
      '[data-message-id="' + fixture.message + '"]', 'return Boolean(e.innerText.trim());'),
    'the stock guild starting channel did not visibly render the synthetic message');
    await delay(400);

    const writes = new Map();
    let control = 'Direct messages rail';
    page.on('Network.requestWillBeSent', ({request, requestId}) => {
      if (!relevantMutation(config.target.origin, request)) return;
      writes.set(requestId, {...describeWrite(request), control});
    });
    page.on('Network.responseReceived', ({requestId, response}) => {
      const write = writes.get(requestId);
      if (write) write.status = response.status;
    });
    const rail = await select(page, RAIL, 'return {label:e.getAttribute("aria-label"),tabIndex:e.tabIndex,tag:e.tagName};');
    check(rail?.label === 'Direct messages' && rail.tabIndex === -1 && rail.tag === 'BUTTON',
      'the guild rail did not expose the stock Direct messages button without badges');
    await pointer(page, RAIL, deadline, 'the Direct messages rail button could not be clicked');
    await eventually(deadline, async () => await routeIs(page, HOME) &&
      await select(page, FRIENDS, 'return true;') && await select(page, RAIL, 'return e.getAttribute("aria-current")==="page";'),
    'the Direct messages rail button did not take the guild fixture to Friends');
    await eventually(deadline, () => select(page, RAIL, 'return document.activeElement!==e;'),
      'the pointer-selected Direct messages rail button retained keyboard focus');
    record('SHL-001.pointer', {route: HOME, guildReadyReadPosition: true, guildMessageRendered: true,
      rail: rail.label, railTabIndexInGuild: rail.tabIndex, railCurrent: true, railFocused: false});
    for (const tab of ['all', 'pending', 'add', 'online']) {
      control = 'Friends pointer ' + tab;
      await pointer(page, tabSelector(tab), deadline, 'the Friends tab could not be clicked');
      const state = await tabState(page, tab, false, deadline);
      if (tab === 'add') {
        check(await select(page, '#dm-friends-panel-add form', 'return true;'), 'the Add friend pane did not render its form');
      }
      record(TABS[tab][2], state);
    }

    // Prepare focus for the tablist keyboard cases. They exercise the actual key events.
    check(await select(page, tabSelector('online'), 'e.focus(); return document.activeElement===e;'),
      'the selected Online tab could not receive keyboard focus');
    const keys = [['ArrowRight', 'all', 'FRI-005.keyboard'], ['ArrowLeft', 'online', 'FRI-006.keyboard'],
      ['End', 'add', 'FRI-007.keyboard'], ['Home', 'online', 'FRI-008.keyboard']];
    for (const [keyName, selected, row] of keys) {
      control = 'Friends keyboard ' + keyName;
      await key(page, keyName);
      record(row, await tabState(page, selected, true, deadline));
    }

    control = 'Create DM';
    check(await select(page, CREATE, 'return e.getAttribute("aria-label")==="Create DM" && e.tagName==="BUTTON";'),
      'the Direct messages header lacked its separate Create DM plus button');
    await pointer(page, CREATE, deadline, 'the Create DM plus button could not be clicked');
    await eventually(deadline, () => select(page, PICKER, 'return e.contains(document.activeElement);'),
      'the dialog did not receive focus');
    check(await routeIs(page, HOME) && await select(page, PICKER,
      'return e.getAttribute("aria-modal")==="true" && e.innerText.includes("Select friends");') &&
      await select(page, PICKER_SEARCH, 'return e.placeholder==="Search friends";') &&
      await select(page, PICKER_SUBMIT, 'return e.innerText.trim()==="Create group DM";') &&
      await select(page, PICKER_CANCEL, 'return e.innerText.trim()==="Cancel";'),
    'the stock Create DM dialog labels, route, or modal state changed');
    record('SHL-005.pointer', {route: HOME, modal: true, focusInside: true, title: 'Select friends',
      search: 'Search friends', cancel: 'Cancel', defaultSubmit: 'Create group DM'});
    control = 'Cancel';
    await pointer(page, PICKER_CANCEL, deadline, 'the Create DM Cancel button could not be clicked');
    await eventually(deadline, async () => !await select(page, PICKER, 'return true;') && await routeIs(page, HOME) &&
      await select(page, CREATE, 'return document.activeElement!==e;'), 'Cancel did not return to Friends without forcing pointer focus');
    await tabState(page, 'online', null, deadline);
    await delay(400);
    run.writes = [...writes.values()];
    check(run.writes.every((write) => isPreferenceSync(write) && write.status === 200),
      'chat shell attempted a failed or unexpected write: ' + JSON.stringify(run.writes));
    record('SHL-006.pointer', {route: HOME, triggerFocused: false, previousTabRestored: true,
      observedChatWrites: 0, preferenceSyncWrites: run.writes.length});
  });
}

async function readFixture(file) {
  let fixture;
  try {
    const metadata = await fs.lstat(file);
    check(metadata.isFile() && metadata.size <= 4096 && (process.platform === 'win32' || (metadata.mode & 0o077) === 0),
      'fixture file must be private');
    fixture = JSON.parse((await fs.readFile(file, 'utf8')).replace(/^\uFEFF/, ''));
  } catch {
    throw new CheckFailure('cannot read the private disposable chat-shell fixture');
  }
  check(fixture?.scope === 'disposable-stock-chat-shell' && validAccount(fixture.account) &&
    ['guild', 'channel', 'message'].every((field) => snowflake(fixture[field])),
  'use a disposable fixture with an ordinary account and one visible, already-read guild message');
  return fixture;
}

async function options() {
  const {values: args} = parseArgs({options: {
    reference: {type: 'string'}, 'reference-fixture': {type: 'string'},
    candidate: {type: 'string'}, 'candidate-fixture': {type: 'string'}, report: {type: 'string'},
    timeout: {type: 'string', default: '90000'}, browser: {type: 'string'}, help: {type: 'boolean'},
  }});
  if (args.help) {
    console.log('Usage: node stock_chat_shell_check.cjs --reference <loopback-url> --reference-fixture <private.json> ' +
      '--candidate <loopback-url> --candidate-fixture <private.json> --report <new.json> [--timeout 90000] [--browser <chrome>]');
    console.log('Supply one target and fixture for a standalone observation. A comparison requires both sides.');
    return null;
  }
  check(args.report, 'provide a new report path');
  const budget = Number(args.timeout);
  check(Number.isSafeInteger(budget) && budget >= 10000 && budget <= 180000, 'timeout must be 10000 through 180000 ms');
  const executable = args.browser ?? (process.platform === 'win32'
    ? 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe' : '/usr/bin/google-chrome');
  const targets = [];
  for (const name of ['reference', 'candidate']) {
    if (!args[name] && !args[name + '-fixture']) continue;
    const target = urlOf(args[name]);
    check(args[name + '-fixture'] && target?.protocol === 'http:' && target.hostname === '127.0.0.1' &&
      Number(target.port) >= 18300 && Number(target.port) <= 18399 &&
      target.pathname === '/' && !target.username && !target.password && !target.search && !target.hash,
    'use a numeric loopback origin on ports 18300–18399 and one private fixture per target');
    targets.push({name, target, fixture: await readFixture(args[name + '-fixture']), budget, executable});
  }
  check(targets.length > 0 && (targets.length === 1 || targets[0].target.origin !== targets[1].target.origin),
    'use at least one target and independent loopback origins for a comparison');
  return {targets, report: args.report};
}

async function runOne(config) {
  const run = {target: config.name, stockRendererVersion: null, browserProduct: null, status: 'blocked', observations: {}};
  try {
    run.stockRendererVersion = await stockVersion(config.target);
    check(run.stockRendererVersion === '2026.1211.2433', 'serve the pinned stock web renderer build 2026.1211.2433');
    await runJourney(config, run);
    run.status = 'passed';
  } catch (error) {
    run.reason = error instanceof CheckFailure ? error.message : 'local browser journey failed';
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
    const matched = runs.length === 1 ? null : runs.every((run) => run.status === 'passed') &&
      reference.stockRendererVersion === candidate.stockRendererVersion &&
      reference.browserProduct === candidate.browserProduct &&
      isDeepStrictEqual(reference.observations, candidate.observations);
    await output.writeFile(JSON.stringify({host: {platform: process.platform, architecture: process.arch}, runs, matched}, null, 2) + '\n');
    evidence('chat-shell-comparison', {matched, targets: runs.map(({target, status, reason}) => ({target, status, reason}))});
    if (matched === false || runs.some((run) => run.status !== 'passed')) process.exitCode = 1;
  } finally {
    await output.close();
  }
}

module.exports = {relevantMutation, isPreferenceSync, describeWrite, readFixture};

if (require.main === module) {
  main().catch((error) => {
    evidence('chat-shell-blocked', {reason: error instanceof CheckFailure ? error.message : 'local browser journey failed'});
    process.exitCode = 1;
  });
}
