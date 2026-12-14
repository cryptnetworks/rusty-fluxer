// SPDX-License-Identifier: AGPL-3.0-or-later
'use strict';

const fs = require('node:fs/promises');
const {isDeepStrictEqual, parseArgs} = require('node:util');
const {setTimeout: delay} = require('node:timers/promises');
const {CheckFailure, check, evidence, urlOf, eventually, evaluate, select, withProfiles} =
  require('./stock_read_state_check.cjs');
const {stockVersion} = require('./stock_open_chat_check.cjs');
const {readFixture, relevantMutation, isPreferenceSync, describeWrite} = require('./stock_chat_shell_check.cjs');
const {testOrigin} = require('./stock_guild_open_check.cjs');

const PINNED_WEB_VERSION = '2026.1211.2433';
const GEAR = 'button[data-flx="app.user-area.user-area-inner.control-button.settings-click"]';
const TREE = '[role="tree"][data-flx="app.settings-modal-layout.settings-modal-sidebar-nav.sidebar-nav-list.sidebar-nav-key-down"]';
const DIALOG = '[role="dialog"][aria-modal="true"]:has([data-flx="app.settings-modal-layout.settings-modal-container.container"] ' + TREE + ')';
const SEARCH = '[data-flx="app.settings-search.input.query-change.text"]';
const HEADING = '[data-flx="app.settings-modal-header.title"]';
const CLOSE = DIALOG + ' button[data-flx="app.settings-modal-header.button.close"]';
const ITEM_LABEL = '[data-flx="app.settings-modal-layout.settings-modal-sidebar-item.sidebar-item-label"]';
const CLICK_OBSERVATION = '__rustyParityTrustedSettingsClick';
const APPLICATIONS = '/oauth2/applications/@me';
const CONNECTIONS = '/users/@me/connections';

const PANES = {
  account: {test: 'CFG-030.pointer', tab: 'account_security', title: 'Account', content: ['#account', '#security', '#danger_zone']},
  privacy: {test: 'CFG-075.pointer', tab: 'privacy_safety', title: 'Privacy', content: ['#profile-privacy', '#sensitive-content']},
  appearance: {test: 'CFG-155.pointer', tab: 'appearance', title: 'Appearance', content: ['#theme', '#messages', '#interface']},
  accessibility: {test: 'CFG-465.pointer', tab: 'accessibility', title: 'Accessibility', content: ['#visual', '#screen-reader', '#tts', '#keyboard', '#animation', '#motion']},
  chat: {test: 'CFG-395.pointer', tab: 'chat_settings', title: 'Chat', content: ['#display', '#input']},
  themes: {test: 'CFG-190.pointer', tab: 'themes', title: 'Themes', content: ['#base-theme', '#your-themes']},
  notifications: {test: 'CFG-255.pointer', tab: 'notifications', title: 'Notifications', content: ['#notifications', '#mention-preference', '#sounds', '#text-to-speech']},
  voice: {test: 'CFG-410.pointer', tab: 'voice_video', title: 'Voice & video', content: ['#audio', '#video', '#in-call-behavior']},
  language: {test: 'CFG-500.pointer', tab: 'language', title: 'Language', content: ['#language-settings', '#regional-format', '#time-format', '#date-format']},
  keybinds: {test: 'CFG-530.pointer', tab: 'keybinds', title: 'Keybinds', content: ['[data-flx="user.keybinds-tab.container"]', '[data-flx="user.keybinds-tab.input.set-search-query"]']},
  advanced: {test: 'CFG-580.pointer', tab: 'advanced_settings', title: 'Advanced', content: ['[data-flx="user.advanced-settings-tab.section-title--2"]', '[data-flx="user.advanced-settings-tab.item-list"]']},
  connections: {test: 'CFG-145.pointer', tab: 'linked_accounts', title: 'Connections', content: ['#connections'], list: CONNECTIONS},
  applications: {test: 'CFG-700.pointer', tab: 'applications', title: 'Applications', content: ['#applications-list'], list: APPLICATIONS},
};

function relevantSettingsMutation(origin, request) {
  if (relevantMutation(origin, request)) return true;
  const url = urlOf(request.url);
  if (url?.origin !== origin || !/^\/api(?:\/v1)?\//.test(url.pathname) ||
    !['POST', 'PUT', 'PATCH', 'DELETE'].includes(request.method)) return false;
  const route = url.pathname.replace(/^\/api(?:\/v1)?(?=\/)/, '');
  // The preview endpoint reads badge data and cannot update any account preference.
  return route !== '/users/@me/profile-badges/preview' &&
    /^\/(?:users\/@me|oauth2|auth|applications)(?:\/|$)/.test(route);
}

const TAB = 'button[role="treeitem"][aria-level="1"][data-settings-tab="true"]';

function clickedTab(tab) { return DIALOG + ' ' + TREE + ' ' + TAB + '#settings-tab-' + tab; }

function dialogPresent(page) {
  return select(page, DIALOG, 'return getComputedStyle(e).visibility==="visible";');
}

function originalMessage(page, message) {
  return select(page, '[data-message-id="' + message + '"]',
    'return Boolean(e.innerText.trim()) && getComputedStyle(e).visibility==="visible";');
}

async function pointer(page, selector, deadline, description) {
  const key = JSON.stringify(CLICK_OBSERVATION);
  const source = JSON.stringify(selector);
  let obstruction = 'not rendered';
  await page.send('Input.dispatchMouseEvent', {type: 'mouseMoved', x: 0, y: 0});
  const point = await eventually(deadline, async () => {
    const result = await evaluate(page, '(() => { const controls=[...document.querySelectorAll(' + source +
      ')].filter(e=>!e.disabled && getComputedStyle(e).visibility==="visible" && e.getClientRects().length);' +
      'let obstruction="not rendered"; for(const e of controls){' +
      'if(e.closest(\'[inert],[aria-hidden="true"]\')){obstruction="inactive modal";continue;}' +
      'e.scrollIntoView({block:"nearest",inline:"nearest",behavior:"instant"});const r=e.getBoundingClientRect();' +
      'const l=Math.max(0,r.left),t=Math.max(0,r.top),w=Math.min(innerWidth,r.right)-l,h=Math.min(innerHeight,r.bottom)-t;' +
      'if(w<2||h<2){obstruction="outside viewport";continue;}' +
      'for(const [fx,fy] of [[.5,.5],[.25,.5],[.75,.5],[.5,.25],[.5,.75]]){' +
      'const x=l+w*fx,y=t+h*fy,hit=document.elementFromPoint(x,y);' +
      'if(e.contains(hit)){delete window[' + key + '];e.addEventListener("click",event=>{' +
      'window[' + key + ']=event.isTrusted&&event.button===0;},{capture:true,once:true});return {point:{x,y}};}' +
      'obstruction=hit?.closest(\'[role="tooltip"]\')?"covered by a tooltip":' +
      'hit?.closest(\'[role="dialog"],[role="alertdialog"]\')!==e.closest(\'[role="dialog"],[role="alertdialog"]\')?' +
      '"covered by another layer":"covered within its pane";' +
      '}}return {obstruction};})()');
    if (result?.obstruction) obstruction = result.obstruction;
    return result?.point;
  }, 'the pinned ' + description + ' control was not reachable').catch((error) => {
    if (!(error instanceof CheckFailure) || !error.message.endsWith('control was not reachable')) throw error;
    throw new CheckFailure('could not click the pinned ' + description + ' control (' + obstruction + ')');
  });
  await page.send('Input.dispatchMouseEvent', {type: 'mouseMoved', ...point});
  for (const type of ['mousePressed', 'mouseReleased']) {
    await page.send('Input.dispatchMouseEvent', {type, ...point, button: 'left', clickCount: 1});
  }
  check(await evaluate(page, 'window[' + key + ']===true'), 'no trusted stock ' + description + ' click was delivered');
}

function normalizedFocus(page, current = '') {
  return evaluate(page, '(() => { const e=document.activeElement;' +
    'if (e===document.body) return "body";' +
    'if (e?.matches(' + JSON.stringify(GEAR) + ')) return "settings-gear";' +
    'if (e?.matches(' + JSON.stringify(SEARCH) + ')) return "settings-search";' +
    'if (e?.matches(' + JSON.stringify(CLOSE) + ')) return "close";' +
    'if (e?.id===' + JSON.stringify('settings-tab-' + current) + ') return "selected-treeitem";' +
    'if (e?.id===' + JSON.stringify('settings-tabpanel-' + current) + ') return "selected-region";' +
    'if (e?.closest(' + JSON.stringify(TREE) + ')) return "other-treeitem";' +
    'if (e?.closest(' + JSON.stringify(DIALOG) + ')) return "elsewhere-in-settings";' +
    'if (e?.matches(\'[contenteditable="true"][data-lexical-editor="true"]\')) return "composer";' +
    'return "outside-settings"; })()');
}

function currentTab(page) {
  return select(page, DIALOG + ' ' + TREE + ' ' + TAB + '[aria-selected="true"]',
    'return /^settings-tab-[a-z_]+$/.test(e.id) ? e.id.slice("settings-tab-".length) : null;');
}

function paneState(page, pane) {
  const id = JSON.stringify('settings-tabpanel-' + pane.tab);
  return select(page, clickedTab(pane.tab),
    'const p=document.getElementById(' + id + ');' +
    'const label=e.querySelector(' + JSON.stringify(ITEM_LABEL) + ')?.textContent.trim();' +
    'if (!p?.getClientRects().length || label!==' + JSON.stringify(pane.title) +
    ' || p.querySelector(' + JSON.stringify(HEADING) + ')?.textContent.trim()!==label) return null;' +
    'const content=' + JSON.stringify(pane.content) + ';' +
    'const streamerHidden=' + (pane.list === CONNECTIONS ?
      'Boolean(p.querySelector(\'[data-flx="streamer-mode.gate.screen"]\'))' : 'false') + ';' +
    'if (!streamerHidden && !content.every(selector=>p.querySelector(selector)?.getClientRects().length)) return null;' +
    'const contentText=p.innerText;' +
    'return {selected:e.getAttribute("aria-selected")==="true", label,' +
    'role:e.getAttribute("role"), grouped:Boolean(e.closest(' + JSON.stringify(TREE) + ')),' +
    'region:p.getAttribute("role")==="region", linked:e.getAttribute("aria-controls")===p.id && p.getAttribute("aria-labelledby")===e.id,' +
    'expanded:e.getAttribute("aria-expanded"), focusable:e.tabIndex===0,' +
    'rovingStops:[...e.closest(' + JSON.stringify(TREE) + ').querySelectorAll(\'[role="treeitem"]\')]' +
    '.filter(item=>item.getClientRects().length&&item.tabIndex===0).length,' +
    'connectionsMode:' + (pane.list === CONNECTIONS ? '(streamerHidden ? "streamer-hidden" : ' +
      'p.querySelector(\'button[aria-label="Add domain connection"]\') ? ' +
      '(p.querySelector(\'[data-flx="user.linked-accounts-tab.platform-icon-button.add-connection"]\') ? ' +
      '"providers-available" : "domain-only") : "unknown")' : 'null') + ',' +
    'domainOnlyEmptyCopy:' + (pane.list === CONNECTIONS ? 'contentText.includes("Verify domain ownership to display it on your profile.")' : 'null') + ',' +
    'listState:' + (pane.list ? '(streamerHidden ? "suppressed" : contentText.includes("Unable to load applications") ? "error" : ' +
    '/No (?:connections|applications) yet/.test(contentText) ? "empty" : "populated")' : 'null') + '};');
}

function observeListReads(page, origin) {
  const listRoutes = new Set(['/api/v1' + APPLICATIONS, '/api/v1' + CONNECTIONS, '/api' + APPLICATIONS, '/api' + CONNECTIONS]);
  const reads = new Map();
  const extraAuth = new Set();
  function hasAuthorization(headers) {
    return Object.keys(headers ?? {}).some((name) => name.toLowerCase() === 'authorization');
  }
  page.on('Network.requestWillBeSent', ({request, requestId}) => {
    const url = urlOf(request.url);
    if (url?.origin === origin && request.method === 'GET' && listRoutes.has(url.pathname)) {
      reads.set(requestId, {route: url.pathname.replace(/^\/api(?:\/v1)?(?=\/)/, ''), auth: hasAuthorization(request.headers)});
    }
  });
  page.on('Network.requestWillBeSentExtraInfo', ({requestId, headers}) => {
    if (extraAuth.size < 512 && hasAuthorization(headers)) extraAuth.add(requestId);
  });
  page.on('Network.responseReceived', ({requestId, response}) => {
    const read = reads.get(requestId);
    if (read) read.status = response.status;
  });
  return (route) => {
    const completed = [...reads].filter(([, entry]) => entry.route === route && Number.isInteger(entry.status));
    if (!completed.length) return null;
    return {
      statuses: [...new Set(completed.map(([, entry]) => entry.status))].sort((a, b) => a - b),
      authenticated: completed.every(([id, entry]) => entry.auth || extraAuth.has(id)),
      missing: false,
    };
  };
}

async function openPane(actor, pane, readList, deadline) {
  const {page} = actor;
  if (await currentTab(page) === pane.tab) {
    const alternate = pane.tab === 'privacy_safety' ? 'account_security' : 'privacy_safety';
    await pointer(page, clickedTab(alternate), deadline, 'alternate settings pane');
    await eventually(deadline, async () => await currentTab(page) === alternate, 'could not select a different initial settings pane');
  }
  const previousTab = await currentTab(page);
  check(previousTab && previousTab !== pane.tab, 'the intended pane was already selected before its click');
  await pointer(page, clickedTab(pane.tab), deadline, pane.title);
  const state = await eventually(deadline, async () => {
    const selected = await paneState(page, pane);
    return selected?.selected && selected.role === 'treeitem' && selected.grouped && selected.region && selected.linked &&
      selected.focusable && selected.rovingStops === 1 ? selected : null;
  }, 'the ' + pane.title + ' treeitem did not select its labelled pane and content');
  let listRead = null;
  if (pane.list && state.connectionsMode !== 'streamer-hidden') {
    try {
      listRead = await eventually(Math.min(deadline, Date.now() + 2500), () => {
        const result = readList(pane.list);
        return result?.authenticated ? result : null;
      }, 'the authenticated ' + pane.title + ' list request did not complete');
    } catch (error) {
      if (!(error instanceof CheckFailure)) throw error;
      listRead = readList(pane.list) ?? {statuses: [], authenticated: false, missing: true};
    }
  }
  return {trustedPointer: true, previousTab, ...state, content: state.connectionsMode === 'streamer-hidden' ? [] : pane.content,
    focus: await normalizedFocus(page, pane.tab), listRead};
}

async function runJourney(config, run) {
  const {fixture, panes} = config;
  const watch = {route: () => false, events: []};
  await withProfiles({...config, account: fixture.account, guild: fixture.guild, watch, profilePrefix: 'rusty-settings-panes-chrome-'},
    ['actor'], async ([actor], deadline) => {
      const {page} = actor;
      run.browserProduct = actor.browserProduct;
      const ready = actor.sockets.find((socket) => socket.ready?.user?.id === actor.userId)?.ready;
      check(ready?.read_states?.some((state) => state.id === fixture.channel && state.last_message_id === fixture.message &&
        state.mention_count === 0), 'the stock READY did not confirm the already-read synthetic background chat');
      const start = '/channels/' + fixture.guild + '/' + fixture.channel;
      const startUrl = config.target.origin + start;
      await page.send('Page.bringToFront');
      const navigation = await page.send('Page.navigate', {url: startUrl});
      check(!navigation.errorText, 'the synthetic starting chat could not load');
      await eventually(deadline, async () => await evaluate(page, 'location.href===' + JSON.stringify(startUrl)) &&
        await originalMessage(page, fixture.message) && await select(page, GEAR, 'return true;'), 'starting chat or User settings gear did not render');
      await delay(400);
      const readList = observeListReads(page, config.target.origin);
      let routeChanges = 0;
      const writes = new Map();
      page.on('Network.requestWillBeSent', ({request, requestId}) => {
        if (relevantSettingsMutation(config.target.origin, request)) writes.set(requestId, describeWrite(request));
      });
      page.on('Network.responseReceived', ({requestId, response}) => {
        const write = writes.get(requestId);
        if (write) write.status = response.status;
      });
      page.on('Page.navigatedWithinDocument', ({frameId, url}) => { if (frameId === navigation.frameId && url !== startUrl) routeChanges += 1; });
      page.on('Page.frameNavigated', ({frame}) => { if (!frame.parentId && frame.url !== startUrl) routeChanges += 1; });
      async function noSideEffects() {
        return routeChanges === 0 && [...writes.values()].every(isPreferenceSync) &&
          await evaluate(page, 'location.href===' + JSON.stringify(startUrl));
      }
      async function openSettings() {
        const gearLabel = await select(page, GEAR, 'return e.getAttribute("aria-label");');
        check(['User settings', 'User settings, privacy review needed'].includes(gearLabel) && !await dialogPresent(page),
          'the untouched background chat did not expose the pinned User settings button');
        await pointer(page, GEAR, deadline, 'User settings gear');
        const dialogLabel = await eventually(deadline, () => select(page, DIALOG,
          'const labels=(e.getAttribute("aria-labelledby")??"").split(/\\s+/).map(id=>document.getElementById(id)?.textContent.trim());' +
          'return labels.includes("User settings") && e.querySelector(' + JSON.stringify(TREE) + ') && e.querySelector(' +
          JSON.stringify(SEARCH) + ') ? "User settings" : null;'), 'the labelled stock settings dialog, search and settings tree did not appear');
        const initialTab = await currentTab(page);
        check(initialTab, 'stock settings has no selected initial treeitem');
        check(await noSideEffects(), 'opening User settings changed the background route or attempted a domain write');
        return {trustedPointer: true, control: gearLabel, dialog: dialogLabel, initialTab,
          focus: await normalizedFocus(page, initialTab), originalChatRetained: true, domainWrites: 0};
      }
      run.observations['CFG-001.pointer'] = await openSettings();

      // Close the clean dialog before list-fetch states or animations can obscure its header.
      const closeLabel = await eventually(deadline, () => select(page, CLOSE, 'return e.getAttribute("aria-label");'),
        'the labelled stock Close button did not appear');
      check(closeLabel === 'Close', 'the labelled stock Close button did not appear');
      await pointer(page, CLOSE, deadline, 'settings Close');
      await eventually(deadline, async () => !await dialogPresent(page) && await originalMessage(page, fixture.message),
        'closing settings did not return to the original synthetic chat');
      check(await noSideEffects(), 'closing User settings changed the background route or attempted a domain write');
      run.observations['CFG-009.pointer'] = {trustedPointer: true, control: closeLabel, modalClosed: true,
        originalChatRetained: true, originalMessageVisible: true, focus: await normalizedFocus(page), domainWrites: 0};
      await openSettings();

      for (const pane of panes) {
        try {
          const selection = await openPane(actor, pane, readList, Math.min(deadline, Date.now() + 7500));
          check(await noSideEffects(), 'selecting ' + pane.title + ' changed the background route or attempted a domain write');
          run.observations[pane.test] = {...selection, originalChatRetained: true, domainWrites: 0};
          const result = compareCase(selection, selection, true);
          if (result !== 'matched-observation') run.failures[pane.test] = result;
        } catch (error) {
          if (!(error instanceof CheckFailure)) throw error;
          run.failures[pane.test] = error.message;
        }
      }

      await delay(400);
      check(await noSideEffects(), 'the read-only settings journey changed the background route or attempted a domain write');
      run.preferenceSync = [...writes.values()];
      check(run.preferenceSync.every(({status}) => status === 200), 'a stock background preference write failed: ' + JSON.stringify(run.preferenceSync));
      run.backgroundGuardPassed = true;
    });
}

async function options(argv = process.argv.slice(2)) {
  const {values: args} = parseArgs({args: argv, options: {
    reference: {type: 'string'}, 'reference-fixture': {type: 'string'}, candidate: {type: 'string'},
    'candidate-fixture': {type: 'string'}, report: {type: 'string'}, panes: {type: 'string'},
    timeout: {type: 'string', default: '135000'}, browser: {type: 'string'}, help: {type: 'boolean'},
  }});
  if (args.help) {
    console.log('Usage: node stock_settings_panes_check.cjs --reference <loopback-url> --reference-fixture <private.json> ' +
      '--candidate <loopback-url> --candidate-fixture <private.json> --report <new.json> [--panes account,privacy] ' +
      '[--timeout 135000] [--browser <chrome>]');
    console.log('Use disposable-stock-chat-shell fixtures with one already-read ordinary guild message. Panes: ' + Object.keys(PANES).join(','));
    return null;
  }
  check(args.report, 'provide a new report path');
  const keys = args.panes === undefined ? Object.keys(PANES) : args.panes.split(',');
  check(keys.length > 0 && new Set(keys).size === keys.length && keys.every((name) => Object.hasOwn(PANES, name)),
    'choose distinct pinned settings pane names from --help');
  const panes = keys.map((key) => PANES[key]);
  const budget = Number(args.timeout);
  check(Number.isSafeInteger(budget) && budget >= 10000 && budget <= 180000, 'timeout must be 10000 through 180000 ms');
  const executable = args.browser ?? (process.platform === 'win32'
    ? 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe' : '/usr/bin/google-chrome');
  const reference = testOrigin(args.reference);
  const candidate = testOrigin(args.candidate);
  check(reference.origin !== candidate.origin, 'use independent reference and candidate origins');
  const targets = [];
  for (const [name, target] of [['reference', reference], ['candidate', candidate]]) {
    check(args[name + '-fixture'], 'provide a separate private chat-shell fixture for each deployment');
    targets.push({name, target, fixture: await readFixture(args[name + '-fixture']), budget, executable, panes});
  }
  return {targets, report: args.report, cases: ['CFG-001.pointer', ...panes.map(({test}) => test), 'CFG-009.pointer']};
}

async function runOne(config) {
  const run = {target: config.name, stockRendererVersion: null, browserProduct: null, status: 'blocked',
    backgroundGuardPassed: false, failures: {}, observations: {}};
  try {
    run.stockRendererVersion = await stockVersion(config.target);
    check(run.stockRendererVersion === PINNED_WEB_VERSION, 'serve the pinned stock web renderer build ' + PINNED_WEB_VERSION);
    await runJourney(config, run);
    run.status = Object.keys(run.failures).length ? 'partial' : 'passed';
  } catch (error) {
    run.reason = error instanceof CheckFailure ? error.message : 'local stock browser journey failed';
  }
  return run;
}

function compareCase(reference, candidate, comparable) {
  if (!comparable || !reference || !candidate) return 'blocked';
  if (!isDeepStrictEqual(reference, candidate)) return 'different';
  if (reference.connectionsMode === 'streamer-hidden' || reference.listRead?.missing ||
    (reference.listRead && !reference.listRead.authenticated)) return 'scoped-list-unverified';
  if (reference.listState === 'error' || reference.listRead?.statuses.some((status) => status < 200 || status >= 300)) {
    return 'shared-list-error';
  }
  if (reference.connectionsMode === 'unknown' ||
    (reference.connectionsMode === 'domain-only' && reference.listState === 'empty' && !reference.domainOnlyEmptyCopy)) {
    return 'unexpected-connections-presentation';
  }
  return 'matched-observation';
}

async function main() {
  const config = await options();
  if (!config) return;
  const output = await fs.open(config.report, 'wx', 0o600).catch(() => {
    throw new CheckFailure('could not create the new settings report file');
  });
  try {
    const runs = [];
    for (const target of config.targets) runs.push(await runOne(target));
    const [reference, candidate] = runs;
    const comparable = runs.every((run) => run.backgroundGuardPassed) &&
      reference.stockRendererVersion === candidate.stockRendererVersion && reference.browserProduct === candidate.browserProduct;
    const cases = Object.fromEntries(config.cases.map((id) =>
      [id, compareCase(reference.observations[id], candidate.observations[id], comparable)]));
    const matched = Object.values(cases).every((state) => state === 'matched-observation');
    await output.writeFile(JSON.stringify({host: {platform: process.platform, architecture: process.arch}, runs, cases, matched}, null, 2) + '\n');
    evidence('settings-panes-comparison', {matched, cases, targets: runs.map(({target, status, reason}) => ({target, status, reason}))});
    if (!matched) process.exitCode = 1;
  } finally {
    await output.close();
  }
}

module.exports = {compareCase, options, relevantSettingsMutation};

if (require.main === module) {
  main().catch((error) => {
    evidence('settings-panes-blocked', {reason: error instanceof CheckFailure ? error.message : 'local stock browser journey failed'});
    process.exitCode = 1;
  });
}
