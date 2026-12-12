// SPDX-License-Identifier: AGPL-3.0-or-later
'use strict';

const fs = require('node:fs/promises');
const http = require('node:http');
const {isDeepStrictEqual, parseArgs} = require('node:util');
const {setTimeout: delay} = require('node:timers/promises');
const {CheckFailure, check, evidence, urlOf, snowflake, eventually, evaluate, signIn, withProfiles} =
  require('./stock_read_state_check.cjs');

const HOME = '/channels/@me';
const DIRECTORY = '/users/@me/channels';
const RECOVERY_KIT = '/users/@me/recovery-kit';
const PRELOAD = '/users/@me/preload-messages';
const SELECTOR = {
  row: '[data-flx="channel.direct-message.dm-list-item.dm-item-selected.navigate-to"]',
  name: '[data-flx="channel.direct-message.dm-list-item.dm-item-name-text--2"]',
  unread: '[data-flx="channel.direct-message.dm-list-item.dm-item-unread-indicator--2"]',
  close: '[data-flx="channel.direct-message.dm-list-item.dm-item-close-button.remove-channel"]',
  friends: '[data-flx="channel.direct-message.dm-list.clickable-item.clickable-item.button"]',
  friendsLabel: '[data-flx="channel.direct-message.dm-list.clickable-item-text"]',
  all: '#dm-friends-tab-all',
  friendRow: '[data-flx="channel.friends.friend-list-item.friend-list-item.open-profile"]',
  friendName: '[data-flx="channel.friends.friend-list-item.friend-name"]',
  friendAction: 'button:has([data-flx="channel.friends.friend-list-item.get-friend-actions.icon-size"])',
  contextMenu: '[role="menu"][aria-label="Context menu"]',
  closeMenu: '[role="menuitem"]:has([data-flx="ui.action-menu.context-menu-icons.close-dm-icon.x-icon"])',
  dialog: '[role="dialog"]',
  dialogTitle: 'h3[data-flx="app.modal.header.h3"]',
  dialogDescription: '[data-flx="app.confirm-modal.modal-description"]',
  confirm: '[data-flx="app.confirm-modal.button.primary-click"]',
  dismiss: 'button[data-flx="app.confirm-modal.button.secondary-click"]',
  composer: '[contenteditable="true"][data-lexical-editor="true"]',
};
const NARROW = {
  list: 'nav[data-flx="channel.direct-message.dm-layout.dm-list-column"][aria-label="Direct messages"]',
  title: 'h1[data-flx="channel.direct-message.dm-list.mobile-header-title"]',
  row: '[data-flx="channel.direct-message.dm-list-item.dm-item-mobile-selected.navigate-to"]',
  name: '[data-flx="channel.direct-message.dm-list-item.dm-item-name-text"]',
  chat: 'main[data-flx="channel.direct-message.dm-layout.content-inner--chat"]',
  back: 'button[data-flx="channel.channel-header.back-button.back-click"][aria-label="Back"]',
};
const DM_SHEET = {
  root: '[data-flx="ui.sheet.sheet.overlay-root"][role="dialog"][aria-label="Bottom sheet"][aria-modal="true"]',
  container: '[data-flx="ui.sheet.sheet.container"][role="group"]',
  handle: '[data-flx="ui.sheet.sheet.handle.handle"]',
  actions: '[data-flx="ui.menu-bottom-sheet.menu-bottom-sheet.group-stack--2"]',
  actionLabel: '[data-flx$=".label"],[data-flx$=".label--2"]',
  backdrop: '[data-flx="ui.sheet.sheet.backdrop"]',
};
const KEY = {
  Enter: {key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13},
  Space: {key: ' ', code: 'Space', windowsVirtualKeyCode: 32},
  Escape: {key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27},
};

function validAccount(account) {
  const label = /^[\p{L}\p{N}_. -]{1,64}$/u;
  return /^[A-Za-z0-9_.-]{1,32}$/.test(account?.login ?? '') &&
    typeof account.password === 'string' && account.password.length > 0 && account.password.length <= 1024 &&
    (account.username === undefined || /^[A-Za-z0-9_.-]{1,32}$/.test(account.username)) &&
    (account.name === undefined || label.test(account.name)) &&
    (account.tagged === undefined || typeof account.tagged === 'boolean');
}

async function readFixture(file) {
  let data;
  try {
    const meta = await fs.lstat(file);
    check(meta.isFile() && meta.size <= 4096 && (process.platform === 'win32' || (meta.mode & 0o077) === 0),
      'fixture file must be private');
    data = JSON.parse((await fs.readFile(file, 'utf8')).replace(/^\uFEFF/, ''));
  } catch {
    throw new CheckFailure('cannot read the private disposable account fixture');
  }
  check(data?.scope === 'disposable-stock-dm' && validAccount(data.actor) && validAccount(data.peer) &&
    data.actor.login.toLowerCase() !== data.peer.login.toLowerCase() && snowflake(data.channel) &&
    snowflake(data.message) && (data.actorUnread === undefined || typeof data.actorUnread === 'boolean'),
  'use a disposable fixture with two distinct friends and one existing direct message');
  return data;
}

async function options() {
  const {values: args} = parseArgs({options: {
    reference: {type: 'string'}, 'reference-fixture': {type: 'string'},
    candidate: {type: 'string'}, 'candidate-fixture': {type: 'string'},
    report: {type: 'string'}, 'close-control': {type: 'string', default: 'sidebar'},
    phase: {type: 'string', default: 'lifecycle'},
    timeout: {type: 'string', default: '150000'}, browser: {type: 'string'}, help: {type: 'boolean'},
  }});
  if (args.help) {
    console.log('Usage: node stock_open_chat_check.cjs --reference <loopback-url> --reference-fixture <private.json> ' +
      '--candidate <loopback-url> --candidate-fixture <private.json> --report <new.json> ' +
      '[--phase open|lifecycle|sidebar-lifecycle|context-close|context-cancel|reopen|direct|narrow-touch|narrow-long-press|narrow-confirm-close] [--close-control sidebar|context] [--timeout 150000] [--browser <chrome>]');
    console.log('A single target plus its fixture records standalone evidence. Lifecycle mode closes and reopens a synthetic DM.');
    return null;
  }
  check(args.report && ['sidebar', 'context'].includes(args['close-control']), 'provide a new report path and a valid close control');
  check(['open', 'lifecycle', 'sidebar-lifecycle', 'context-close', 'context-cancel', 'reopen', 'direct',
    'narrow-touch', 'narrow-long-press', 'narrow-confirm-close'].includes(args.phase),
    'choose a supported chat phase');
  check(args.phase !== 'sidebar-lifecycle' || args['close-control'] === 'sidebar',
    'sidebar-lifecycle requires the real sidebar X');
  check(!['context-close', 'context-cancel'].includes(args.phase) || args['close-control'] === 'context',
    'context-close and context-cancel require the real right-click menu');
  check(args.phase !== 'narrow-confirm-close' || args['close-control'] === 'context',
    'narrow-confirm-close requires the real touch action sheet');
  const budget = Number(args.timeout);
  check(Number.isSafeInteger(budget) && budget >= 10000 && budget <= 180000, 'timeout must be 10000 through 180000 ms');
  const executable = args.browser ?? (process.platform === 'win32'
    ? 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe' : '/usr/bin/google-chrome');
  const targets = [];
  for (const name of ['reference', 'candidate']) {
    const fixture = args[name + '-fixture'];
    if (!args[name] && !fixture) continue;
    const target = urlOf(args[name]);
    check(fixture && target?.protocol === 'http:' && target.hostname === '127.0.0.1' &&
      Number(target.port) >= 18300 && Number(target.port) <= 18399 && target.pathname === '/' &&
      !target.username && !target.password && !target.search && !target.hash, 'use numeric loopback origins and one private fixture per target');
    targets.push({name, target, fixture: await readFixture(fixture), budget, executable, closeControl: args['close-control'], phase: args.phase});
  }
  check(targets.length > 0 && (targets.length < 2 || targets[0].target.origin !== targets[1].target.origin),
    'use at least one target, with independent loopback origins for a comparison');
  return {targets, report: args.report};
}

async function stockVersion(target) {
  try {
    const raw = await new Promise((resolve, reject) => {
      const request = http.get({hostname: '127.0.0.1', port: target.port, path: '/version.json', agent: false, timeout: 3000},
        async (response) => {
          try {
            check(response.statusCode === 200, 'target did not serve a stock renderer version');
            const segments = [];
            let length = 0;
            for await (const chunk of response) {
              length += chunk.length;
              check(length <= 2048, 'target returned an oversized renderer version');
              segments.push(chunk);
            }
            resolve(Buffer.concat(segments).toString('utf8'));
          } catch (error) {
            response.destroy();
            reject(error);
          }
        });
      request.on('timeout', () => request.destroy(new CheckFailure('loopback renderer version request timed out')));
      request.on('error', reject);
    });
    const {version} = JSON.parse(raw);
    check(typeof version === 'string' && /^\d{4}\.\d{3,4}\.\d{1,6}$/.test(version), 'target returned an invalid renderer version');
    return version;
  } catch (error) {
    if (error instanceof CheckFailure) throw error;
    throw new CheckFailure('could not read the loopback stock renderer version');
  }
}

function watch(fixture, closeControl, narrow = false) {
  const {channel, message} = fixture;
  const history = '/channels/' + channel + '/messages';
  const close = '/channels/' + channel;
  const comparisonPath = narrow ? '/channels/' + fixture.comparison.channel : null;
  return {
    captureRequestStarts: closeControl === 'context' || narrow,
    route: (route) => [history, close, DIRECTORY, RECOVERY_KIT, '/read-states/ack'].includes(route) || route.startsWith(history + '/') ||
      (narrow && (route === PRELOAD || route === comparisonPath || route.startsWith(comparisonPath + '/messages'))),
    events: narrow ? ['CHANNEL_CREATE', 'CHANNEL_DELETE', 'MESSAGE_ACK', 'MESSAGE_CREATE', 'MESSAGE_UPDATE', 'MESSAGE_DELETE'] :
      ['CHANNEL_CREATE', 'CHANNEL_DELETE', 'MESSAGE_ACK'],
    project: (direction, route, value) => {
      if (direction === 'request') {
        if (route === DIRECTORY) return {recipient: value?.recipient_id};
        if (route === PRELOAD) return {bothRequested: value?.channels?.length === 2 &&
          value.channels.includes(channel) && value.channels.includes(fixture.comparison.channel)};
        if (route === '/read-states/ack') {
          return {matching: Array.isArray(value?.read_states) && value.read_states.some((row) =>
            row?.channel_id === channel && row.message_id === message && !row.manual)};
        }
        return null;
      }
      if (route === history && Array.isArray(value)) {
        return {matchedMessage: value.some((row) => row?.id === message && row.channel_id === channel)};
      }
      if (route === RECOVERY_KIT) return {hasKit: value?.has_recovery_kit};
      if (route === PRELOAD) {
        const contains = (id, marker) => value?.[id]?.id === marker && value[id].channel_id === id;
        return {bothSaved: contains(channel, message) && contains(fixture.comparison.channel, fixture.comparison.message)};
      }
      if (route === DIRECTORY && value?.id === channel) {
        return {sameChannel: true, dm: value.type === 1,
          recipients: Array.isArray(value.recipients) ? value.recipients.map((user) => user?.id) : null};
      }
      return null;
    },
  };
}

const locator = (selector, labelSelector, label, child = null) => ({selector, labelSelector, label, child});

function locate(page, target, operation) {
  return evaluate(page, '(() => { const {selector, labelSelector, label, child} = ' + JSON.stringify(target) + ';' +
    'const matches = [...document.querySelectorAll(selector)].filter(e => e.getClientRects().length && ' +
    '(!labelSelector || e.querySelector(labelSelector)?.textContent.trim() === label));' +
    'if (matches.length !== 1) return false; const e = child ? matches[0].querySelector(child) : matches[0];' +
    'if (!e?.getClientRects().length || e.disabled) return false; ' + operation + ' })()');
}

async function point(page, target, deadline, failure, button = 'left') {
  await page.send('Page.bringToFront');
  const coords = await eventually(deadline, () => locate(page, target,
    'e.scrollIntoView({block:"nearest"}); const rect = e.getBoundingClientRect();' +
    'const x=rect.x+rect.width/2, y=rect.y+rect.height/2;' +
    'return e.contains(document.elementFromPoint(x,y)) ? {x,y} : false;'), failure);
  await page.send('Input.dispatchMouseEvent', {type: 'mouseMoved', ...coords});
  for (const type of ['mousePressed', 'mouseReleased']) {
    await page.send('Input.dispatchMouseEvent', {type, button, clickCount: 1, ...coords});
  }
}

async function touchPoint(page, target, deadline, failure, heightFraction = 0.5) {
  await page.send('Page.bringToFront');
  const position = await eventually(deadline, () => locate(page, target, `
    const box = e.getBoundingClientRect();
    const x = Math.round(box.x + box.width / 2), y = Math.round(box.y + box.height * ${heightFraction});
    if (e.closest('[inert]') || !e.contains(document.elementFromPoint(x, y))) return false;
    const received = {};
    window.__stockDmTouch = received;
    for (const kind of ['touchstart', 'touchend', 'click']) {
      e.addEventListener(kind, (event) => {
        received[kind] = event.isTrusted && e.contains(event.target) &&
          (kind === 'click' ? event.pointerType === 'touch' : event.changedTouches.length === 1);
      }, {capture: true, passive: true, once: true});
    }
    return {x,y};`), failure);
  await page.send('Input.dispatchTouchEvent', {type: 'touchStart', touchPoints: [position]});
  await page.send('Input.dispatchTouchEvent', {type: 'touchEnd', touchPoints: []});
  const touch = await eventually(deadline, async () => {
    const result = await readOnlyDom(page, 'window.__stockDmTouch');
    return result && Object.hasOwn(result, 'click') && result;
  }, failure);
  check(touch.touchstart && touch.touchend && touch.click, 'the visible stock control did not receive a trusted single-finger tap');
  return touch;
}

async function holdNarrowPeer(page, target, deadline) {
  const holdMs = 700;
  const releaseMovementPx = 24;
  const position = await eventually(deadline, () => locate(page, target, `
    const box = e.getBoundingClientRect();
    const x = Math.round(box.x + box.width / 2), y = Math.round(box.y + box.height / 2);
    if (e.closest('[inert]') || !e.contains(document.elementFromPoint(x, y))) return false;
    const observed = {};
    window.__stockDmHold = observed;
    let identifier;
    e.addEventListener('pointerdown', (event) => {
      observed.touchPointer = event.isTrusted && event.isPrimary && event.pointerType === 'touch' && e.contains(event.target);
    }, {capture: true, passive: true, once: true});
    e.addEventListener('touchstart', (event) => {
      identifier = event.changedTouches[0]?.identifier;
      observed.start = event.timeStamp;
      observed.trustedStart = event.isTrusted && e.contains(event.target) && event.changedTouches.length === 1;
    }, {capture: true, passive: true, once: true});
    document.addEventListener('touchend', (event) => {
      observed.end = event.timeStamp;
      observed.trustedRelease = event.isTrusted && event.changedTouches.length === 1 &&
        event.changedTouches[0].identifier === identifier;
    }, {capture: true, passive: true, once: true});
    document.addEventListener('click', (event) => {
      observed.releaseClick = event.isTrusted;
      observed.backdropClick = event.target instanceof Element && event.target.matches(${JSON.stringify(DM_SHEET.backdrop)});
    }, {capture: true, passive: true, once: true});
    return {x,y};`), 'the unselected narrow peer name could not receive a real stationary touch');
  await page.send('Page.bringToFront');
  await page.send('Input.dispatchTouchEvent', {type: 'touchStart', touchPoints: [position]});
  try {
    await delay(holdMs);
    await eventually(Math.min(deadline, Date.now() + 350), () => readOnlyDom(page, `(() => {
      const sheet = document.querySelector(${JSON.stringify(DM_SHEET.root + '[data-state="open"]')});
      return Boolean(window.__stockDmHold?.trustedStart && window.__stockDmHold.end === undefined &&
        sheet?.querySelector(${JSON.stringify(DM_SHEET.actions)})?.checkVisibility({checkVisibilityCSS:true}));
    })()`), 'the real narrow DM action sheet did not open with the touch still held');
    // Release off the original touch point after the stock sheet has opened.
    await page.send('Input.dispatchTouchEvent', {type: 'touchMove',
      touchPoints: [{x: position.x + releaseMovementPx, y: position.y}]});
  } finally {
    await page.send('Input.dispatchTouchEvent', {type: 'touchEnd', touchPoints: []});
  }
  const end = await eventually(Math.min(deadline, Date.now() + 1800),
    () => readOnlyDom(page, 'window.__stockDmHold?.end ? window.__stockDmHold : null'),
    'the held touch did not end normally');
  check(end.touchPointer && end.trustedStart && end.trustedRelease && end.end - end.start >= 500,
    'the sheet was not opened by a trusted touch held past the pinned threshold');
  return {input: 'touch', requestedHoldMs: holdMs, heldAtLeast500Ms: true, trustedStart: true, trustedRelease: true,
    openedWhileHeld: true, releaseMovementPx};
}

async function observedPoint(page, target, label, currentPath, deadline, failure) {
  await eventually(deadline, () => locate(page, target, `
    window.__stockChatClick = null;
    e.addEventListener('click', (event) => {
      window.__stockChatClick = {trusted: event.isTrusted && event.button === 0, nativeButton: e.tagName === 'BUTTON',
        named: e.getAttribute('aria-label') === ${JSON.stringify(label)}, focusOwned: document.activeElement === e,
        focusVisible: e.matches(':focus-visible'), tabIndex: e.tabIndex, startedOnExpectedRoute: location.pathname === ${JSON.stringify(currentPath)}};
    }, {capture: true, once: true});
    return true;`), failure);
  await point(page, target, deadline, failure);
  const observed = await eventually(deadline, () => readOnlyDom(page, 'window.__stockChatClick'), failure);
  check(observed.trusted && observed.nativeButton && observed.named && observed.focusOwned && observed.startedOnExpectedRoute,
    'the trusted click did not own focus on the named stock control at the starting route');
  return observed;
}

async function contextPoint(page, target, expectedRole, label, route, deadline, button = 'left') {
  const eventType = button === 'right' ? 'contextmenu' : 'click';
  const failure = 'the named stock ' + expectedRole + ' did not receive the expected trusted ' + eventType;
  await eventually(deadline, () => locate(page, target, `
    window.__stockContextActivation = null;
    e.addEventListener(${JSON.stringify(eventType)}, (event) => {
      const role = e.getAttribute('role') || (e.tagName === 'BUTTON' ? 'button' : null);
      const name = e.getAttribute('aria-label') || e.textContent.trim();
      window.__stockContextActivation = {trusted: event.isTrusted && event.button === ${button === 'right' ? 2 : 0},
        namedRole: role === ${JSON.stringify(expectedRole)} && name === ${JSON.stringify(label)},
        focusOwned: document.activeElement === e, focusVisible: e.matches(':focus-visible'), tabIndex: e.tabIndex,
        originalRoute: location.pathname === ${JSON.stringify(route)}};
    }, {capture: true, once: true});
    return true;`), failure);
  await point(page, target, deadline, failure, button);
  const activation = await eventually(deadline, () => readOnlyDom(page, 'window.__stockContextActivation'), failure);
  check(activation.trusted && activation.namedRole && activation.originalRoute, failure);
  return activation;
}

function menuFocus(page) {
  return readOnlyDom(page, `(() => {
    const e = document.activeElement;
    if (e === document.body) return {role:'document', name:null, inMenu:false};
    if (e?.matches(${JSON.stringify(SELECTOR.row)}) && e.getAttribute('aria-current') === 'page') {
      return {role:'link', name:'<selected fixture conversation>', inMenu:false};
    }
    const menu = e?.closest(${JSON.stringify(SELECTOR.contextMenu)});
    if (e === menu) return {role:'menu', name:'Context menu', inMenu:true};
    if (menu && e?.matches('[role="menuitem"]')) {
      const name = e.getAttribute('aria-label') || e.textContent.trim();
      const names = ['Close DM', 'Mark as Read', 'Mark as Unread', 'Mark as read', 'Mark as unread', 'Profile', 'View Profile',
        'View profile', 'Mute DM', 'Unmute DM', 'Notification Settings', 'Notification settings', 'Copy User ID'];
      return {role:'menuitem', name:names.includes(name) ? name : null, inMenu:true};
    }
    return {role:e?.getAttribute('role') ?? null, name:null, inMenu:Boolean(menu)};
  })()`);
}

async function key(page, name) {
  for (const type of ['keyDown', 'keyUp']) await page.send('Input.dispatchKeyEvent', {type, ...KEY[name]});
}

function pathname(page, path) {
  return evaluate(page, 'location.pathname === ' + JSON.stringify(path));
}

function focus(page) {
  return evaluate(page, '(() => { const e = document.activeElement; const s = ' + JSON.stringify(SELECTOR) + ';' +
    'if (e === document.body) return "body"; if (e?.matches(s.row)) return "dm-row";' +
    'if (e?.matches(s.friendAction)) return "friend-message"; if (e?.matches(s.close)) return "close-dm";' +
    'if (e?.matches(s.composer)) return "composer"; if (e?.closest("[role=menu]")) return "menu";' +
    'if (e?.matches("[role=tab]")) return "tab"; return "other"; })()');
}

// A passive observer, evaluated in the disposable stock document. Keep the
// trace to control metadata and fixture-relative route names.
function observeReopenFocus({home, destination, message, selectors, peerName}) {
  const describe = () => {
    const element = document.activeElement;
    const tag = element?.localName ?? null;
    const implicitRole = {body: 'document', button: 'button', textarea: 'textbox', input: 'textbox'};
    const role = element?.getAttribute('role') ?? implicitRole[tag] ?? (tag === 'a' && element.hasAttribute('href') ? 'link' : null);
    const labelOf = (target) => {
      const ids = target?.getAttribute('aria-labelledby')?.split(/\s+/) ?? [];
      const labels = ids.map((id) => document.getElementById(id)?.textContent?.trim()).filter(Boolean);
      return labels.join(' ') || target?.getAttribute('aria-label');
    };
    const dialog = element?.closest('[role="dialog"],[role="alertdialog"],dialog');
    const knownLabels = ['Send message', 'All', 'Online', 'Pending', 'Add friend', 'Friends', 'Messages', 'Channel messages',
      'Save a recovery kit', 'Create recovery kit', 'Not now'];
    const safeName = (name) => {
      if (!name) return null;
      if (name === peerName) return '<fixture peer>';
      if (name.includes(peerName)) return '<fixture peer and status>';
      return knownLabels.includes(name) ? name : '<other label>';
    };
    const safeControl = (value) => /^[-a-z][-.a-z0-9]{0,180}$/.test(value ?? '') ? value : null;
    return {tag, role: safeControl(role), name: safeName(labelOf(element) || (tag === 'button' ? element.textContent.trim() : '')),
      control: safeControl(element?.getAttribute('data-flx')),
      container: safeControl(element?.parentElement?.closest('[data-flx]')?.getAttribute('data-flx')),
      dialog: dialog ? {role: safeControl(dialog.getAttribute('role')) ?? 'dialog',
        name: safeName(labelOf(dialog) || dialog.querySelector(selectors.dialogTitle)?.textContent.trim())} : null,
      documentFocused: document.hasFocus()};
  };
  const route = () => location.pathname === home ? 'friends' : location.pathname === destination ? 'conversation' : 'other';
  const trace = [];
  const samples = [];
  const capture = (kind, details = {}) => {
    const point = {kind, route: route(), focus: describe(), ...details};
    if (trace.length < 32) trace.push(point);
    return point;
  };
  const initial = capture('before-click');
  let trustedClick;
  const click = (event) => {
    if (event.target instanceof Element && event.target.closest(selectors.friendAction)) {
      trustedClick = capture('click', {trusted: event.isTrusted});
    }
  };
  const focusEvent = (event) => capture(event.type);
  document.addEventListener('click', click, true);
  document.addEventListener('focusin', focusEvent, true);
  document.addEventListener('focusout', focusEvent, true);
  let navigation;
  let visibleHistory;
  let visibleAt;
  let frame;
  const sample = (now) => {
    if (!navigation && route() === 'conversation') navigation = capture('first-conversation-frame');
    if (navigation && !visibleHistory && document.querySelector(message)?.getClientRects().length) {
      visibleAt = now;
      visibleHistory = capture('first-visible-history-frame');
    }
    const offset = [250, 750, 1500][samples.length];
    if (visibleHistory && now - visibleAt >= offset) samples.push(capture('settled', {afterHistoryMs: offset}));
    if (samples.length < 3) frame = requestAnimationFrame(sample);
  };
  frame = requestAnimationFrame(sample);
  window.__stockReopenFocus = () => {
    if (samples.length < 3) return null;
    cancelAnimationFrame(frame);
    document.removeEventListener('click', click, true);
    document.removeEventListener('focusin', focusEvent, true);
    document.removeEventListener('focusout', focusEvent, true);
    delete window.__stockReopenFocus;
    return {initial, trustedClick, navigation, visibleHistory, samples, trace};
  };
  return true;
}

async function readOnlyDom(page, expression) {
  const result = await page.send('Runtime.evaluate', {expression, returnByValue: true});
  check(!result.exceptionDetails, 'the passive focus observer failed');
  return result.result?.value;
}

function rowState(page, row, includeMentions = false) {
  return locate(page, row, 'const accessibleName=e.getAttribute("aria-label") ?? ""; return {' +
    'link:e.getAttribute("role")==="link",focusable:e.tabIndex===0,current:e.getAttribute("aria-current")==="page",' +
    'selectedNameSuffix:accessibleName.split(", ").includes("selected"),unreadNameSuffix:accessibleName.split(", ").includes("unread"),' +
    (includeMentions ?
      'mentionNameCount:Number(accessibleName.split(", ").map((part) => part.match(/^([0-9]+) mentions?$/)).find(Boolean)?.[1] ?? 0),' : '') +
    'unreadIndicator:Boolean(e.querySelector(' + JSON.stringify(SELECTOR.unread) + '))};');
}

function waitResponse(state, start, route, method, status, deadline, label) {
  return eventually(deadline, () => {
    const packet = state.requests.slice(start).find((item) => item.route === route && item.method === method);
    if (!packet) return false;
    check(packet.auth && packet.status === status, label + ' returned HTTP ' + packet.status);
    return packet;
  }, label + ' did not reach the wire');
}

function waitEvent(state, start, channel, kind, deadline) {
  return eventually(deadline, () => state.events.slice(start).find((event) => event.type === kind && event.body?.id === channel),
    state.side + ' session did not receive ' + kind);
}

function absentEvent(state, start, channel) {
  return !state.events.slice(start).some((event) => ['CHANNEL_DELETE', 'CHANNEL_CREATE'].includes(event.type) && event.body?.id === channel);
}

function readyPosition(ready, fixture) {
  const rows = ready?.read_states?.filter((entry) => entry.id === fixture.channel);
  return {count: rows?.length ?? 0, matchesMarker: rows?.[0]?.last_message_id === fixture.message,
    mentionsClear: rows?.[0]?.mention_count === 0};
}

function exactPosition(row) {
  return row.count === 1 && row.matchesMarker && row.mentionsClear;
}

async function snapshotReadPosition(config, state, expectedListed, deadline) {
  const address = config.target.origin.replace(/^http:/, 'ws:') + '/gateway?v=1&encoding=json';
  const socket = new WebSocket(address);
  let timer;
  try {
    const ready = await new Promise((resolve, reject) => {
      const failed = () => reject(new CheckFailure('the loopback read-position Gateway probe did not receive fresh READY'));
      timer = setTimeout(failed, Math.max(1, Math.min(9000, deadline - Date.now())));
      socket.addEventListener('error', failed, {once: true});
      socket.addEventListener('close', failed, {once: true});
      let identified = false;
      socket.addEventListener('message', ({data}) => {
        if (typeof data !== 'string' || data.length > 384 * 1024) return failed();
        let packet;
        try { packet = JSON.parse(data); } catch { return failed(); }
        if (packet.op === 10 && !identified) {
          identified = true;
          socket.send(JSON.stringify({op: 2, d: {token: state.token, flags: 28,
            properties: {os: 'windows', browser: 'Chrome', device: 'Chrome'}}}));
        }
        if (identified && packet.op === 0 && packet.t === 'READY') resolve(packet.d);
      });
    });
    check(ready?.user?.id === state.userId && Array.isArray(ready.private_channels),
      'fresh read-position READY authenticated an unexpected account or omitted its private directory');
    const count = ready.private_channels.filter((row) => row.id === config.fixture.channel).length;
    const position = readyPosition(ready, config.fixture);
    check(count === (expectedListed ? 1 : 0) && exactPosition(position),
      'fresh caller READY changed the saved position or the expected directory entry');
    return {directoryListed: expectedListed, ...position};
  } finally {
    clearTimeout(timer);
    socket.close();
  }
}

async function waitSelected(state, fixture, row, deadline) {
  await eventually(deadline, () => pathname(state.page, HOME + '/' + fixture.channel),
    state.side + ' did not navigate to the expected conversation');
  await eventually(deadline, () => locate(state.page,
    locator('[role="article"][data-message-id="' + fixture.message + '"]'), 'return Boolean(e.innerText.trim());'),
    state.side + ' did not visibly render the saved conversation message');
  return eventually(deadline, async () => {
    const status = await rowState(state.page, row);
    return status?.current && status?.selectedNameSuffix ? status : false;
  }, state.side + ' did not expose the selected sidebar row');
}

async function openFriends(state, deadline) {
  await point(state.page, locator(SELECTOR.friends, SELECTOR.friendsLabel, 'Friends'), deadline, 'Friends sidebar control did not appear');
  await eventually(deadline, () => pathname(state.page, HOME), 'Friends sidebar control did not navigate home');
}

async function dismissRecoveryReminder(state, deadline, activate = point) {
  const title = 'Save a recovery kit';
  const dialog = locator(SELECTOR.dialog, SELECTOR.dialogTitle, title);
  const primary = {...dialog, child: SELECTOR.confirm};
  const dismiss = {...dialog, child: SELECTOR.dismiss};
  const status = await waitResponse(state, 0, RECOVERY_KIT, 'GET', 200, deadline, 'the stock recovery-kit status');
  check(status.response?.hasKit === false, 'the reopen fixture already has a recovery kit');
  await eventually(deadline, () => locate(state.page, primary,
    'return e === document.activeElement && e.textContent.trim() === "Create recovery kit";'),
  'the stock recovery reminder did not focus its named primary button');
  await eventually(deadline, () => locate(state.page, dismiss, 'return e.textContent.trim() === "Not now";'),
    'the stock recovery reminder did not expose Not now');
  await activate(state.page, dismiss, deadline, 'the stock Not now button could not be activated');
  await eventually(deadline, async () => !await locate(state.page, dialog, 'return true;'),
    'the stock recovery reminder did not close after Not now');
  check(state.requests.every((request) => request.route !== RECOVERY_KIT || request.method === 'GET'),
    'dismissing the stock recovery reminder attempted to create a recovery kit');
  return {statusHttp: status.status, dialogRole: 'dialog', dialogName: title, defaultFocus: 'Create recovery kit',
    clicked: 'Not now', closed: true};
}

async function reopenFromFriends(actor, observer, peer, config, actorRow, peerRow, deadline, record, diagnose) {
  const {fixture} = config;
  const {channel} = fixture;
  const peerName = fixture.peer.name ?? fixture.peer.username ?? fixture.peer.login;
  await eventually(deadline, () => pathname(actor.page, HOME), 'Friends did not start on the expected home route');
  await point(actor.page, locator(SELECTOR.all), deadline, 'the All Friends tab did not appear');
  const friendMessage = locator(SELECTOR.friendRow, SELECTOR.friendName, peerName, SELECTOR.friendAction);
  const action = await eventually(deadline, () => locate(actor.page, friendMessage,
    'return {button:e.tagName==="BUTTON",sendMessage:e.getAttribute("aria-label")==="Send message"};'),
  'the seeded friend row did not expose a stock Send message control');
  check(action.button && action.sendMessage, 'the stock friend action was not the named Send message button');
  const openEvents = [actor, observer, peer].map((state) => state.events.length);
  const openRequests = actor.requests.length;
  const input = {home: HOME, destination: HOME + '/' + channel, peerName, selectors: SELECTOR,
    message: '[role="article"][data-message-id="' + fixture.message + '"]'};
  check(await readOnlyDom(actor.page, '(' + observeReopenFocus + ')(' + JSON.stringify(input) + ')'),
    'could not start the passive focus observer');
  const pointerFailure = 'the actual friend Send message control could not be activated';
  const activation = config.phase === 'sidebar-lifecycle'
    ? await observedPoint(actor.page, friendMessage, 'Send message', HOME, deadline, pointerFailure)
    : await point(actor.page, friendMessage, deadline, pointerFailure);
  const reopened = await waitResponse(actor, openRequests, DIRECTORY, 'POST', 200, deadline, 'the stock friend reopen request');
  check(reopened.data?.recipient === peer.userId && reopened.response?.sameChannel && reopened.response.dm &&
    isDeepStrictEqual(reopened.response.recipients, [peer.userId]), 'the friend action reopened a different or misprojected DM');
  for (const [index, state] of [[0, actor], [1, observer]]) {
    const event = await waitEvent(state, openEvents[index], channel, 'CHANNEL_CREATE', deadline);
    check(event.body.type === 1 && Array.isArray(event.body.recipients) &&
      isDeepStrictEqual(event.body.recipients.map((person) => person?.id), [peer.userId]),
      'the reopened DM did not project the peer to the caller session');
  }
  const selected = await waitSelected(actor, fixture, actorRow, deadline);
  const history = await waitResponse(actor, openRequests, '/channels/' + channel + '/messages', 'GET', 200, deadline,
    'the stock reopened conversation history load');
  check(history.response?.matchedMessage, 'the reopened history lacked the persisted fixture message');
  await eventually(deadline, () => rowState(observer.page, actorRow), 'the caller’s other session did not regain its directory row');
  await waitSelected(peer, fixture, peerRow, deadline);
  const sampled = await eventually(deadline, () => readOnlyDom(actor.page, 'window.__stockReopenFocus?.()'),
    'the reopened conversation did not provide all focus samples');
  diagnose('friends-focus-trace', sampled.trace);
  check(sampled.trustedClick?.trusted && sampled.trustedClick.focus.name === 'Send message',
    'focus did not identify the real Send message button at the trusted click');
  check(sampled.samples.every(({focus}) => focus.documentFocused &&
    focus.name !== '<other label>' && isDeepStrictEqual(focus, sampled.samples[0].focus)),
  'the reopened conversation did not reach a stable, identified focus target');
  check(absentEvent(peer, openEvents[2], channel), 'caller reopen reached the peer Gateway');
  diagnose('unread-at-selection', {indicator: selected.unreadIndicator, accessibleSuffix: selected.unreadNameSuffix});
  if (activation) {
    check(activation.tabIndex === 0 && !selected.unreadIndicator && !selected.unreadNameSuffix,
      'the Friends control or the selected already-read DM changed its focusability or unread state');
  }
  record('friends-message-reopen', {...action, http: reopened.status, historyHttp: history.status, sameChannel: true,
    savedMessageRendered: true, callerGatewaySessions: 2, peerIntact: true,
    ...(activation ? {activation, selectedAlreadyRead: true} : {}),
    focus: {nearNavigation: sampled.navigation.focus, visibleHistory: sampled.visibleHistory.focus,
      settled: sampled.samples.map(({afterHistoryMs, focus}) => ({afterHistoryMs, focus}))}});
}

async function openDirectLink(actor, config, actorRow, deadline) {
  const {fixture, target} = config;
  await openFriends(actor, deadline);
  const start = actor.requests.length;
  const navigation = await actor.page.send('Page.navigate', {url: target.origin + HOME + '/' + fixture.channel});
  check(!navigation.errorText, 'the stock DM direct link could not load');
  await waitSelected(actor, fixture, actorRow, deadline);
  const reloaded = await waitResponse(actor, start, '/channels/' + fixture.channel + '/messages', 'GET', 200, deadline,
    'the stock direct-link history load');
  check(reloaded.response?.matchedMessage, 'the direct-link authorized history lacked the saved message');
  check(!actor.requests.slice(start).some((item) => item.method !== 'GET' && item.route !== '/read-states/ack'),
    'navigating to an authorized conversation attempted to change the directory or message');
  return {historyHttp: reloaded.status, savedMessageRendered: true, selected: true, focus: await focus(actor.page),
    noDirectoryOrMessageWrite: true};
}

async function waitCloseConfirmation(actor, peerName, deadline) {
  const dialog = locator(SELECTOR.dialog, SELECTOR.dialogTitle, 'Close DM');
  const primary = {...dialog, child: SELECTOR.confirm};
  await eventually(deadline, () => locate(actor.page, dialog, 'return e.getAttribute("aria-modal") === "true" && ' +
    'e.getAttribute("aria-labelledby") === e.querySelector(' + JSON.stringify(SELECTOR.dialogTitle) + ')?.id && ' +
    'e.querySelector(' + JSON.stringify(SELECTOR.dialogDescription) + ')?.textContent.trim() === ' +
    JSON.stringify('Close your DM with ' + peerName + '? You can reopen it anytime.') + ';'),
  'the named stock Close DM dialog did not describe the intended peer');
  await eventually(deadline, () => locate(actor.page, primary,
    'return e === document.activeElement && (e.getAttribute("aria-label") || e.textContent.trim()) === "Close DM";'),
  'the named stock Close DM confirmation did not receive default focus');
  return {dialog, primary};
}

async function openContextCloseDialog(actor, observer, fixture, actorRow, deadline, record) {
  const {channel} = fixture;
  const route = HOME + '/' + channel;
  const peerName = fixture.peer.name ?? fixture.peer.username ?? fixture.peer.login;
  const title = 'Close DM';
  const menu = locator(SELECTOR.contextMenu);
  const option = locator(SELECTOR.contextMenu, null, null, SELECTOR.closeMenu);
  const start = actor.requestStarts.length;
  const events = [actor.events.length, observer.events.length];
  const stillSelected = async () => {
    await waitSelected(actor, fixture, actorRow, deadline);
    check(await rowState(observer.page, actorRow) && absentEvent(actor, events[0], channel) &&
      absentEvent(observer, events[1], channel) && !actor.requestStarts.slice(start).some(({method, route}) =>
        method === 'DELETE' && route === '/channels/' + channel), 'the DM closed before the primary confirmation was pressed');
  };

  const rowLabel = await eventually(deadline, () => locate(actor.page, actorRow, 'return e.getAttribute("aria-label");'),
    'the selected DM link had no accessible name');
  const rightClick = await contextPoint(actor.page, actorRow, 'link', rowLabel, route, deadline, 'right');
  await eventually(deadline, () => locate(actor.page, option, 'return e.textContent.trim() === "Close DM";'),
    'the stock Context menu did not show its Close DM menuitem');
  await stillSelected();
  const before = await menuFocus(actor.page);
  check(before.role === 'document' || before.name,
    'could not identify the semantic focus target after opening the stock context menu');
  record('context-before-close', {rightClick, menuRole: 'menu', menuName: 'Context menu', optionRole: 'menuitem',
    optionName: title, focus: before, keepsRoute: true, noDeleteStarted: true});

  const menuSelection = await contextPoint(actor.page, option, 'menuitem', title, route, deadline);
  const confirmation = await waitCloseConfirmation(actor, peerName, deadline);
  await eventually(deadline, async () => !await locate(actor.page, menu, 'return true;'),
    'the context menu remained visible after selecting Close DM');
  await stillSelected();
  record('context-confirmation', {menuSelection, dialogRole: 'dialog', dialogName: title, matchedPeerDescription: true,
    defaultFocus: {role: 'button', name: title}, keepsRoute: true, noDeleteStarted: true});
  return confirmation;
}

async function reloadPeerHistory(peer, fixture, peerRow, deadline) {
  const start = peer.requests.length;
  await peer.page.send('Page.reload', {ignoreCache: true});
  const stored = await waitResponse(peer, start, '/channels/' + fixture.channel + '/messages', 'GET', 200, deadline,
    'the peer history after the close dialog action');
  check(stored.response?.matchedMessage, 'the peer reload did not return the original saved message');
  await waitSelected(peer, fixture, peerRow, deadline);
  return stored.status;
}

function narrowState(page, fixture, targetName) {
  const params = {selectors: NARROW, home: HOME, destination: HOME + '/' + fixture.channel, targetName,
    marker: '[role="article"][data-message-id="' + fixture.message + '"]', comparisonName: fixture.comparison.name};
  return readOnlyDom(page, `(({selectors, home, destination, marker, targetName, comparisonName}) => {
    const list = document.querySelector(selectors.list);
    const title = list?.querySelector(selectors.title);
    const chat = document.querySelector(selectors.chat);
    const article = chat?.querySelector(marker);
    const back = chat?.querySelector(selectors.back);
    const rows = [...(list?.querySelectorAll(selectors.row) ?? [])];
    const find = (name) => rows.find((row) => row.querySelector(selectors.name)?.textContent.trim() === name);
    const target = find(targetName), comparison = find(comparisonName);
    const hittable = (e) => {
      if (!e || e.closest('[inert]') || !e.checkVisibility({checkOpacity:true, checkVisibilityCSS:true})) return false;
      const box = e.getBoundingClientRect();
      const x0 = Math.max(0, box.left), x1 = Math.min(innerWidth, box.right);
      const y0 = Math.max(0, box.top), y1 = Math.min(innerHeight, box.bottom);
      return x1 > x0 && y1 > y0 && e.contains(document.elementFromPoint((x0+x1)/2, (y0+y1)/2));
    };
    const metadata = (row, name) => {
      if (!row) return null;
      const label = row.getAttribute('aria-label') ?? '';
      return {role: row.getAttribute('role'), tabIndex:row.tabIndex, named: label.split(', ')[0] === name,
        current: row.getAttribute('aria-current') === 'page', selectedSuffix: label.split(', ').includes('selected'),
        nameHittable: hittable(row.querySelector(selectors.name))};
    };
    const e = document.activeElement;
    const focus = e === document.body ? 'document' : target?.contains(e) ? 'target-row' :
      comparison?.contains(e) ? 'comparison-row' : back?.contains(e) ? 'back' : chat?.contains(e) ? 'chat' : 'other';
    return {route: location.pathname === home ? 'list' : location.pathname === destination ? 'target-chat' : 'other',
      listMounted: Boolean(list), listInert: Boolean(list?.closest('[inert]')), titleHittable: hittable(title),
      comparisonFirst: rows[0] === comparison, rows: rows.length, target: metadata(target, targetName),
      comparison: metadata(comparison, comparisonName), backHittable: hittable(back), articleHittable: hittable(article),
      exactHistoryText: Boolean(article?.innerText.includes('Synthetic stock open-chat history')), focus};
  })(${JSON.stringify(params)})`);
}

function dmSheetState(page) {
  return readOnlyDom(page, `(({root, container, actions}) => {
    const sheet = document.querySelector(root + '[data-state="open"]');
    const stack = sheet?.querySelector(actions);
    if (!stack?.checkVisibility({checkVisibilityCSS:true})) return null;
    const kinds = ['Mark as read', 'Pin DM', 'Favorite DM', 'View profile', 'Start voice call', 'Add note',
      'Change friend nickname', 'Delete my messages', 'Close DM', 'Remove friend', 'Block', 'Mute DM', 'Copy user ID', 'Copy channel ID'];
    const labels = [...stack.querySelectorAll('button')].map((item) => {
      const label = item.querySelector(${JSON.stringify(DM_SHEET.actionLabel)})?.textContent.trim();
      const box = item.getBoundingClientRect();
      const y = (Math.max(box.top, 0) + Math.min(box.bottom, innerHeight)) / 2;
      const visible = y > 0 && y < innerHeight && item.contains(document.elementFromPoint((box.left + box.right) / 2, y));
      return {label:kinds.includes(label) ? label : null, disabled:item.disabled || item.getAttribute('aria-disabled') === 'true', visible};
    });
    return {role:sheet.getAttribute('role'), name:sheet.getAttribute('aria-label'), actions:labels,
      focusOnContainer:document.activeElement === sheet.querySelector(container),
      desktopMenuPresent:Boolean(document.querySelector('[role="menu"][aria-label="Context menu"]'))};
  })(${JSON.stringify(DM_SHEET)})`);
}

async function verifyNarrowSheetState(config, actor, deadline, expectedListed = true) {
  const {fixture} = config;
  const directIds = expectedListed ? [fixture.channel, fixture.comparison.channel] : [fixture.comparison.channel];
  const directory = await fetch(config.target.origin + '/api/v1' + DIRECTORY, {
    headers: {Authorization: actor.token}, redirect: 'error', signal: AbortSignal.timeout(5000),
  });
  check(directory.status === 200, 'could not read the ordinary DM directory');
  const rows = (await directory.json()).filter((row) => row.type === 1);
  check(rows.length === directIds.length && directIds.every((id) => rows.some((row) => row.id === id)),
    'the ordinary directory did not contain the expected fixture rows');
  const history = await fetch(config.target.origin + '/api/v1/channels/' + fixture.channel + '/messages', {
    headers: {Authorization: actor.token}, redirect: 'error', signal: AbortSignal.timeout(5000),
  });
  check(history.status === 200, 'could not read the original synthetic history');
  const saved = await history.json();
  check(saved.length === 1 && saved[0].id === fixture.message && saved[0].channel_id === fixture.channel &&
    saved[0].content === 'Synthetic stock open-chat history', 'the original synthetic history changed across the sheet');
  const readState = await snapshotReadPosition(config, actor, expectedListed, deadline);
  return {directoryHttp: directory.status, originalHistoryUnchanged: true, historyHttp: history.status, readState};
}

async function openNarrowDmSheet(config, actor, targetName, name, deadline, record) {
  check(await readOnlyDom(actor.page, '!document.querySelector(' + JSON.stringify(DM_SHEET.root) + ')'),
    'the Messages list already had a bottom sheet before the held touch');
  const hold = await holdNarrowPeer(actor.page, name, deadline);
  await delay(280);
  const release = await readOnlyDom(actor.page, '({releaseClick: Boolean(window.__stockDmHold?.releaseClick), ' +
    'backdropClick: Boolean(window.__stockDmHold?.backdropClick), ' +
    'sheetOpen: Boolean(document.querySelector(' + JSON.stringify(DM_SHEET.root + '[data-state="open"]') + '))})');
  record('narrow-sheet-release', {...hold, ...release});
  check(release.sheetOpen && !release.releaseClick && !release.backdropClick,
    'releasing the held touch activated a control or dismissed the stock sheet');
  const sheet = await eventually(Math.min(deadline, Date.now() + 1800), () => dmSheetState(actor.page),
    'the DM action sheet did not remain open after touch release');
  check(sheet.focusOnContainer && !sheet.desktopMenuPresent && sheet.actions.length >= 3 &&
    sheet.actions.every(({label}) => label) && sheet.actions.some(({label}) => label === 'Close DM'),
  'the stock bottom sheet did not expose the expected named DM actions and focus');
  const underneath = await narrowState(actor.page, config.fixture, targetName);
  check(underneath.route === 'list' && !underneath.articleHittable && !underneath.target?.current &&
    underneath.comparison?.current && !underneath.target?.selectedSuffix && underneath.comparison?.selectedSuffix &&
    !underneath.target?.nameHittable, 'the long press selected the target chat or left its peer row interactive under the sheet');
  const whileOpen = await verifyNarrowSheetState(config, actor, deadline);
  record('narrow-dm-hold-sheet', {hold, sheet, keptOriginalSelection: true, ...whileOpen});
}

async function runNarrowDmSheet(config, actor, targetName, stableList, before, name, deadline, record) {
  const {fixture} = config;
  const {channel, comparison} = fixture;
  const eventStart = actor.events.length, requestStart = actor.requestStarts.length;
  await openNarrowDmSheet(config, actor, targetName, name, deadline, record);
  const dismiss = await touchPoint(actor.page, locator(DM_SHEET.root + ' ' + DM_SHEET.backdrop), deadline,
    'the visible stock backdrop did not receive a separate trusted tap', 0.15);
  await eventually(deadline, () => readOnlyDom(actor.page, '!document.querySelector(' + JSON.stringify(DM_SHEET.root) + ')'),
    'the actual DM action sheet did not disappear after the backdrop tap');
  const afterDismiss = await narrowState(actor.page, fixture, targetName);
  await delay(250);
  const after250Ms = await narrowState(actor.page, fixture, targetName);
  await delay(500);
  const returned = await eventually(deadline, stableList, 'the original narrow Messages list was not usable after dismissal');
  check([afterDismiss, after250Ms, returned].every(({focus}) => focus !== 'other') &&
    isDeepStrictEqual(returned.target, before.target) && isDeepStrictEqual(returned.comparison, before.comparison),
  'dismissal changed the original row selection or left focus on an unidentified element');
  const saved = await verifyNarrowSheetState(config, actor, deadline);
  const touchedIds = [channel, comparison.channel];
  const paths = touchedIds.map((id) => '/channels/' + id);
  check(!actor.events.slice(eventStart).some((event) => touchedIds.includes(event.body?.channel_id ?? event.body?.id)) &&
    !actor.requestStarts.slice(requestStart).some(({method, route}) => method !== 'GET' &&
      (route === DIRECTORY || route === '/read-states/ack' || paths.some((path) => route === path || route.startsWith(path + '/')))),
  'the sheet or its dismissal emitted a fixture DM update or write');
  record('narrow-dm-dismiss-sheet', {dismiss, focus: {afterDismiss:afterDismiss.focus, after250Ms:after250Ms.focus, after750Ms:returned.focus},
    originalListRestored: true, noDmMutations: true, ...saved});
}

async function revealNarrowCloseAction(page, deadline) {
  const handle = locator(DM_SHEET.root + ' ' + DM_SHEET.handle);
  const start = await eventually(deadline, () => locate(page, handle, `
    const box = e.getBoundingClientRect();
    const x = Math.round(box.x + box.width / 2), y = Math.round(box.y + box.height / 2);
    if (y < 200 || !e.contains(document.elementFromPoint(x,y))) return false;
    window.__stockSheetDrag = false;
    e.addEventListener('touchstart', (event) => {
      window.__stockSheetDrag = event.isTrusted && event.touches.length === 1;
    }, {once:true, passive:true});
    return {x,y};`), 'the sheet did not expose its visible drag handle');
  const endY = 35;
  await page.send('Input.dispatchTouchEvent', {type: 'touchStart', touchPoints: [start]});
  try {
    for (let step = 1; step <= 10; step++) {
      await delay(24);
      const y = Math.round(start.y + (endY - start.y) * step / 10);
      await page.send('Input.dispatchTouchEvent', {type: 'touchMove', touchPoints: [{x: start.x, y}]});
    }
  } finally {
    await page.send('Input.dispatchTouchEvent', {type: 'touchEnd', touchPoints: []});
  }
  check(await readOnlyDom(page, 'window.__stockSheetDrag'), 'the stock handle did not receive a trusted single-touch drag');
  await delay(400);
  await eventually(deadline, async () => (await dmSheetState(page))?.actions.some(({label, disabled, visible}) =>
    label === 'Close DM' && !disabled && visible), 'the stock handle drag did not reveal the enabled Close DM action');
  return {trustedHandleDrag: true, closeActionHittable: true};
}

async function confirmNarrowDmClose(config, [actor, observer, peer], targetName, before, name, deadline, record) {
  const {fixture} = config;
  const {channel} = fixture;
  const path = '/channels/' + channel;
  const actorRow = locator(SELECTOR.row, SELECTOR.name, targetName);
  const actorName = fixture.actor.name ?? fixture.actor.username ?? fixture.actor.login;
  const peerRow = locator(SELECTOR.row, SELECTOR.name, actorName);
  check(actor.userId === observer.userId && actor.userId !== peer.userId && actor.token !== observer.token,
    'expected two independent caller sessions and a distinct participant');
  await point(peer.page, {...peerRow, child: SELECTOR.name}, deadline, 'the peer sidebar conversation could not be opened');
  await waitSelected(peer, fixture, peerRow, deadline);
  const viewers = [actor, observer, peer];
  const eventStarts = viewers.map((state) => state.events.length);
  const requestStarts = viewers.map((state) => state.requestStarts.length);
  const closeRequests = (state, index) => state.requestStarts.slice(requestStarts[index]).filter(({method, route}) =>
    method === 'DELETE' && route === path);

  await actor.page.send('Page.bringToFront');
  await openNarrowDmSheet(config, actor, targetName, name, deadline, record);
  const reveal = await revealNarrowCloseAction(actor.page, deadline);
  const action = locator(DM_SHEET.root + ' ' + DM_SHEET.actions + ' button', DM_SHEET.actionLabel, 'Close DM');
  const sheetTap = await touchPoint(actor.page, action, deadline, 'the real Close DM sheet action did not receive a trusted tap');
  const {dialog, primary} = await waitCloseConfirmation(actor, targetName, deadline);
  await eventually(deadline, () => readOnlyDom(actor.page, '!document.querySelector(' + JSON.stringify(DM_SHEET.root) + ')'),
    'the stock sheet remained after the Close DM confirmation opened');
  const pending = await narrowState(actor.page, fixture, targetName);
  check(pending.route === 'list' && pending.rows === 2 && pending.target && !pending.target.current &&
    pending.comparison?.current && await rowState(observer.page, actorRow) &&
    viewers.every((state, index) => !closeRequests(state, index).length && absentEvent(state, eventStarts[index], channel)),
  'selecting the sheet action changed route, selection or the private directory before confirmation');
  await waitSelected(peer, fixture, peerRow, deadline);
  record('narrow-close-confirmation', {scenario: 'unselected-list-row', ...reveal, sheetTap, sheetDismissed: true,
    dialog: {role: 'dialog', name: 'Close DM', matchedPeerDescription: true},
    defaultFocus: {role: 'button', name: 'Close DM'}, keepsListRoute: true, noDeleteStarted: true, noDirectoryEvents: true});

  const responseStart = actor.requests.length;
  const confirmTap = await touchPoint(actor.page, primary, deadline, 'the actual primary Close DM confirmation did not receive a trusted tap');
  const deleted = await waitResponse(actor, responseStart, path, 'DELETE', 204, deadline, 'the narrow stock Close DM request');
  await eventually(deadline, async () => !await locate(actor.page, dialog, 'return true;'),
    'the narrow Close DM confirmation remained after submission');
  const returned = await eventually(deadline, async () => {
    const state = await narrowState(actor.page, fixture, targetName);
    return state.route === 'list' && state.titleHittable && !state.listInert && state.rows === 1 &&
      state.target === null && isDeepStrictEqual(state.comparison, before.comparison) ? state : false;
  }, 'the narrow Messages list did not retain only the original highlighted comparison row');
  for (const [index, state] of [[0, actor], [1, observer]]) {
    const event = await waitEvent(state, eventStarts[index], channel, 'CHANNEL_DELETE', deadline);
    check(event.body.type === 1 && !Object.hasOwn(event.body, 'recipients'),
      'the narrow close event did not use the pinned DM projection');
  }
  await eventually(deadline, async () => !await rowState(observer.page, actorRow), 'the second caller session still showed the closed DM');
  await waitSelected(peer, fixture, peerRow, deadline);
  const peerHistoryHttp = await reloadPeerHistory(peer, fixture, peerRow, deadline);
  const saved = await verifyNarrowSheetState(config, actor, deadline, false);
  const settled = await narrowState(actor.page, fixture, targetName);
  check(closeRequests(actor, 0).length === 1 && viewers.slice(1).every((state, index) => !closeRequests(state, index + 1).length) &&
    absentEvent(peer, eventStarts[2], channel) && returned.focus !== 'other' && settled.focus !== 'other',
  'the close did not stay caller-only or left focus on an unidentified element');
  record('narrow-close-confirmed', {confirmTap, http: deleted.status, actorDeleteRequests: 1, callerGatewaySessions: 2,
    callerRowsRemoved: 2, callerListRouteRetained: true, comparisonHighlightRetained: true, peerDirectoryAndSelectionRetained: true,
    peerHistoryHttp, peerReceivedDirectoryEvent: false, focus: {afterClose: returned.focus, settled: settled.focus}, ...saved});
}

async function runNarrowDmJourney(config, record) {
  const {fixture} = config;
  const {comparison} = fixture;
  const targetName = fixture.peer.name ?? fixture.peer.username ?? fixture.peer.login;
  check(fixture.actorUnread === false && snowflake(comparison?.channel) && snowflake(comparison?.message) &&
    comparison.channel !== fixture.channel && BigInt(comparison.message) > BigInt(fixture.message) &&
    typeof comparison.name === 'string' && /^[\p{L}\p{N}_. -]{1,64}$/u.test(comparison.name) && comparison.name !== targetName,
  'use the prepared narrow fixture with two distinct read DMs and a newer comparison row');

  const confirming = config.phase === 'narrow-confirm-close';
  await withProfiles({...config, autoSignIn: false, watch: watch(fixture, null, true), profilePrefix: 'rusty-narrow-dm-chrome-'},
    confirming ? ['actor', 'observer', 'peer'] : ['actor'], async ([actor, observer, peer], deadline) => {
      const metrics = {width: 390, height: 844, deviceScaleFactor: 2, mobile: true};
      await actor.page.send('Emulation.setDeviceMetricsOverride', metrics);
      await actor.page.send('Emulation.setTouchEmulationEnabled', {enabled: true, maxTouchPoints: 1});
      await signIn(actor, {...config, account: fixture.actor, signedInSelector: NARROW.title}, deadline);
      if (confirming) {
        await signIn(observer, {...config, account: fixture.actor}, deadline);
        await signIn(peer, {...config, account: fixture.peer}, deadline);
        record('peer-recovery-reminder', await dismissRecoveryReminder(peer, deadline));
        record('observer-recovery-reminder', await dismissRecoveryReminder(observer, deadline));
      }
      const viewport = await readOnlyDom(actor.page, '({width: innerWidth, height: innerHeight, pixelRatio: devicePixelRatio, ' +
        'touchPoints: navigator.maxTouchPoints, coarsePointer: matchMedia("(pointer: coarse)").matches})');
      check(viewport.width === metrics.width && viewport.height === metrics.height && viewport.pixelRatio === 2 &&
        viewport.touchPoints === 1 && viewport.coarsePointer, 'the stock page did not use the requested touch viewport');
      record('narrow-touch-viewport', {...viewport, browserProduct: actor.browserProduct});
      record('actor-recovery-reminder', await dismissRecoveryReminder(actor, deadline, touchPoint));
      const preload = await waitResponse(actor, 0, PRELOAD, 'POST', 200, deadline, 'the stock narrow DM preload');
      check(preload.data?.bothRequested && preload.response?.bothSaved, 'the authorized preload did not contain both exact saved messages');
      record('authenticated-narrow-preload', {http: preload.status, bothSaved: true});

      const listVisible = (state) => state.route === 'list' && state.listMounted && !state.listInert && state.titleHittable &&
        !state.articleHittable && !state.backHittable && state.rows === 2 && state.comparisonFirst &&
        state.target?.nameHittable && state.comparison?.nameHittable;
      const stableList = async () => {
        const state = await narrowState(actor.page, fixture, targetName);
        return listVisible(state) ? state : false;
      };
      const before = await eventually(deadline, stableList, 'the stock Messages list did not show both live narrow rows');
      check(before.target.role === 'button' && before.target.tabIndex === 0 && before.target.named &&
        !before.target.current && !before.target.selectedSuffix && before.comparison.role === 'button' && before.comparison.named &&
        before.comparison.current && before.comparison.selectedSuffix, 'the initial narrow row roles or default highlight differed');
      record('narrow-dm-list-before', {list: before});
      const name = locator(NARROW.list + ' ' + NARROW.row, NARROW.name, targetName, NARROW.name);
      if (config.phase === 'narrow-long-press') {
        await runNarrowDmSheet(config, actor, targetName, stableList, before, name, deadline, record);
        return;
      }
      if (confirming) {
        await confirmNarrowDmClose(config, [actor, observer, peer], targetName, before, name, deadline, record);
        return;
      }
      const eventStart = actor.events.length, requestStart = actor.requestStarts.length;
      const tap = await touchPoint(actor.page, name, deadline, 'the actual visible narrow peer name did not receive the tap');
      const selected = await eventually(deadline, async () => {
        const state = await narrowState(actor.page, fixture, targetName);
        return state.route === 'target-chat' && state.listMounted && state.listInert && !state.titleHittable &&
          !state.target?.nameHittable && !state.comparison?.nameHittable && state.articleHittable && state.exactHistoryText &&
          state.backHittable ? state : false;
      }, 'the trusted narrow tap did not reveal the exact saved chat over its inert Messages list');
      check(selected.target?.current && selected.target.selectedSuffix && !selected.comparison?.current &&
        !selected.comparison?.selectedSuffix, 'the active route did not select only the intended narrow DM');
      record('narrow-dm-tap', {tap, selected});

      const back = await touchPoint(actor.page, locator(NARROW.chat + ' ' + NARROW.back), deadline,
        'the visible stock Back button did not receive the tap');
      const returned = await eventually(deadline, stableList, 'the stock Back button did not restore the accessible narrow Messages list');
      check(isDeepStrictEqual(returned.target, before.target) && isDeepStrictEqual(returned.comparison, before.comparison),
        'after Back the two narrow rows did not restore their original list selection semantics');
      check(absentEvent(actor, eventStart, fixture.channel) && absentEvent(actor, eventStart, comparison.channel) &&
        !actor.requestStarts.slice(requestStart).some(({method, route}) => method !== 'GET' &&
          [DIRECTORY, '/channels/' + fixture.channel, '/channels/' + comparison.channel].includes(route)),
      'narrow navigation attempted to change the private directory');
      record('narrow-dm-back', {tap: back, returned, defaultHighlightRestored: true, noDirectoryWrite: true});
    });
}

async function runJourney(config, record, diagnose) {
  const {fixture, closeControl} = config;
  const {channel, actorUnread} = fixture;
  const history = '/channels/' + channel + '/messages';
  const close = '/channels/' + channel;
  const peerName = fixture.peer.name ?? fixture.peer.username ?? fixture.peer.login;
  const actorName = fixture.actor.name ?? fixture.actor.username ?? fixture.actor.login;
  const actorRow = locator(SELECTOR.row, SELECTOR.name, peerName);
  const peerRow = locator(SELECTOR.row, SELECTOR.name, actorName);
  const sidebarLifecycle = config.phase === 'sidebar-lifecycle';
  const contextClose = config.phase === 'context-close';
  const contextCancel = config.phase === 'context-cancel';
  await withProfiles({...config, watch: watch(fixture, closeControl), profilePrefix: 'rusty-open-chat-chrome-',
    accounts: {actor: fixture.actor, observer: fixture.actor, peer: fixture.peer}},
  ['actor', 'observer', 'peer'], async ([actor, observer, peer], deadline) => {
    check(actor.userId === observer.userId && actor.userId !== peer.userId && actor.token && observer.token &&
      actor.token !== observer.token, 'fixture did not establish independent caller sessions and a distinct participant');
    for (const [state, other] of [[actor, peer], [observer, peer], [peer, actor]]) {
      const ready = state.sockets.find((socket) => socket.ready?.user?.id === state.userId)?.ready;
      const directory = ready?.private_channels;
      check(Array.isArray(directory), state.side + ' READY did not include a private directory');
      const row = directory.find((item) => item?.id === channel);
      if (config.phase === 'reopen' && state !== peer) {
        check(!row, state.side + ' already had the conversation in its private directory');
      } else {
        check(row?.type === 1 && row.recipients?.length === 1 && row.recipients[0]?.id === other.userId,
          state.side + ' READY did not contain the synthetic viewer-projected DM');
      }
      check(Array.isArray(ready.relationships) && ready.relationships.some((relationship) =>
        relationship?.id === other.userId && relationship.type === 1),
        state.side + ' READY did not contain the seeded friendship');
    }
    record('ready', {callerSessions: 2, distinctPeer: true, seededFriends: true, privateDirectory: true,
      callerDirectoryClosed: config.phase === 'reopen', browserProduct: actor.browserProduct});

    if (actorUnread === true && config.phase === 'open') {
      record('actor-recovery-reminder', await dismissRecoveryReminder(actor, deadline));
    }

    if (config.phase === 'reopen' || config.phase === 'lifecycle' || sidebarLifecycle || contextClose || contextCancel) {
      record('actor-recovery-reminder', await dismissRecoveryReminder(actor, deadline));
      record('peer-recovery-reminder', await dismissRecoveryReminder(peer, deadline));
    }

    if (config.phase === 'reopen' || sidebarLifecycle || contextCancel) {
      check(actorUnread === false, 'use a prepared already-read conversation for this DM READY check');
      const readPositions = [actor, observer].map((state) => {
        const ready = state.sockets.find((socket) => socket.ready?.user?.id === state.userId)?.ready;
        return {side: state.side, ...readyPosition(ready, fixture)};
      });
      record(config.phase === 'reopen' ? 'closed-ready-read-state' : 'initial-read-state', readPositions);
      check(readPositions.every(exactPosition), 'fresh caller READY did not retain its already-read position');
    }

    if (config.phase === 'reopen') {
      await point(peer.page, {...peerRow, child: SELECTOR.name}, deadline, 'the peer sidebar direct message name was not clickable');
      await waitSelected(peer, fixture, peerRow, deadline);
      await reopenFromFriends(actor, observer, peer, config, actorRow, peerRow, deadline, record, diagnose);
      return;
    }

    if (config.phase === 'direct') {
      record('direct-link', await openDirectLink(actor, config, actorRow, deadline));
      return;
    }

    await openFriends(actor, deadline);
    const before = await eventually(deadline, () => rowState(actor.page, actorRow, actorUnread === true),
      'the ordinary conversation was absent from the sidebar');
    record('sidebar-before', before);
    check(before.link && before.focusable && !before.current && !before.selectedNameSuffix, 'desktop list row did not expose its link semantics');
    if (actorUnread === true) {
      const ready = actor.sockets.find((socket) => socket.ready?.user?.id === actor.userId)?.ready;
      const mentionCount = ready?.read_states?.find((state) => state.id === channel)?.mention_count;
      record('unread-ready-before-pointer', {mentionCount});
      check(mentionCount === 1 && before.mentionNameCount === 1 && !before.unreadNameSuffix && before.unreadIndicator,
        'the stock row did not expose its one incoming-DM mention and visual unread indicator');
    } else if (actorUnread === false) {
      check(!before.unreadNameSuffix && !before.unreadIndicator, 'the desktop DM row did not display the initial read fixture condition');
    }

    await point(actor.page, {...actorRow, child: SELECTOR.name}, deadline, 'the sidebar direct message name was not clickable');
    let selected = await waitSelected(actor, fixture, actorRow, deadline);
    const page = await waitResponse(actor, 0, history, 'GET', 200, deadline, 'the stock DM history load');
    check(page.response?.matchedMessage, 'the authorized history lacked the persisted fixture message');
    if (actorUnread === true) {
      selected = await eventually(deadline, async () => {
        const current = await rowState(actor.page, actorRow, true);
        return current?.current && !current.unreadIndicator && !current.unreadNameSuffix && current.mentionNameCount === 0 ?
          current : false;
      }, 'opening the previously unread DM did not clear its indicator and mention');
      const ack = await eventually(deadline, () => actor.requests.find((item) => item.route === '/read-states/ack' &&
        item.method === 'POST' && item.data?.matching), 'the automatic DM acknowledgement did not advance to the fixture message');
      check(ack.auth && ack.status === 200, 'the automatic DM acknowledgement was not authenticated and accepted');
      record('automatic-ack', {http: ack.status, authenticated: ack.auth, exactTargetAndMarker: ack.data.matching});
      record('unread-ready-after-pointer', await snapshotReadPosition(config, actor, true, deadline));
    }
    record('sidebar-pointer', {selected, focus: await focus(actor.page), historyHttp: page.status, savedMessageRendered: true,
      unreadTransitionAsserted: actorUnread === true});
    if (config.phase === 'open' && actorUnread === true) return;

    if (!sidebarLifecycle && !contextClose && !contextCancel) {
      for (const [name, checkpoint] of [['Enter', 'sidebar-enter'], ['Space', 'sidebar-space']]) {
        await openFriends(actor, deadline);
        await eventually(deadline, () => locate(actor.page, actorRow, 'e.focus(); return document.activeElement === e;'),
          'could not focus the actual sidebar link before keyboard activation');
        await key(actor.page, name);
        const picked = await waitSelected(actor, fixture, actorRow, deadline);
        record(checkpoint, {selected: picked.current, focus: await focus(actor.page)});
      }
    }
    if (config.phase === 'open') return;

    if (contextCancel) {
      record('observer-recovery-reminder', await dismissRecoveryReminder(observer, deadline));
      await point(observer.page, {...actorRow, child: SELECTOR.name}, deadline, 'the caller observer DM name was not clickable');
      await waitSelected(observer, fixture, actorRow, deadline);
    }
    await point(peer.page, {...peerRow, child: SELECTOR.name}, deadline, 'the peer sidebar direct message name was not clickable');
    await waitSelected(peer, fixture, peerRow, deadline);
    const viewers = [actor, observer, peer];
    const closeEvents = viewers.map((state) => state.events.length);
    const closeRequests = actor.requests.length;
    let closeActivation;
    if (closeControl === 'context') {
      const requestStarts = viewers.map((state) => state.requestStarts.length);
      const {dialog, primary} = await openContextCloseDialog(actor, observer, fixture, actorRow, deadline, record);
      const route = HOME + '/' + channel;
      if (contextCancel) {
        const cancel = {...dialog, child: SELECTOR.dismiss};
        const activation = await contextPoint(actor.page, cancel, 'button', 'Cancel', route, deadline);
        check(activation.focusOwned, 'the trusted cancellation did not own focus on the real Cancel button');
        await eventually(deadline, async () => !await locate(actor.page, dialog, 'return true;'),
          'the Close DM dialog did not dismiss after Cancel');
        const afterDismiss = await menuFocus(actor.page);
        await delay(250);
        const after250Ms = await menuFocus(actor.page);
        await delay(500);
        const after750Ms = await menuFocus(actor.page);
        check([afterDismiss, after250Ms, after750Ms].every((focus) => focus.role === 'document' || focus.name),
          'could not identify the semantic focus target after cancelling the Close DM dialog');
        for (const [state, row] of [[actor, actorRow], [observer, actorRow], [peer, peerRow]]) {
          const selected = await waitSelected(state, fixture, row, deadline);
          if (state !== peer) check(!selected.unreadIndicator && !selected.unreadNameSuffix, 'Cancel changed the caller read indicator');
        }
        const readState = await snapshotReadPosition(config, observer, true, deadline);
        const peerHistory = await reloadPeerHistory(peer, fixture, peerRow, deadline);
        for (const [index, state] of viewers.entries()) {
          check(!state.requestStarts.slice(requestStarts[index]).some(({method, route}) => method === 'DELETE' && route === close) &&
            absentEvent(state, closeEvents[index], channel), 'Cancel sent a close request or changed a visible directory');
        }
        record('context-cancelled-close', {activation, dialogDismissed: true, noDeleteStarted: true, noDirectoryEvents: true,
          callerSelectionsRetained: 2, peerSelectionRetained: true, originalHistoryRendered: true, peerReloadHistoryHttp: peerHistory,
          readState, focus: {afterDismiss, after250Ms, after750Ms}});
        return;
      }
      closeActivation = await contextPoint(actor.page, primary, 'button', 'Close DM', route, deadline);
      check(closeActivation.focusOwned, 'the trusted confirmation did not own focus on the named primary button');
    } else {
      const desktopClose = locator(SELECTOR.row, SELECTOR.name, peerName, SELECTOR.close);
      const label = await eventually(deadline, () => locate(actor.page, desktopClose, 'return e.getAttribute("aria-label");'),
        'the stock close control did not render');
      check(label === 'Close direct message with ' + peerName, 'the sidebar close control had an unexpected accessible name');
      const closeFailure = 'the stock sidebar close control could not be invoked';
      if (sidebarLifecycle) {
        closeActivation = await observedPoint(actor.page, desktopClose, label, HOME + '/' + channel, deadline, closeFailure);
        check(closeActivation.tabIndex === -1, 'the stock sidebar X unexpectedly entered sequential keyboard focus');
      } else {
        await point(actor.page, desktopClose, deadline, closeFailure);
      }
    }
    const deleted = await waitResponse(actor, closeRequests, close, 'DELETE', 204, deadline, 'the stock Close DM request');
    for (const [index, state] of [[0, actor], [1, observer]]) {
      const event = await waitEvent(state, closeEvents[index], channel, 'CHANNEL_DELETE', deadline);
      check(event.body.type === 1 && !Object.hasOwn(event.body, 'recipients'), 'close event did not use the pinned unscoped DM projection');
      await eventually(deadline, async () => !await rowState(state.page, actorRow), state.side + ' still showed the closed DM');
    }
    await eventually(deadline, () => pathname(actor.page, HOME), 'the selected close did not return to Friends');
    await delay(400);
    check(absentEvent(peer, closeEvents[2], channel), 'caller close reached the peer Gateway');
    await waitSelected(peer, fixture, peerRow, deadline);
    record('caller-close', {control: closeControl, http: deleted.status, callerGatewaySessions: 2, peerIntact: true,
      callerDirectoryAbsent: true, focus: await focus(actor.page), ...(closeActivation ? {activation: closeActivation} : {})});

    if (contextClose) {
      const peerHistory = await reloadPeerHistory(peer, fixture, peerRow, deadline);
      check(absentEvent(peer, closeEvents[2], channel), 'the peer later received a caller-only close');
      record('context-confirmed-close', {peerReloadHistoryHttp: peerHistory, originalMessageRendered: true,
        peerSelectionRetained: true, callerFriendsRoute: true});
      return;
    }

    if (sidebarLifecycle) record('closed-read-state', await snapshotReadPosition(config, observer, false, deadline));

    await reopenFromFriends(actor, observer, peer, config, actorRow, peerRow, deadline, record, diagnose);

    if (sidebarLifecycle) {
      const readState = await snapshotReadPosition(config, observer, true, deadline);
      await waitSelected(actor, fixture, actorRow, deadline);
      await waitSelected(peer, fixture, peerRow, deadline);
      check(absentEvent(peer, closeEvents[2], channel), 'the peer later received a caller-only lifecycle event');
      record('sidebar-reopen-lifecycle', {restoredReadState: readState, expectedSelectionRetained: true, peerIntact: true});
      return;
    }

    const directLink = await openDirectLink(actor, config, actorRow, deadline);
    check(absentEvent(peer, closeEvents[2], channel), 'the peer later received a caller-only lifecycle event');
    record('direct-link', directLink);
  });
}

async function runOne(config) {
  const report = {target: config.name, stockRendererVersion: null, phase: config.phase, closeControl: config.closeControl,
    status: 'blocked', observations: {}};
  const record = (name, fields) => {
    report.observations[name] = fields;
    evidence('open-chat-step', {target: config.name, step: name, ...fields});
  };
  try {
    report.stockRendererVersion = await stockVersion(config.target);
    if (['narrow-touch', 'narrow-long-press', 'narrow-confirm-close'].includes(config.phase)) {
      await runNarrowDmJourney(config, record);
    } else {
      await runJourney(config, record, (name, details) => {
        report.diagnostics ??= {};
        report.diagnostics[name] = details;
      });
    }
    report.status = 'passed';
  } catch (error) {
    report.reason = error instanceof CheckFailure ? error.message : 'local browser journey failed';
    evidence('open-chat-blocked', {target: config.name, reason: report.reason});
  }
  return report;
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
    const matched = runs.length < 2 ? null : reference.status === 'passed' && candidate.status === 'passed' &&
      reference.stockRendererVersion === candidate.stockRendererVersion &&
      isDeepStrictEqual(reference.observations, candidate.observations);
    await output.writeFile(JSON.stringify({runs, matched}, null, 2) + '\n');
    if (runs.some((run) => run.status !== 'passed') || matched === false) process.exitCode = 1;
  } finally {
    await output.close();
  }
}

module.exports = {stockVersion, validAccount, rowState, observeReopenFocus};

if (require.main === module) {
  main().catch((error) => {
    evidence('open-chat-blocked', {reason: error instanceof CheckFailure ? error.message : 'local browser journey failed'});
    process.exitCode = 1;
  });
}
