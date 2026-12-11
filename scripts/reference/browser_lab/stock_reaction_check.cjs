// SPDX-License-Identifier: AGPL-3.0-or-later
'use strict';

const fs = require('node:fs/promises');
const {setTimeout: delay} = require('node:timers/promises');
const {parseArgs} = require('node:util');
const {CheckFailure, check, evidence, urlOf, snowflake, eventually, select, fill, withProfiles} =
  require('./stock_read_state_check.cjs');

const THUMBS_UP = String.fromCodePoint(0x1f44d);
const ADD = 'MESSAGE_REACTION_ADD';
const REMOVE = 'MESSAGE_REACTION_REMOVE';
const PICKER_SEARCH = '[data-flx="channel.emoji-picker.emoji-picker-search-bar.container"] input';
const PICKER_OPTION = 'button[role="gridcell"][aria-label="thumbs up" i]';
const REACTION_PILL = '[data-flx="channel.message-reactions.message-reaction-item.reaction-button.click"]';
const REACTION_COUNT = '[data-flx="channel.message-reactions.message-reaction-item.count-wrapper"]';

async function privateLogin(filename) {
  try {
    const file = await fs.lstat(filename);
    check(file.isFile() && file.size <= 4096 && (process.platform === 'win32' || (file.mode & 0o077) === 0),
      'credential file must be private');
    const value = JSON.parse(await fs.readFile(filename, 'utf8'));
    check(typeof value?.login === 'string' && /^[A-Za-z0-9_.-]{1,32}$/.test(value.login) &&
      typeof value.password === 'string' && value.password.length > 0 && value.password.length <= 1024,
      'credentials must contain the disposable account login and password');
    return value;
  } catch {
    throw new CheckFailure('could not read a private disposable credential file');
  }
}

async function options() {
  const {values: args} = parseArgs({options: {
    base: {type: 'string'}, 'author-credentials': {type: 'string'}, 'member-credentials': {type: 'string'},
    guild: {type: 'string'}, channel: {type: 'string'}, message: {type: 'string'}, browser: {type: 'string'},
    timeout: {type: 'string', default: '150000'}, help: {type: 'boolean'},
  }});
  if (args.help) {
    console.log('Usage: node stock_reaction_check.cjs --base http://127.0.0.1:<port>' +
      ' --author-credentials <private.json> --member-credentials <private.json>' +
      ' --guild <id> --channel <id> --message <id> [--browser <chrome>] [--timeout 150000]');
    console.log('Use a disposable project on a port from 18300 through 18999. Both accounts must be ordinary guild ' +
      'members with permission to react. The selected plain message must be authored by the author and have no reactions.');
    return null;
  }
  const target = urlOf(args.base);
  check(target?.protocol === 'http:' && target.hostname === '127.0.0.1' && Number(target.port) >= 18300 &&
    Number(target.port) <= 18999 && target.pathname === '/' && !target.username && !target.password &&
    !target.search && !target.hash, 'use a disposable numeric loopback origin on a port from 18300 through 18999');
  check([args.guild, args.channel, args.message].every(snowflake), 'use the synthetic guild, channel and message IDs');
  const budget = Number(args.timeout);
  check(Number.isSafeInteger(budget) && budget >= 10000 && budget <= 180000, 'timeout must be 10000 through 180000 ms');
  const executable = args.browser || (process.platform === 'win32'
    ? 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe' : '/usr/bin/google-chrome');
  check(await fs.stat(executable).then((file) => file.isFile(), () => false), 'Chrome executable unavailable');
  const accounts = {
    author: await privateLogin(args['author-credentials']),
    member: await privateLogin(args['member-credentials']),
  };
  check(accounts.author.login.toLowerCase() !== accounts.member.login.toLowerCase(), 'use two distinct test accounts');
  const historyRoute = '/channels/' + args.channel + '/messages';
  const mutationRoute = historyRoute + '/' + args.message + '/reactions/' + THUMBS_UP + '/@me';
  return {target, budget, executable, accounts, profilePrefix: 'rusty-reaction-chrome-',
    guild: args.guild, channel: args.channel, message: args.message, historyRoute, mutationRoute,
    watch: {
      route: (route) => route === historyRoute || decoded(route) === mutationRoute,
      events: [ADD, REMOVE],
    }};
}

function decoded(route) {
  try { return decodeURIComponent(route); } catch { return null; }
}

function article(config) {
  return '[data-message-id="' + config.message + '"][data-channel-id="' + config.channel + '"]';
}

function pill(config) {
  return article(config) + ' ' + REACTION_PILL;
}

function point(page, selector) {
  return select(page, selector, [
    'const r = e.getBoundingClientRect();',
    'const x = r.left + r.width / 2; const y = r.top + r.height / 2;',
    'return x > 0 && x < innerWidth && y > 0 && y < innerHeight && e.contains(document.elementFromPoint(x, y))',
    '? {x, y} : false;',
  ].join(' '));
}

async function mouseClick(page, point, button = 'left') {
  await page.send('Input.dispatchMouseEvent', {type: 'mouseMoved', ...point});
  for (const type of ['mousePressed', 'mouseReleased']) {
    await page.send('Input.dispatchMouseEvent', {type, ...point, button, clickCount: 1});
  }
}

async function readHistory(state, config, deadline, expected, authorId, reload = false) {
  const {page, side} = state;
  const from = state.requests.length;
  const channel = '/channels/' + config.guild + '/' + config.channel;
  await page.send('Page.bringToFront');
  if (reload) {
    await page.send('Page.reload', {ignoreCache: true});
  } else {
    const navigation = await page.send('Page.navigate', {url: config.target.origin + channel});
    check(!navigation.errorText, side + ' failed to open the stock guild channel');
  }
  const request = await eventually(deadline, () => state.requests.slice(from).find(({route, method, response}) =>
    route === config.historyRoute && method === 'GET' && Array.isArray(response) &&
    response.some(({id}) => id === config.message)), side + ' did not load the exact message from live channel history');
  check(request.auth && request.status === 200, side + ' history was not an authenticated 200');
  const message = request.response.find(({id}) => id === config.message);
  check(message.channel_id === config.channel && message.author?.id === authorId &&
    message.type === 0 && typeof message.content === 'string' && message.content.length > 0,
    side + ' live history did not return the expected plain message');
  const rows = message.reactions ?? [];
  check(Array.isArray(rows) && rows.length === (expected.count > 0 ? 1 : 0),
    side + ' live history had an unexpected number of reaction entries');
  if (expected.count > 0) {
    const [reaction] = rows;
    check(reaction.emoji?.name === THUMBS_UP && reaction.emoji.id == null && reaction.count === expected.count &&
      reaction.me === expected.me, side + ' live history had an incorrect Unicode reaction count or own state');
  }
  await eventually(deadline, () => select(page, article(config),
    'return location.pathname === ' + JSON.stringify(channel) + ' && Boolean(e.innerText.trim());'),
  side + ' did not visibly render the exact message in the selected guild text channel');
  await checkPill(state, config, expected, deadline);
  evidence('history', {side, reload, authenticated: true, count: expected.count,
    ownReaction: expected.me, visibleMessage: true});
}

async function checkPill(state, config, expected, deadline) {
  await eventually(deadline, async () => {
    if (expected.count === 0) {
      const selector = JSON.stringify(REACTION_PILL);
      return select(state.page, article(config),
        'return ![...e.querySelectorAll(' + selector + ')].some(pill => pill.getClientRects().length > 0);');
    }
    const count = JSON.stringify(REACTION_COUNT);
    return select(state.page, pill(config), [
      'const label = (e.getAttribute("aria-label") ?? "").toLowerCase();',
      'const count = e.querySelector(' + count + ')?.textContent?.trim();',
      'return (label.includes("thumbs up") || label.includes("thumbsup") || label.includes("+1")',
      '|| label.includes(' + JSON.stringify(THUMBS_UP) + '))',
      '&& count === ' + JSON.stringify(String(expected.count)),
      '&& (e.getAttribute("aria-pressed") === "true") === ' + JSON.stringify(expected.me),
      '&& label.includes(' + JSON.stringify(expected.me ? 'remove reaction' : 'add reaction') + ');',
    ].join(' '));
  }, state.side + ' did not display the expected reaction pill count and own state');
}

async function chooseReaction(state, config, deadline) {
  const {page} = state;
  const message = await eventually(deadline, () => point(page, article(config)), 'stock message was outside the viewport');
  await page.send('Input.dispatchMouseEvent', {type: 'mouseMoved', ...message});
  const trigger = await eventually(deadline,
    () => point(page, article(config) + ' button[data-action="message-add-reaction-button"]'),
    'stock message hover did not expose Add Reaction');
  await mouseClick(page, trigger);
  await eventually(deadline, () => fill(page, PICKER_SEARCH, 'thumbsup'), 'stock reaction picker did not open');
  const emoji = await eventually(deadline, () => point(page, PICKER_OPTION),
    'stock reaction picker did not display the exact thumbs-up option');
  await mouseClick(page, emoji);
}

async function togglePill(state, config, deadline) {
  const selector = pill(config);
  const location = await eventually(deadline, () => point(state.page, selector),
    state.side + ' reaction pill was not clickable');
  await state.page.send('Input.dispatchMouseEvent', {type: 'mouseMoved', ...location});
  // The stock tooltip replaces its trigger the first time the pointer enters.
  // Let the new button mount before sending the trusted press and release.
  await delay(160);
  const armed = await eventually(deadline, () => point(state.page, selector),
    state.side + ' reaction pill stopped being clickable after pointer entry');
  await mouseClick(state.page, armed);
}

async function mutation(state, peer, config, deadline, method, control, count, actorMe, peerMe) {
  const offset = state.requests.length;
  const peerOffset = peer.requests.length;
  const eventOffset = peer.events.length;
  const actorEventOffset = state.events.length;
  await state.page.send('Page.bringToFront');
  await control(state, config, deadline);
  const matches = (entry) => decoded(entry.route) === config.mutationRoute && entry.method === method;
  const request = await eventually(deadline, () => state.requests.slice(offset).find(matches),
    state.side + ' did not make the expected stock Unicode reaction request');
  check(request.auth && request.status === 204,
    state.side + ' stock reaction did not return an authenticated 204 (observed HTTP ' + (request.status ?? 'unknown') + ')');
  const type = method === 'PUT' ? ADD : REMOVE;
  const matchesEvent = ({type: name, body}) =>
    name === type && body?.guild_id === config.guild && body.channel_id === config.channel &&
    body.message_id === config.message && body.user_id === state.userId && body.emoji?.name === THUMBS_UP &&
    body.emoji.id == null;
  const peerEvent = await eventually(deadline, () => peer.events.slice(eventOffset).find(matchesEvent),
    peer.side + ' did not receive the matching stock Gateway reaction event');
  const sentSessionId = typeof request.sessionId === 'string' && request.sessionId.length > 0 &&
    state.sockets.some((socket) => socket.sessionId === request.sessionId);
  check(sentSessionId && !Object.hasOwn(peerEvent.body, 'session_id'),
    'stock request did not identify its live Gateway session or a private session marker reached the peer');
  check(!peer.requests.slice(peerOffset).some(matches), 'the passive member unexpectedly issued its own mutation');
  evidence('reaction-wire', {actor: state.side, peer: peer.side, method, status: 204, gateway: type,
    picker: control === chooseReaction, passiveBrowserDidNotWrite: true, originSessionSent: sentSessionId});
  await Promise.all([
    checkPill(state, config, {count, me: actorMe}, deadline),
    checkPill(peer, config, {count, me: peerMe}, deadline),
  ]);
  await delay(200);
  check(!state.events.slice(actorEventOffset).some((event) => event.sessionId === request.sessionId && matchesEvent(event)),
    'the stock originating Gateway socket received an echo');
  evidence('reaction-pills', {actor: state.side, peer: peer.side,
    actorCount: count, actorOwn: actorMe, peerCount: count, peerOwn: peerMe, originEchoObserved: false});
}

async function run(config) {
  await withProfiles(config, ['author', 'member'], async ([author, member], deadline) => {
    check(author.userId && member.userId && author.userId !== member.userId && author.token && member.token &&
      author.token !== member.token, 'two independent ordinary accounts did not reach stock READY');
    const empty = {count: 0, me: false};
    await readHistory(author, config, deadline, empty, author.userId);
    await readHistory(member, config, deadline, empty, author.userId);
    await mutation(member, author, config, deadline, 'PUT', chooseReaction, 1, true, false);
    await mutation(author, member, config, deadline, 'PUT', togglePill, 2, true, true);
    await mutation(author, member, config, deadline, 'DELETE', togglePill, 1, false, true);
    await readHistory(author, config, deadline, {count: 1, me: false}, author.userId, true);
    await readHistory(member, config, deadline, {count: 1, me: true}, author.userId, true);
    await mutation(member, author, config, deadline, 'DELETE', togglePill, 0, false, false);
    await readHistory(author, config, deadline, empty, author.userId, true);
    evidence('stock-reaction-result', {distinctAccounts: true, freshProfiles: true, pickerAdd: true,
      peerAddAndRemove: true, perViewerHistory: true, remainingCount: 0});
  });
}

options().then((config) => config && run(config)).catch((error) => {
  evidence('blocked', {reason: error instanceof CheckFailure ? error.message : 'local stock reaction probe failed'});
  process.exitCode = 1;
});
