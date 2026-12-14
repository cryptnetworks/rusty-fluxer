// SPDX-License-Identifier: AGPL-3.0-or-later
'use strict';

const fs = require('node:fs/promises');
const {parseArgs} = require('node:util');
const {CheckFailure, check, urlOf, eventually, evaluate, select, fill, withProfiles} = require('./stock_read_state_check.cjs');
const {stockVersion} = require('./stock_open_chat_check.cjs');
const {readFixture, relevantMutation, describeWrite, isPreferenceSync} = require('./stock_chat_shell_check.cjs');
const {testOrigin} = require('./stock_guild_open_check.cjs');

const GEAR = 'button[data-flx="app.user-area.user-area-inner.control-button.settings-click"]';
const TAB = 'button[data-settings-tab="true"]#settings-tab-my_profile';
const INPUT = '#settings-tabpanel-my_profile input[data-flx="user.my-profile-tab.my-profile-tab-component.input--2"]';
const VERSION = '2026.1211.2433';
const MARKER = 'Disposable Profile Save';

async function pointer(page, selector, deadline, label) {
  const point = await eventually(deadline, () => evaluate(page,
    '(() => {const e=[...document.querySelectorAll(' + JSON.stringify(selector) + ')].find(e=>' +
    '!e.disabled && !e.closest(\'[inert],[aria-hidden="true"]\') && e.getClientRects().length && ' +
    (label ? 'e.textContent.trim()===' + JSON.stringify(label) : 'true') + '); if(!e)return false;' +
    'e.scrollIntoView({block:"nearest",inline:"nearest"});const r=e.getBoundingClientRect();' +
    'const x=r.x+r.width/2,y=r.y+r.height/2;if(!e.contains(document.elementFromPoint(x,y)))return false;' +
    'window.__syntheticProfileClick=false;e.addEventListener("click",event=>{' +
    'window.__syntheticProfileClick=event.isTrusted&&event.button===0;},{capture:true,once:true});return {x,y};})()'),
    'the stock click target was unavailable');
  for (const type of ['mousePressed', 'mouseReleased']) {
    await page.send('Input.dispatchMouseEvent', {type, ...point, button: 'left', clickCount: 1});
  }
  check(await evaluate(page, 'window.__syntheticProfileClick===true'), 'native pointer click was not trusted');
}

async function readMe(target, token, id) {
  const response = await fetch(target.origin + '/api/v1/users/@me', {
    headers: {Authorization: token}, redirect: 'error', signal: AbortSignal.timeout(5000),
  });
  check(response.status === 200, 'authenticated GET /users/@me did not return 200');
  const profile = await response.json();
  check(profile?.id === id, 'authenticated profile read did not return the disposable actor');
  return profile;
}

async function run(config) {
  const result = {target: config.name, renderer: null, browser: null, status: 'blocked'};
  try {
    result.renderer = await stockVersion(config.target);
    check(result.renderer === VERSION, 'serve the pinned renderer version');
    const watch = {route: () => false, events: []};
    await withProfiles({...config, watch, account: config.fixture.account, guild: config.fixture.guild,
      profilePrefix: 'rusty-profile-save-chrome-'}, ['actor'], async ([actor], deadline) => {
      const {page, token, userId} = actor;
      result.browser = actor.browserProduct;
      const start = config.target.origin + '/channels/' + config.fixture.guild + '/' + config.fixture.channel;
      check(!(await page.send('Page.navigate', {url: start})).errorText, 'could not load the synthetic background chat');
      const before = await readMe(config.target, token, userId);
      check(before.global_name !== MARKER, 'use a fresh disposable actor with a different display name');
      const writes = new Map();
      const crossScopeWrites = new Set();
      page.on('Network.requestWillBeSent', ({request, requestId}) => {
        const url = urlOf(request.url);
        if (url?.origin !== config.target.origin || !/^\/api(?:\/v1)?\//.test(url.pathname) ||
          !['PATCH', 'POST', 'PUT', 'DELETE'].includes(request.method)) return;
        const route = url.pathname.replace(/^\/api(?:\/v1)?(?=\/)/, '');
        if (route === '/users/@me' && request.method === 'PATCH') {
          let displayNameMatches = false;
          try { displayNameMatches = JSON.parse(request.postData).global_name === MARKER; } catch { /* redact body */ }
          writes.set(requestId, {displayNameMatches, status: null});
          return;
        }
        if (route === '/users/@me/profile-badges/preview') return; // Stock read-only preview action.
        if ((relevantMutation(config.target.origin, request) ||
             /^\/(?:users|guilds|channels|auth|oauth2|applications)(?:\/|$)/.test(route)) &&
            !isPreferenceSync(describeWrite(request))) {
          crossScopeWrites.add(requestId);
        }
      });
      page.on('Network.responseReceived', ({requestId, response}) => {
        const write = writes.get(requestId);
        if (write) write.status = response.status;
      });
      await pointer(page, GEAR, deadline);
      await pointer(page, TAB, deadline);
      check(await eventually(deadline, () => select(page, INPUT, 'return !e.disabled;'),
        'stock My Profile display-name input is not editable'), 'display-name field is not editable');
      check(await fill(page, INPUT, MARKER), 'could not fill the exact display-name input');
      await pointer(page, '[role="dialog"] button', deadline, 'Save changes');
      const record = await eventually(deadline, () => [...writes.values()].find(row => row.status !== null),
        'the stock Save changes click did not complete PATCH /users/@me');
      result.patchStatus = record.status;
      result.exactInput = record.displayNameMatches;
      result.patchCount = writes.size;
      check(record.displayNameMatches && writes.size === 1, 'Save did not send exactly one intended profile write');
      const after = await readMe(config.target, token, userId);
      result.matchingReadback = after.global_name === MARKER;
      result.priorPreserved = after.global_name === before.global_name;
      result.unexpectedWrites = crossScopeWrites.size;
      check(crossScopeWrites.size === 0, 'another account, channel, or community write was observed');
      check(record.status === config.expected, 'the stock profile PATCH returned a different status');
      if (config.expected === 200) {
        check(result.matchingReadback, 'profile write did not persist to authenticated GET');
        await page.send('Page.reload');
        await eventually(deadline, async () => await evaluate(page, 'location.href===' + JSON.stringify(start)) &&
          await select(page, GEAR, 'return true;'), 'the stock client did not return after reload');
        await pointer(page, GEAR, deadline);
        await pointer(page, TAB, deadline);
        result.matchingReload = await eventually(deadline, () => select(page, INPUT,
          'return e.value===' + JSON.stringify(MARKER) + ';'), 'the stock profile displayed the old text after reload');
        check(crossScopeWrites.size === 0 && writes.size === 1, 'reload issued an unexpected write');
      } else {
        check(result.priorPreserved, 'the failed save unexpectedly changed the stored profile');
      }
      result.status = 'observed';
    });
  } catch (error) {
    result.reason = error instanceof CheckFailure ? error.message : 'local browser journey failed';
  }
  return result;
}

async function main() {
  const {values: args} = parseArgs({options: {
    reference: {type: 'string'}, candidate: {type: 'string'}, 'reference-fixture': {type: 'string'},
    'candidate-fixture': {type: 'string'}, 'candidate-status': {type: 'string', default: '200'},
    browser: {type: 'string', default: '/usr/bin/chromium'}, report: {type: 'string'},
  }});
  check(args.report && args.reference && args.candidate && args['reference-fixture'] && args['candidate-fixture'],
    'supply a new report, two disposable loopback origins, and private fixture files');
  const reference = testOrigin(args.reference);
  const candidate = testOrigin(args.candidate);
  check(reference.origin !== candidate.origin && ['200', '405'].includes(args['candidate-status']),
    'require distinct fixture origins and an expected candidate status of 200 or baseline 405');
  const file = await fs.open(args.report, 'wx', 0o600);
  try {
    const results = [];
    for (const [name, target, expected] of [['reference', reference, 200], ['candidate', candidate, Number(args['candidate-status'])]]) {
      results.push(await run({name, target, expected, fixture: await readFixture(args[name + '-fixture']),
        budget: 120000, executable: args.browser}));
    }
    const verified = results.every(row => row.status === 'observed') && results[0].browser === results[1].browser;
    await file.writeFile(JSON.stringify({verified, results}, null, 2) + '\n');
    if (!verified) process.exitCode = 1;
  } finally {
    await file.close();
  }
}

if (require.main === module) {
  main().catch(error => {
    console.error(error instanceof CheckFailure ? error.message : 'local profile fixture failed');
    process.exitCode = 1;
  });
}
