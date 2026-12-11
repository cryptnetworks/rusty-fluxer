// SPDX-License-Identifier: AGPL-3.0-or-later
'use strict';

const fs = require('node:fs/promises');
const {randomBytes} = require('node:crypto');
const {parseArgs} = require('node:util');
const {CheckFailure, check, evidence, urlOf, snowflake, eventually, evaluate, select, click, fill, signIn, withProfiles} =
  require('./stock_read_state_check.cjs');

const IDENTITY = '/instance/setup/account-identity';
const TOKEN_CHECKS = '/instance/setup/token-checks';
const CONFIG = '/admin/instance/config';
const OPERATOR_SETUP = '/admin/setup';
const OPERATOR_STATUS = '/admin/api/status';
const REGISTER = '/auth/register';
const AVAILABLE = '/auth/username-availability';
const RECOVERY = '/users/@me/recovery-kit';
const ME = '/users/@me';
const NAME = 'Rusty Wizard Verification';
const USER_AREA = '[data-flx="app.user-area.user-area-inner.user-name"]';
const ROUTES = [IDENTITY, TOKEN_CHECKS, CONFIG, REGISTER, AVAILABLE, RECOVERY, ME];
const STEPS = ['welcome', 'setup-token', 'sign-in-method', 'shared-usernames', 'email-delivery', 'account',
  'recovery-kit', 'name', 'branding', 'communities', 'direct-messages', 'personal-notes', 'registration',
  'push-relay', 'services', 'attachments', 'review', 'done', 'sign-in-to-finish'];
const fld = (suffix) => '[data-flx="app.self-hosted-setup-wizard-gate.' + suffix + '"]';

async function readCredentials(path, branch, suppliedByOperator) {
  try {
    const file = await fs.lstat(path);
    check(file.isFile() && file.size <= 4096 && (process.platform === 'win32' || (file.mode & 0o077) === 0),
      'credential file must be private');
    const value = JSON.parse((await fs.readFile(path, 'utf8')).replace(/^\uFEFF/, ''));
    check(/^[a-z][a-z0-9_]{2,31}$/.test(value.username) && typeof value.password === 'string' &&
      value.password.length >= 12 && value.password.length <= 128, 'use a synthetic account');
    check(suppliedByOperator || (typeof value.setupToken === 'string' && value.setupToken.length >= 16 &&
      value.setupToken.length <= 256 && value.setupToken.trim() === value.setupToken), 'setup token required');
    const emailMode = branch !== 'username';
    check(!emailMode || (typeof value.email === 'string' && /^[a-z0-9_.+-]+@[a-z0-9.-]+\.test$/.test(value.email)),
      'email branch requires a synthetic .test address');
    return {...value, login: emailMode ? value.email : value.username, tagged: branch === 'email-shared'};
  } catch {
    throw new CheckFailure('could not read a private disposable setup credential file');
  }
}

async function settings() {
  const {values: args} = parseArgs({options: {
    base: {type: 'string'}, host: {type: 'string'}, credentials: {type: 'string'}, browser: {type: 'string'},
    'operator-port': {type: 'string'},
    branch: {type: 'string', default: 'username'}, phase: {type: 'string', default: 'setup'},
    registration: {type: 'string', default: 'closed'},
    timeout: {type: 'string', default: '150000'}, help: {type: 'boolean'},
  }});
  if (args.help) {
    console.log('Usage: node stock_setup_check.cjs --base http://127.0.0.1:<port> --credentials <private.json>' +
      ' [--phase setup|identity|enroll|resume|sign-in] [--branch username|email-unique|email-shared]' +
      ' [--registration closed|open] [--host wizard.example.test] [--operator-port 18383]' +
      ' [--timeout 150000] [--browser <chrome>]');
    console.log('Use only disposable Compose data on a port from 18300 through 18999. The setup, identity and enroll phases' +
      ' modify the test instance and expect an unclaimed, token-protected installation. An optional fictional host' +
      ' is mapped to 127.0.0.1 inside the disposable Chrome process and must be the configured relay origin.' +
      ' With a private operator port, Chrome issues the token through /admin/setup and verifies the panel after setup.');
    return null;
  }
  const target = urlOf(args.base);
  check(target?.protocol === 'http:' && target.hostname === '127.0.0.1' && Number(target.port) >= 18300 &&
    Number(target.port) <= 18999 && target.pathname === '/' && !target.username && !target.password &&
    !target.search && !target.hash, 'use a disposable numeric loopback origin on a port from 18300 through 18999');
  if (args.host) {
    check(/^[a-z0-9-]+\.(?:localhost|(?:[a-z0-9-]+\.)*test)$/.test(args.host), 'use a fictional local test host');
    target.hostname = args.host;
  }
  let operator;
  if (args['operator-port'] !== undefined) {
    const rawPort = args['operator-port'];
    check(/^18[3-9][0-9]{2}$/.test(rawPort) && rawPort !== target.port, 'use a separate disposable loopback operator port');
    operator = new URL('http://127.0.0.1:' + rawPort);
  }
  check(['username', 'email-unique', 'email-shared'].includes(args.branch), 'choose a supported branch to probe');
  check(['setup', 'identity', 'enroll', 'resume', 'sign-in'].includes(args.phase), 'choose a defined disposable wizard phase');
  check(['closed', 'open'].includes(args.registration), 'choose closed or open registration for the disposable project');
  const budget = Number(args.timeout);
  check(Number.isSafeInteger(budget) && budget >= 10000 && budget <= 240000, 'timeout must be 10000 through 240000 ms');
  const executable = args.browser || (process.platform === 'win32'
    ? 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe' : '/usr/bin/google-chrome');
  check(await fs.stat(executable).then((file) => file.isFile(), () => false), 'Chrome executable unavailable');
  const account = await readCredentials(args.credentials, args.branch, Boolean(operator) || ['resume', 'sign-in'].includes(args.phase));
  return {target, operator, account, branch: args.branch, phase: args.phase, registration: args.registration, budget, executable,
    mode: args.branch === 'username' ? 'username' : 'email', style: account.tagged ? 'random' : 'none',
    profilePrefix: 'rusty-wizard-chrome-', watch: {route: (route) => ROUTES.includes(route), events: [],
      captureDiscovery: true, sessionRoutes: [REGISTER], project: capture(account)}};
}

function safeCode(value) {
  return typeof value === 'string' && /^[A-Z][A-Z0-9_]{0,70}$/.test(value) ? value : undefined;
}

function capture(account) {
  return (direction, route, body) => {
    if (!body || typeof body !== 'object') return null;
    if (direction === 'request') {
      if (route === TOKEN_CHECKS || route === IDENTITY || route === REGISTER) {
        return {mode: body.mode, tagStyle: body.tag_style, tokenMatches: body.setup_token === account.setupToken,
          tokenPresent: typeof body.setup_token === 'string' && body.setup_token.length > 0,
          syntheticUser: body.username === account.username, syntheticEmail: body.email === account.email,
          hasPassword: body.password === account.password, consent: body.consent,
          ...(body.date_of_birth ? {hasDateOfBirth: /^\d{4}-\d{2}-\d{2}$/.test(body.date_of_birth)} : {})};
      }
      if (route === RECOVERY) return {hasPassword: body.password === account.password};
      if (route === CONFIG) return {namedInstance: body.app_public?.branding?.product_name === NAME};
      return null;
    }
    if (route === '/.well-known/fluxer') {
      const setup = body.app_public?.setup;
      return {configured: setup?.configured, locked: setup?.account_identity_locked,
        lockReason: setup?.account_identity_lock_reason, tokenRequired: setup?.setup_token_required,
        productName: body.app_public?.branding?.product_name, accountIdentity: body.features?.account_identity,
        registration: body.registration?.mode};
    }
    const error = safeCode(body.code);
    if (error) {
      return {error, errors: Array.isArray(body.errors) ? body.errors.flatMap((field) =>
        field.path === 'setup_token' ? [safeCode(field.code)] : []) : []};
    }
    if (route === IDENTITY) return {mode: body.mode, tagStyle: body.tag_style};
    if (route === REGISTER) return {created: snowflake(body.user_id), session: typeof body.token === 'string'};
    if (route === AVAILABLE) return {available: body.available};
    if (route === RECOVERY) return {hasKit: body.has_recovery_kit, keyFormat:
      typeof body.recovery_key === 'string' && /^[A-Z0-9]{4}(?:-[A-Z0-9]{4}){7}$/i.test(body.recovery_key),
    timestamp: Number.isFinite(Date.parse(body.created_at))};
    if (route === ME) return {syntheticUser: body.username === account.username};
    if (route === CONFIG) {
      return {mode: body.account_identity?.mode, tagStyle: body.account_identity?.tag_style,
        configured: body.app_public?.setup?.configured, productName: body.app_public?.branding?.product_name,
        themeColor: body.app_public?.branding?.theme_color, registration: body.registration?.mode,
        disabledDms: body.policy?.direct_messages_disabled, personalNotes: body.policy?.personal_notes_enabled,
        singleCommunity: body.policy?.single_community_enabled, pushRelay: body.push_relay?.relay_consent_accepted,
        attachmentDecay: body.media?.attachment_decay?.enabled ?? body.media?.attachment_decay?.effective?.enabled};
    }
    return null;
  };
}

function seen(state, name) {
  return select(state.page, fld(name + '-step'), 'return true;');
}

async function step(state, name, deadline) {
  await eventually(deadline, () => seen(state, name), 'stock wizard did not show the ' + name + ' step');
  const progress = await select(state.page, '[role="progressbar"]', [
    'const value = e.getAttribute("aria-valuetext");',
    'return /^Step [0-9]+ of [0-9]+$/i.test(value ?? "") ? value : false;',
  ].join(' '));
  evidence('wizard-step', {step: name, ...(progress ? {progress} : {})});
}

function next(state, deadline) {
  return click(state.page, fld('next-button'), deadline, 'stock wizard Continue or Finish button was unavailable');
}

async function typeInto(state, selector, value, deadline, label) {
  await eventually(deadline, () => fill(state.page, selector, value), 'stock wizard was missing the ' + label + ' field');
}

async function choose(state, name, label, deadline) {
  const control = '[role="radio"]';
  const labelClass = '[data-flx="ui.radio-group.radio-group.radio-option-item.label-text"]';
  await eventually(deadline, () => select(state.page, fld(name + '-step'), [
    'const radio = [...e.querySelectorAll(' + JSON.stringify(control) + ')].find((radio) => !radio.disabled &&',
    'radio.querySelector(' + JSON.stringify(labelClass) + ')?.textContent.trim() === ' + JSON.stringify(label) + ');',
    'if (!radio) return false; radio.click(); return true;',
  ].join(' ')), 'stock wizard could not choose the ' + name + ' option');
}

async function received(state, route, method, after, status, deadline) {
  const exchange = await eventually(deadline, () => state.requests.slice(after).find((entry) =>
    entry.route === route && entry.method === method && typeof entry.status === 'number'),
  'stock wizard did not send ' + method + ' ' + route);
  evidence('wizard-http', {method, route, status: exchange.status, authorized: exchange.auth});
  const expected = Array.isArray(status) ? status : [status];
  check(expected.includes(exchange.status), 'stock wizard ' + method + ' ' + route + ' returned HTTP ' + exchange.status +
    ' instead of ' + expected.join(' or ') + (exchange.response?.error ? ' (' + exchange.response.error + ')' : ''));
  return exchange;
}

async function identityDenial(state, config, status, code) {
  const result = await evaluate(state.page, [
    '(async () => {const response = await fetch(' + JSON.stringify('/api/v1' + IDENTITY) + ', {method:"PUT",',
    'redirect:"error", headers:{"content-type":"application/json"}, body:' +
      JSON.stringify(JSON.stringify({mode: config.mode, tag_style: config.style})) + '});',
    'const body = await response.json().catch(() => ({})); return {status: response.status, expected: body.code === ' +
      JSON.stringify(code) + ' || body.errors?.some(({path,code}) => path === "setup_token" && code === ' +
      JSON.stringify(code) + ')};})()',
  ].join(' '));
  check(result?.status === status && result.expected, 'identity write without a token returned HTTP ' +
    (result?.status ?? 'unknown') + ' instead of the expected ' + status + ' contract');
  evidence('wizard-denied', {route: IDENTITY, status, code, browserProbe: true});
}

async function rejectedWrite(state, route, method, data, {status, code, token}, deadline) {
  const from = state.requests.length;
  const headers = {'content-type': 'application/json'};
  if (token) headers.Authorization = token;
  await evaluate(state.page, 'fetch(' + JSON.stringify('/api/v1' + route) + ',' + JSON.stringify({
    method, headers, redirect: 'error', body: JSON.stringify(data),
  }) + ').then(response => response.status)');
  const result = await received(state, route, method, from, status, deadline);
  check(result.auth === Boolean(token) && result.response?.error === code, 'stock setup did not retain the ' + code + ' denial');
  evidence('wizard-denied', {route, status, code, browserProbe: true});
}

async function begin(state, config, deadline) {
  const navigation = await state.page.send('Page.navigate', {url: config.target.origin + '/channels/@me'});
  check(!navigation.errorText, 'stock wizard entry page failed to navigate');
  await step(state, 'welcome', deadline);
  await eventually(deadline, () => state.discoveryPublic.some(({configured, tokenRequired}) =>
    configured === false && tokenRequired === true), 'fresh discovery did not advertise an unconfigured token-protected setup');
  await identityDenial(state, config, 400, 'SETUP_TOKEN_REQUIRED');
  await next(state, deadline);
  await step(state, 'setup-token', deadline);

  const input = 'input' + fld('setup-token-input') + ',' + fld('setup-token-input') + ' input';
  const negativeFrom = state.requests.length;
  await typeInto(state, input, randomBytes(24).toString('hex'), deadline, 'setup token');
  await next(state, deadline);
  const bad = await received(state, TOKEN_CHECKS, 'POST', negativeFrom, 400, deadline);
  check(!bad.auth && bad.data?.tokenPresent && !bad.data.tokenMatches && bad.response?.errors?.includes('SETUP_TOKEN_INVALID'),
    'invalid synthetic setup token did not receive the pinned field error');
  check(await seen(state, 'setup-token'), 'invalid setup token advanced the wizard');
  const validFrom = state.requests.length;
  await typeInto(state, input, config.account.setupToken, deadline, 'setup token');
  await next(state, deadline);
  const good = await received(state, TOKEN_CHECKS, 'POST', validFrom, 204, deadline);
  check(!good.auth && good.data?.tokenMatches, 'setup browser did not submit the operator token');

  await step(state, 'sign-in-method', deadline);
  await choose(state, 'sign-in-method', config.mode === 'username' ? 'With a username' : 'With an email address', deadline);
  const identityFrom = state.requests.length;
  await next(state, deadline);
  if (config.mode === 'email') {
    await step(state, 'shared-usernames', deadline);
    await choose(state, 'shared-usernames', config.style === 'none' ? 'No, every username is unique' : 'Yes, with a number after it', deadline);
    await next(state, deadline);
  }
  const exchange = await received(state, IDENTITY, 'PUT', identityFrom, 200, deadline);
  check(!exchange.auth && exchange.data?.tokenMatches && exchange.data.mode === config.mode &&
    exchange.data.tagStyle === config.style && exchange.response?.mode === config.mode && exchange.response.tagStyle === config.style,
  'stock wizard did not save the selected identity semantics');
  if (config.mode === 'email') {
    await step(state, 'email-delivery', deadline);
    if (config.phase !== 'identity') {
      await choose(state, 'email-delivery', 'Not yet', deadline);
      await next(state, deadline);
    }
  }
  if (config.mode === 'username' || config.phase !== 'identity') await step(state, 'account', deadline);
  evidence('wizard-identity', {branch: config.branch, tokenProtected: true, wiredFromStockUi: true});
}

async function selectBirthDate(state, deadline) {
  const date = '[data-flx="auth.flow.date-of-birth-field.fieldset"]';
  if (!await select(state.page, date, 'return true;')) return false;
  for (const [field, value] of [['month', 'January'], ['day', '1'], ['year', '1995']]) {
    const input = '[data-flx="auth.flow.date-of-birth-field.' + field + '-field"] input';
    await typeInto(state, input, value, deadline, 'birth ' + field);
    await eventually(deadline, async () => {
      if (await select(state.page, input, 'return e.value === ' + JSON.stringify(value) +
        ' && e.getAttribute("aria-expanded") === "false";')) return true;
      return select(state.page, 'body', [
        'const option = [...e.querySelectorAll("[role=option]")].find((row) => row.getClientRects().length &&',
        'row.textContent.trim() === ' + JSON.stringify(value) + ');',
        'if (!option) return false; option.click(); return true;',
      ].join(' '));
    }, 'stock wizard did not select the synthetic birth ' + field);
  }
  return true;
}

async function register(state, config, deadline) {
  const form = fld('account-step') + ' form ';
  await eventually(deadline, async () => {
    check(!await select(state.page, '[data-flx="auth.flow.auth-register-form-core.closed-notice"]', 'return true;'),
      'stock first-owner form reported that registration is closed');
    return select(state.page, form + 'input[name=username]', 'return true;');
  }, 'stock first-owner registration form did not expose a username');
  if (config.mode === 'email') await typeInto(state, form + 'input[name=email]', config.account.email, deadline, 'email');
  const availabilityFrom = state.requests.length;
  await typeInto(state, form + 'input[name=username]', config.account.username, deadline, 'username');
  if (config.style === 'none') {
    const available = await received(state, AVAILABLE, 'GET', availabilityFrom, 200, deadline);
    check(available.response?.available === true, 'stock wizard could not confirm the synthetic username is available');
  }
  for (const name of ['password', 'confirm_password']) {
    await typeInto(state, form + 'input[name=' + name + ']', config.account.password, deadline, 'password');
  }
  const hasDateOfBirth = await selectBirthDate(state, deadline);
  const from = state.requests.length;
  await click(state.page, fld('create-account-button'), deadline, 'stock wizard Create account button remained unavailable');
  const response = await received(state, REGISTER, 'POST', from, 200, deadline);
  check(!response.auth && response.data?.tokenMatches && response.data.syntheticUser && response.data.hasPassword &&
    response.data.consent === true && (!hasDateOfBirth || response.data.hasDateOfBirth) &&
    (config.mode === 'username' || response.data.syntheticEmail) && response.response?.created && response.response.session,
  'stock registration did not create an authentic session for the synthetic first account');
  const configRead = await received(state, CONFIG, 'GET', from, 200, deadline);
  check(configRead.auth && configRead.response?.mode === config.mode && configRead.response.tagStyle === config.style &&
    configRead.response.configured === false, 'the newly created owner did not load authenticated instance configuration');
  const ready = await eventually(deadline, () => state.sockets.find((socket) => socket.upgraded && socket.hello && socket.identify &&
    state.userId && socket.ready?.user?.id === state.userId), 'the new stock owner did not reach a live Gateway READY');
  check(ready.ready.user.username === config.account.username, 'Gateway READY belongs to a different account');
  evidence('wizard-owner', {authenticatedConfig: true, gatewayReady: true, birthDateCollected: hasDateOfBirth});
}

async function recovery(state, config, deadline, resumed = false) {
  await step(state, 'recovery-kit', deadline);
  const current = await received(state, RECOVERY, 'GET', 0, 200, deadline);
  check(current.auth && typeof current.response?.hasKit === 'boolean', 'stock recovery status was not authenticated');
  const from = state.requests.length;
  await click(state.page, fld('recovery-kit-create'), deadline, 'stock recovery kit creation button was unavailable');
  if (current.response.hasKit) {
    await eventually(deadline, () => select(state.page, '[data-flx="app.confirm-modal.button.primary-click"]',
      'if (e.innerText.trim() !== "Create a new kit") return false; e.click(); return true;'),
    'stock recovery replacement confirmation did not appear');
  }
  let result = await received(state, RECOVERY, 'POST', from, resumed ? 403 : [200, 403], deadline);
  if (result.status === 403) {
    check(result.auth && !result.data?.hasPassword && result.response?.error === 'SUDO_MODE_REQUIRED',
      'stock recovery kit did not require renewed password proof');
    const proofFrom = state.requests.length;
    const password = '[data-flx="auth.sudo-verification-modal.input.password"]';
    await typeInto(state, 'input' + password + ',' + password + ' input', config.account.password, deadline, 'recovery proof');
    await click(state.page, '[data-flx="auth.sudo-verification-modal.button.submit"]', deadline,
      'stock recovery verification modal could not submit the password');
    result = await received(state, RECOVERY, 'POST', proofFrom, 200, deadline);
    evidence('wizard-recovery-proof', {stockPasswordPrompt: true, retryHttp: 200});
  }
  check(result.auth && result.data?.hasPassword && result.response?.keyFormat && result.response.timestamp,
    'stock recovery kit creation did not return the real one-time key format and timestamp');
  await click(state.page, 'label:has([data-flx="auth.recovery-kit-modal.acknowledge-label"])', deadline,
    'stock recovery kit modal did not show its save acknowledgement');
  await click(state.page, '[data-flx="auth.recovery-kit-modal.button.done"]', deadline,
    'stock recovery kit modal could not confirm the synthetic key was saved');
  await eventually(deadline, () => select(state.page, fld('recovery-kit-saved'), 'return true;'),
    'stock wizard did not confirm saved recovery kit');
  await next(state, deadline);
}

async function review(state, config, deadline) {
  await step(state, 'name', deadline);
  const name = 'input' + fld('name-input') + ',' + fld('name-input') + ' input';
  await eventually(deadline, async () => {
    if (await select(state.page, name, 'return e.value === ' + JSON.stringify(NAME) + ';')) return true;
    await fill(state.page, name, NAME);
    return false;
  }, 'stock wizard did not retain the typed instance name');
  let from = state.requests.length;
  await next(state, deadline);
  const named = await received(state, CONFIG, 'PATCH', from, 200, deadline);
  check(named.auth && named.data?.namedInstance && named.response?.productName === NAME && named.response.configured === false,
    'instance name did not persist before completion');

  await step(state, 'branding', deadline);
  from = state.requests.length;
  await next(state, deadline);
  const branded = await received(state, CONFIG, 'PATCH', from, 200, deadline);
  check(branded.auth && branded.response?.themeColor === null, 'stock wizard did not save default theming');

  for (const [name, choice] of [['communities', 'Many communities'], ['direct-messages', 'Yes'],
    ['personal-notes', 'No'], ['registration', config.registration === 'open' ? 'Anyone' : 'Only people you invite'],
    ['push-relay', 'Not now']]) {
    await step(state, name, deadline);
    await choose(state, name, choice, deadline);
    await next(state, deadline);
  }
  await step(state, 'services', deadline);
  await next(state, deadline);
  await step(state, 'attachments', deadline);
  await choose(state, 'attachments', 'No, keep everything', deadline);
  from = state.requests.length;
  await next(state, deadline);
  const attached = await received(state, CONFIG, 'PATCH', from, 200, deadline);
  check(attached.auth && attached.response?.attachmentDecay === false, 'stock wizard attachment-retention setting did not persist');

  await step(state, 'review', deadline);
  check(await select(state.page, fld('summary'), 'return e.innerText.includes(' + JSON.stringify(NAME) + ');'),
    'stock review did not show the chosen instance name');
  from = state.requests.length;
  await next(state, deadline);
  const finished = await received(state, CONFIG, 'PATCH', from, 200, deadline);
  check(finished.auth && finished.response?.configured === true && finished.response.productName === NAME &&
    finished.response.mode === config.mode && finished.response.tagStyle === config.style &&
    finished.response.registration === config.registration && finished.response.disabledDms === false &&
    finished.response.personalNotes === false && finished.response.singleCommunity === false &&
    finished.response.pushRelay === false && finished.response.attachmentDecay === false,
  'stock finish did not return the persisted supported instance settings');
  await step(state, 'done', deadline);
  await click(state.page, fld('done-open'), deadline, 'stock wizard Open instance button was unavailable');
  await eventually(deadline, () => select(state.page, USER_AREA, 'return Boolean(e.textContent.trim());'),
    'stock finished wizard did not open the signed-in chat shell');
  await identityDenial(state, config, 409, 'ACCOUNT_IDENTITY_LOCKED');
  check(typeof state.token === 'string', 'browser authentication was lost before verifying the configuration lock');
  await rejectedWrite(state, CONFIG, 'PATCH', {app_public: {setup: {configured: false}}},
    {status: 409, code: 'ACCOUNT_IDENTITY_LOCKED', token: state.token}, deadline);
  if (config.account.setupToken) {
    const username = 'wizard_replay_' + randomBytes(4).toString('hex');
    const replay = {username, password: config.account.password + '-replay', consent: true,
      theme: 'dark', date_of_birth: '1995-01-01', setup_token: config.account.setupToken};
    if (config.mode === 'email') replay.email = username + '@fixture.test';
    await rejectedWrite(state, REGISTER, 'POST', replay, {status: 403, code: 'REGISTRATION_CLOSED'}, deadline);
  }
  evidence('wizard-finished', {configurationPersisted: true, signedInChatVisible: true, registration: config.registration});
}

async function setup(config) {
  await withProfiles({...config, autoSignIn: false}, ['setup'], async ([state], deadline) => {
    try {
      await begin(state, config, deadline);
      if (config.phase === 'identity') return;
      await register(state, config, deadline);
      if (config.phase === 'enroll') {
        await step(state, config.mode === 'username' ? 'recovery-kit' : 'name', deadline);
        evidence('wizard-enrolled', {ownerPersisted: true, wizardUnfinished: true});
        return;
      }
      if (config.mode === 'username') await recovery(state, config, deadline);
      await review(state, config, deadline);
    } catch (error) {
      const visible = [];
      for (const name of STEPS) if (await seen(state, name)) visible.push(name);
      evidence('wizard-stopped', {visible, discovery: state.discovery, traffic: state.requests.slice(-12).map(({route, method, status}) =>
        ({route, method, status}))});
      throw error;
    }
  });
}

async function resumeSetup(config) {
  await withProfiles({...config, autoSignIn: false}, ['resume'], async ([state], deadline) => {
    const navigation = await state.page.send('Page.navigate', {url: config.target.origin + '/channels/@me'});
    check(!navigation.errorText, 'stock unfinished wizard entry page failed');
    await step(state, 'welcome', deadline);
    await eventually(deadline, () => state.discoveryPublic.some(({configured, locked, lockReason, tokenRequired}) =>
      configured === false && locked === true && lockReason === 'admin_exists' && tokenRequired === false),
    'unfinished setup did not preserve the first-owner lock with token issuance closed');
    await identityDenial(state, config, 409, 'ACCOUNT_IDENTITY_LOCKED');
    await next(state, deadline);
    await step(state, 'sign-in-to-finish', deadline);
    const from = state.requests.length;
    await next(state, deadline);
    await signIn(state, {...config, navigateToLogin: false,
      signedInSelector: fld(config.mode === 'username' ? 'recovery-kit-step' : 'name-step')}, deadline);
    const loaded = await received(state, CONFIG, 'GET', from, 200, deadline);
    check(loaded.auth && loaded.response?.mode === config.mode && loaded.response.configured === false,
      'the stock owner login did not resume authenticated setup');
    evidence('wizard-resume', {identityLocked: true, stockSignInToFinish: true, authenticatedConfiguration: true});
    if (config.mode === 'username') await recovery(state, config, deadline, true);
    await review(state, config, deadline);
  });
}

async function authenticatedRead(state, route, checkBody) {
  check(typeof state.token === 'string', 'fresh login did not expose a local disposable session for verification');
  const result = await evaluate(state.page, [
    '(async () => {const response = await fetch(' + JSON.stringify('/api/v1' + route) + ', {redirect:"error", headers:',
    '{Authorization:' + JSON.stringify(state.token) + '}}); if (response.status !== 200) return false;',
    'const body = await response.json(); return ' + checkBody + ';})()',
  ].join(' '));
  check(result, 'browser-issued session could not verify ' + route);
}

async function signInAfterSetup(config) {
  await withProfiles(config, ['signed-in'], async ([state], deadline) => {
    const discovery = await eventually(deadline, () => state.discoveryPublic.find(({configured}) => configured === true),
      'the fresh sign-in profile did not observe configured discovery');
  check(discovery.locked !== false && (discovery.lockReason === undefined || discovery.lockReason === 'setup_configured') &&
      discovery.tokenRequired !== true && discovery.registration === config.registration &&
      discovery.accountIdentity === config.mode && discovery.productName === NAME, 'fresh discovery did not retain the closed setup and chosen identity');
    check(!await seen(state, 'welcome') && !await seen(state, 'done'), 'fresh sign-in re-entered the closed wizard');
    const stockRead = state.requests.find(({route, method, status, auth, response}) =>
      route === ME && method === 'GET' && status === 200 && auth && response?.syntheticUser);
    if (!stockRead) {
      // Some stock boot paths take the current user directly from READY.
      // Confirm that the same browser-issued session can read the API account.
      await authenticatedRead(state, ME, 'body.username === ' + JSON.stringify(config.account.username));
    }
    if (config.mode === 'username') await authenticatedRead(state, RECOVERY,
      'body.has_recovery_kit === true && Number.isFinite(Date.parse(body.created_at)) && !Object.hasOwn(body, "recovery_key")');
    evidence('wizard-fresh-sign-in', {branch: config.branch, configured: true, setupLocked: true,
      signedInShell: true, authenticatedRead: true, stockIssuedRead: Boolean(stockRead),
      ...(config.mode === 'username' ? {recoveryKitPersisted: true} : {})});
  });
}

function withOperator(config, side, operation) {
  return withProfiles({...config, target: config.operator, autoSignIn: false,
    watch: {route: (route) => route === OPERATOR_SETUP || route === OPERATOR_STATUS}},
    [side], async ([state], deadline) => operation(state, deadline));
}

async function issueOperatorToken(config) {
  await withOperator(config, 'operator-setup', async (state, deadline) => {
    const {page} = state;
    const setup = await page.send('Page.navigate', {url: config.operator.origin + OPERATOR_SETUP});
    check(!setup.errorText, 'private operator setup did not open in Chrome');
    const issue = 'form[action="/admin/setup"] button[type="submit"]';
    const from = state.requests.length;
    await click(page, issue, deadline, 'private operator setup did not offer the token issuance form');
    await received(state, OPERATOR_SETUP, 'POST', from, 200, deadline);
    config.account.setupToken = await eventually(deadline, () => select(page, '#setup-token',
      'const value = e.textContent.trim(); return value.length >= 16 && value.length <= 256 ? value : false;'),
    'private operator setup did not render the one-time token');
    evidence('operator-setup', {issuedThroughPrivateForm: true, freshProfile: true});
  });
}

async function verifyOperatorPanel(config) {
  await withOperator(config, 'operator-sign-in', async (state, deadline) => {
    const {page} = state;
    const setup = await page.send('Page.navigate', {url: config.operator.origin + OPERATOR_SETUP});
    check(!setup.errorText, 'locked private operator setup did not open in Chrome');
    await eventually(deadline, () => select(page, 'main', [
      'return e.innerText.includes("Setup is locked") && !e.querySelector("#setup-token")',
      '&& !e.querySelector(' + JSON.stringify('form[action="/admin/setup"]') + ');',
    ].join(' ')), 'private operator setup did not visibly lock after account creation');
    const statusFrom = state.requests.length;
    await page.send('Page.navigate', {url: config.operator.origin + OPERATOR_STATUS});
    const denied = await received(state, OPERATOR_STATUS, 'GET', statusFrom, 401, deadline);
    check(!denied.auth, 'private operator denial must be an unauthenticated navigation');
    const login = await page.send('Page.navigate', {url: config.operator.origin + '/admin/login'});
    check(!login.errorText, 'private operator login did not open in Chrome');
    const form = 'form[action="/admin/login"] ';
    await typeInto({page}, form + 'input[name=username]', config.account.username, deadline, 'operator username');
    await typeInto({page}, form + 'input[name=password]', config.account.password, deadline, 'operator password');
    await click(page, form + 'button[type=submit]', deadline, 'private operator login button was unavailable');
    const loggedIn = await eventually(deadline, () => select(page, 'main', [
      'return e.querySelector("h1")?.innerText === "Operator status" && e.innerText.includes("PostgreSQL")',
      '&& e.innerText.includes("Ready") && e.querySelector("strong")?.innerText === ' + JSON.stringify(config.account.username) + ';',
    ].join(' ')), 'setup owner did not reach the live private operator status');
    check(loggedIn, 'live private operator status unavailable');
    await click(page, 'a[href="/admin/instance-config"]', deadline, 'private operator configuration link was unavailable');
    await eventually(deadline, () => select(page, 'main', [
      'const data = [...e.querySelectorAll("dt")];',
      'return e.querySelector("h1")?.innerText === "Runtime configuration" &&',
      'data.some(label => label.innerText === "Database connection TLS" && label.nextElementSibling?.innerText === "On")',
      '&& data.some(label => label.innerText === "Applied schema migrations" &&',
      'Number(label.nextElementSibling?.innerText.replaceAll(",", "")) >= 15);',
    ].join(' ')), 'private operator configuration did not load live TLS and migration status');
    await click(page, 'form[action="/admin/logout"] button[type="submit"]', deadline, 'private operator sign out was unavailable');
    await eventually(deadline, () => select(page, form + 'input[name=username]', 'return true;'),
      'private operator sign out did not return to the login page');
    evidence('operator-panel', {setupLocked: true, unauthorizedStatus: denied.status, configuredOwnerSignIn: true,
      liveDatabaseConfiguration: true, signedOut: true});
  });
}

settings().then(async (config) => {
  if (!config) return;
  if (['setup', 'identity', 'enroll'].includes(config.phase)) {
    if (config.operator) await issueOperatorToken(config);
    await setup(config);
  } else if (config.phase === 'resume') {
    await resumeSetup(config);
  }
  if (['setup', 'resume', 'sign-in'].includes(config.phase)) {
    await signInAfterSetup(config);
    if (config.operator) await verifyOperatorPanel(config);
  }
}).catch((error) => {
  evidence('blocked', {reason: error instanceof CheckFailure ? error.message : 'local stock setup probe failed'});
  process.exitCode = 1;
});
