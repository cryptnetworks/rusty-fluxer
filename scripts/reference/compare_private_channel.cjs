// SPDX-License-Identifier: AGPL-3.0-or-later
'use strict';

const fs = require('node:fs');
const {parseArgs} = require('node:util');
const {setTimeout: delay} = require('node:timers/promises');

const roles = ['owner', 'member', 'outsider'];
const features = 'view_channel_members_permission,channel_threads,stage_channels';
const timeout = 7_000;

function loopback(value, protocol) {
  const url = new URL(value);
  if (url.protocol !== protocol || url.hostname !== '127.0.0.1' ||
      !url.port || url.username || url.password || url.hash || (protocol === 'http:' && url.search)) {
    throw Error('Use a numeric IPv4 loopback URL with an explicit port.');
  }
  return url.href;
}

async function request(base, method, path, token, body) {
  const response = await fetch(base + path, {
    method, redirect: 'error', signal: AbortSignal.timeout(timeout),
    headers: {
      accept: 'application/json',
      'x-fluxer-features': features,
      ...(token ? {authorization: token} : {}),
      ...(body === undefined ? {} : {'content-type': 'application/json'}),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await response.text();
  return {status: response.status, body: text ? JSON.parse(text) : null};
}

class Gateway {
  constructor(url, token) {
    this.socket = new WebSocket(url);
    this.frames = [];
    this.heartbeat = undefined;
    this.socket.addEventListener('message', ({data}) => {
      let frame;
      try {
        frame = JSON.parse(data);
      } catch {
        this.socket.close(4000);
        return;
      }
      this.sequence = frame.s ?? this.sequence;
      this.frames.push(frame);
      if (frame.op === 10) {
        this.send(2, {token, flags: 28, properties: {os: 'windows', browser: 'Chrome', device: 'Chrome'}});
        this.heartbeat = setInterval(() => this.send(1, this.sequence ?? null), frame.d.heartbeat_interval);
      } else if (frame.op === 1) {
        this.send(1, this.sequence ?? null);
      }
    });
    this.socket.addEventListener('close', () => clearInterval(this.heartbeat));
  }

  send(op, d) {
    if (this.socket.readyState === WebSocket.OPEN) this.socket.send(JSON.stringify({op, d}));
  }

  async wait(match, from = 0) {
    const end = Date.now() + timeout;
    while (Date.now() < end && this.socket.readyState !== WebSocket.CLOSED) {
      const result = this.frames.slice(from).find(match);
      if (result) return result;
      await delay(30);
    }
    return undefined;
  }

  close() {
    clearInterval(this.heartbeat);
    this.socket.close();
  }
}

function normalized(value, aliases, key = '') {
  if (Array.isArray(value)) return value.map((entry) => normalized(entry, aliases));
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.keys(value).sort().map((field) => [field, normalized(value[field], aliases, field)]));
  }
  if (typeof value !== 'string') return value;
  if (aliases.has(value)) return aliases.get(value);
  if (['timestamp', 'edited_timestamp'].includes(key)) return '[generated time]';
  return value;
}

async function exercise(base, gateway, seed, runId) {
  const report = {assertions: {}, http: {}, gateway: {}};
  const {guildId, adminRoleId} = seed;
  const guild = '/guilds/' + guildId;
  const channelName = 'forge-private-' + runId;
  const sockets = {};
  const tokens = {};
  const aliases = new Map([[channelName, '[private channel name]']]);
  const check = (label, value) => { report.assertions[label] = Boolean(value); };
  let channelId;
  let step = 'login';

  async function observed(label, method, path, role, body) {
    step = label;
    const response = await request(base, method, path, tokens[role], body);
    report.http[label] = response;
    return response;
  }

  async function rights(label, role, visible) {
    const deniedStatus = role === 'outsider' ? 403 : 404;
    const deniedCode = role === 'outsider' ? 'MISSING_PERMISSIONS' : 'UNKNOWN_CHANNEL';
    const discovery = await observed(label + '-list', 'GET', guild + '/channels', role);
    if (Array.isArray(discovery.body)) {
      discovery.body = discovery.body.filter(({id}) => id === channelId);
    }
    check(label + '-list', role === 'outsider' ? discovery.status === 403 && discovery.body?.code === deniedCode :
      discovery.status === 200 && Array.isArray(discovery.body) &&
      (discovery.body.length === 1) === visible);
    const detail = await observed(label + '-detail', 'GET', '/channels/' + channelId, role);
    check(label + '-detail', visible ? detail.status === 200 : detail.status === deniedStatus && detail.body?.code === deniedCode);
    const history = await observed(label + '-history', 'GET', '/channels/' + channelId + '/messages?limit=5', role);
    check(label + '-history', visible ? history.status === 200 : history.status === deniedStatus && history.body?.code === deniedCode);
    if (!visible) {
      const denied = await observed(label + '-send', 'POST', '/channels/' + channelId + '/messages', role,
        {content: 'Denied private-channel test'});
      check(label + '-send', denied.status === deniedStatus && denied.body?.code === deniedCode);
    }
    return history.body;
  }

  function positions() {
    return Object.fromEntries(roles.map((role) => [role, sockets[role].frames.length]));
  }

  async function record(label, start, expected, messageId) {
    const target = (frame) => messageId ? frame.t === 'MESSAGE_CREATE' && frame.d.id === messageId :
      ['CHANNEL_CREATE', 'CHANNEL_UPDATE', 'CHANNEL_DELETE'].includes(frame.t) && frame.d.id === channelId;
    await Promise.all(Object.keys(expected).map((role) => sockets[role].wait(
      (frame) => target(frame) && frame.t === expected[role].at(-1), start[role])));
    await delay(750);
    for (const role of roles) {
      const seen = sockets[role].frames.slice(start[role]).filter(target).map(({t, d}) => ({t, d}));
      report.gateway[label + '-' + role] = seen;
      check(label + '-' + role, seen.map(({t}) => t).join() === (expected[role] || []).join());
    }
  }

  async function send(label, role, audience) {
    const start = positions();
    const response = await observed(label, 'POST', '/channels/' + channelId + '/messages', role,
      {content: 'Private channel oracle ' + label, allowed_mentions: {parse: []}});
    check(label + '-accepted', response.status === 200 && response.body.channel_id === channelId);
    if (!response.body?.id) throw Error('Message POST returned no ID.');
    aliases.set(response.body.id, '[' + label + ' ID]');
    const expected = Object.fromEntries(audience.map((viewer) => [viewer, ['MESSAGE_CREATE']]));
    await record(label, start, expected, response.body.id);
    return response.body.id;
  }

  try {
    for (const role of roles) {
      const result = await request(base, 'POST', '/auth/login', undefined,
        {login: seed[role].username, password: seed[role].password});
      if (result.status !== 200 || typeof result.body?.token !== 'string') throw Error('Fixture login failed.');
      tokens[role] = result.body.token;
      sockets[role] = new Gateway(gateway, tokens[role]);
    }
    const ready = await Promise.all(roles.map((role) => sockets[role].wait((frame) => frame.t === 'READY')));
    for (const [i, role] of roles.entries()) {
      check('ready-' + role, ready[i]?.d.user.id === seed[role].id);
      if (!ready[i]) throw Error('Gateway did not produce READY.');
      if (role !== 'outsider') {
        sockets[role].send(14, {subscriptions: {[guildId]: {active: true, sync: true, sync_nonce: i + 1}}});
        check('sync-' + role, await sockets[role].wait((frame) => frame.t === 'GUILD_SYNC' &&
          (frame.d.guild_id === guildId || frame.d.id === guildId)));
      }
    }

    const membership = await observed('member-resolution', 'GET', guild + '/members/@me', 'member');
    check('member-resolution', membership.status === 200 && membership.body.roles.includes(adminRoleId));
    const rolesResponse = await observed('role-resolution', 'GET', guild + '/roles', 'member');
    check('role-resolution', rolesResponse.status === 200 && rolesResponse.body.some(({id}) => id === adminRoleId));

    const createStart = positions();
    const creation = await observed('create', 'POST', guild + '/channels', 'owner', {
      name: channelName, type: 0,
      permission_overwrites: [
        {id: guildId, type: 0, allow: '0', deny: '1024'},
        {id: adminRoleId, type: 0, allow: '1024', deny: '0'},
        {id: seed.member.id, type: 1, allow: '0', deny: '1024'},
      ],
    });
    check('create-accepted', creation.status === 200 && creation.body?.name === channelName);
    channelId = creation.body?.id;
    if (typeof channelId !== 'string') throw Error('Channel POST returned no ID.');
    aliases.set(channelId, '[private channel ID]');
    await record('create', createStart, {owner: ['CHANNEL_CREATE']});

    const channel = '/channels/' + channelId;
    const roleOverride = channel + '/permissions/' + adminRoleId;
    const memberOverride = channel + '/permissions/' + seed.member.id;
    await rights('owner-visible', 'owner', true);
    await rights('member-hidden', 'member', false);
    await rights('outsider-hidden', 'outsider', false);
    const prior = await send('owner-before-grant', 'owner', ['owner']);

    const grantStart = positions();
    const grant = await observed('grant-member', 'PUT', memberOverride, 'owner', {type: 1, allow: '1024', deny: '0'});
    check('grant-member', grant.status === 204);
    await record('grant-member', grantStart, {owner: ['CHANNEL_UPDATE'], member: ['CHANNEL_CREATE', 'CHANNEL_UPDATE']});
    const grantedHistory = await rights('member-granted', 'member', true);
    check('granted-history-contains-prior', Array.isArray(grantedHistory) && grantedHistory.some(({id}) => id === prior));
    const forbidden = await observed('member-cannot-edit-role', 'PUT', roleOverride, 'member', {type: 0, allow: '0', deny: '1024'});
    check('member-cannot-edit-role', forbidden.status === 403);
    await send('member-after-grant', 'member', ['owner', 'member']);

    const removeStart = positions();
    const removed = await observed('remove-role', 'DELETE', roleOverride, 'owner');
    check('remove-role', removed.status === 204);
    await record('remove-role', removeStart, {owner: ['CHANNEL_UPDATE'], member: ['CHANNEL_UPDATE']});
    await rights('member-still-granted', 'member', true);

    const revokeStart = positions();
    const revoked = await observed('revoke-member', 'DELETE', memberOverride, 'owner');
    check('revoke-member', revoked.status === 204);
    await record('revoke-member', revokeStart, {owner: ['CHANNEL_UPDATE'], member: ['CHANNEL_DELETE']});
    const removal = report.gateway['revoke-member-member'][0]?.d;
    check('revoke-event-minimal', removal && Object.keys(removal).sort().join() === 'guild_id,id');
    await rights('member-revoked', 'member', false);
    await send('owner-after-revoke', 'owner', ['owner']);
  } catch (error) {
    report.error = {step, kind: error.name};
  } finally {
    for (const socket of Object.values(sockets)) socket.close();
    for (const role of Object.keys(tokens)) {
      try {
        const result = await request(base, 'POST', '/auth/logout', tokens[role]);
        check('logout-' + role, result.status === 204);
      } catch {
        check('logout-' + role, false);
      }
    }
  }
  return normalized(report, aliases);
}

function differences(left, right, prefix = '') {
  if (Object.is(left, right)) return [];
  if (left && right && typeof left === 'object' && typeof right === 'object' &&
      Array.isArray(left) === Array.isArray(right)) {
    const keys = new Set([...Object.keys(left), ...Object.keys(right)]);
    return [...keys].flatMap((key) => differences(left[key], right[key], prefix + '/' + key));
  }
  return [prefix];
}

async function main() {
  const {values: args} = parseArgs({options: Object.fromEntries([
    'credentials', 'upstream-http', 'upstream-gateway', 'candidate-http', 'candidate-gateway', 'output',
  ].map((key) => [key, {type: 'string'}]))});
  if (!args.credentials || !args.output || fs.existsSync(args.output)) throw Error('Provide private credentials and a new output path.');
  const upstream = [loopback(args['upstream-http'], 'http:'), loopback(args['upstream-gateway'], 'ws:')];
  const candidate = args['candidate-http'] || args['candidate-gateway'] ?
    [loopback(args['candidate-http'], 'http:'), loopback(args['candidate-gateway'], 'ws:')] : undefined;
  if (candidate && candidate.some((url, i) => new URL(url).port === new URL(upstream[i]).port)) {
    throw Error('Upstream and candidate ports must differ.');
  }
  const seed = JSON.parse(fs.readFileSync(args.credentials, 'utf8'));
  for (const id of [seed.guildId, seed.adminRoleId, ...roles.map((role) => seed[role].id)]) {
    if (!/^[1-9][0-9]{1,19}$/.test(id) || typeof id !== 'string') throw Error('The fixture requires decimal snowflakes.');
  }
  for (const role of roles) {
    if (typeof seed[role].username !== 'string' || !seed[role].username ||
        typeof seed[role].password !== 'string' || !seed[role].password) {
      throw Error('Each disposable account requires username and password.');
    }
  }
  if (new Set(roles.map((role) => seed[role].id)).size !== roles.length) throw Error('Use three distinct disposable accounts.');
  const runId = Date.now().toString(36);
  const report = {upstream: await exercise(...upstream, seed, runId)};
  if (candidate) {
    report.candidate = await exercise(...candidate, seed, runId);
    report.differences = differences(report.upstream, report.candidate);
  }
  const releaseText = JSON.stringify(report, null, 2) + '\n';
  if (/flx_[A-Za-z0-9]{36}/.test(releaseText) || roles.some((role) =>
    releaseText.includes(JSON.stringify(seed[role].password).slice(1, -1)))) {
    throw Error('Refusing to persist credential material.');
  }
  fs.writeFileSync(args.output, releaseText, {flag: 'wx', mode: 0o600});
  for (const target of ['upstream', 'candidate'].filter((target) => report[target])) {
    const checks = Object.values(report[target].assertions);
    console.log(target, checks.filter(Boolean).length + '/' + checks.length, 'assertions passed');
    if (report[target].error || !checks.every(Boolean)) process.exitCode = 1;
  }
  if (report.differences) {
    console.log(report.differences.length, 'normalized differences');
    if (report.differences.length) process.exitCode = 1;
  }
}

main().catch((error) => {
  console.error(error.name, 'private-channel comparison did not complete');
  process.exitCode = 1;
});
