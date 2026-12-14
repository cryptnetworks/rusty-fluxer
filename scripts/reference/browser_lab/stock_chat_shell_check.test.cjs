// SPDX-License-Identifier: AGPL-3.0-or-later
'use strict';

const assert = require('node:assert/strict');
const {spawnSync} = require('node:child_process');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const {test} = require('node:test');
const {relevantMutation, isPreferenceSync, readFixture} = require('./stock_chat_shell_check.cjs');

const origin = 'http://127.0.0.1:18309';

test('domain-write guard checks request intent without response or credentials', () => {
  for (const [method, route] of [
    ['POST', '/users/@me/channels'], ['PUT', '/users/@me/relationships/81'],
    ['PATCH', '/users/@me/settings-proto'], ['DELETE', '/users/@me/saved-messages/82'],
    ['POST', '/channels/83/messages'], ['DELETE', '/channels/84'],
    ['POST', '/guilds'], ['POST', '/invites/93'], ['POST', '/read-states/ack'],
  ]) {
    for (const prefix of ['/api', '/api/v1']) {
      assert.equal(relevantMutation(origin, {url: origin + prefix + route, method}), true, method + ' ' + route);
    }
  }
  for (const [method, url] of [
    ['GET', origin + '/api/v1/users/@me/channels'], ['HEAD', origin + '/api/v1/guilds'],
    ['POST', origin + '/api/v1/auth/login'], ['POST', origin + '/api/v1/search/messages'],
    ['POST', origin + '/api/v1/users/@me/channels-extra'], ['POST', origin + '/channels/83/messages'],
    ['POST', 'http://127.0.0.1:18310/api/v1/users/@me/channels'], ['DELETE', 'invalid'],
  ]) {
    assert.equal(relevantMutation(origin, {url, method}), false, method + ' ' + url);
  }
});

test('the automatic preference write remains separate from chat or direct account changes', () => {
  const snapshot = {method: 'PATCH', route: '/users/@me/settings', fields: ['synced_preferences']};
  assert.equal(isPreferenceSync(snapshot), true);
  assert.equal(isPreferenceSync({...snapshot, fields: [...snapshot.fields, 'synced_preferences_base_hash']}), true);
  assert.equal(isPreferenceSync({...snapshot, fields: [...snapshot.fields, 'friend_source_flags']}), false);
  assert.equal(isPreferenceSync({...snapshot, route: '/users/@me/channels'}), false);
});

test('fixture reader accepts private synthetic inputs and rejects malformed scope without secrets', async (t) => {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'rusty-chat-shell-unit-'));
  const valid = path.join(directory, 'valid.json');
  const invalid = path.join(directory, 'invalid.json');
  t.after(async () => {
    for (const fixture of [valid, invalid]) await fs.unlink(fixture).catch((error) => {
      if (error.code !== 'ENOENT') throw error;
    });
    await fs.rmdir(directory);
  });
  const synthetic = {scope: 'disposable-stock-chat-shell', account: {login: 'local-test', password: 'test-only-value'},
    guild: '51', channel: '52', message: '53'};
  await fs.writeFile(valid, JSON.stringify(synthetic), {mode: 0o600, flag: 'wx'});
  assert.deepEqual(await readFixture(valid), synthetic);
  await fs.writeFile(invalid, JSON.stringify({...synthetic, scope: 'persistent'}), {mode: 0o600, flag: 'wx'});
  await assert.rejects(readFixture(invalid), {message: 'use a disposable fixture with an ordinary account and one visible, already-read guild message'});
});

test('CLI refuses an owner-port URL before reading a fixture or launching Chrome', () => {
  const runner = path.join(__dirname, 'stock_chat_shell_check.cjs');
  const run = spawnSync(process.execPath, [runner, '--reference', 'http://127.0.0.1:18241',
    '--reference-fixture', 'this-file-must-not-be-read.json', '--report', 'this-file-must-not-be-created.json'],
  {encoding: 'utf8', timeout: 10000});
  assert.equal(run.status, 1);
  assert.match(JSON.parse(run.stdout).reason, /loopback origin(?:s)? on ports 18300/);
  assert.equal(run.stderr, '');
});
