// SPDX-License-Identifier: AGPL-3.0-or-later
'use strict';

const {argon2Sync, randomBytes} = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const [source, output, origin] = process.argv.slice(2);
if (!source || !output || !/^http:\/\/127\.0\.0\.1:\d+$/.test(origin)) {
  throw Error('Provide a synthetic lab fixture directory, a new private output directory and a numeric loopback origin.');
}
const read = (name) => JSON.parse(fs.readFileSync(path.join(source, name), 'utf8'));
const accounts = read('accounts.json');
const world = read('guilds.json');
const discovery = read('discovery.json');
const guild = world.guilds[0];
const ownerId = guild.guild.owner_id;
const memberId = guild.members.find((member) => member.user.id !== ownerId).user.id;
const allMembers = new Set(guild.members.map((member) => member.user.id));
const outsider = accounts.find((account) => !allMembers.has(account.profile.id));
const channelId = guild.channels.find((channel) => channel.type === 0 &&
  world.messages.some((message) => message.channel_id === channel.id && message.content?.length >= 5))?.id;
if (!channelId) throw Error('Expected a text channel with seeded history.');
const credentials = {
  guildId: guild.guild.id,
  channelId,
  messages: world.messages.filter((message) => message.channel_id === channelId).map((message) => message.id),
};
const lane = new Map([[ownerId, 'owner'], [memberId, 'member'], [outsider.profile.id, 'outsider']]);
for (const account of accounts) {
  const id = account.profile.id;
  const role = lane.get(id);
  if (!role) throw Error('Expected only the three synthetic fixture roles.');
  const password = randomBytes(24).toString('base64url');
  const salt = randomBytes(16);
  const result = argon2Sync('argon2id', {
    message: Buffer.from(password), nonce: salt, parallelism: 1, tagLength: 32,
    memory: 19456, passes: 2,
  });
  const phc64 = (bytes) => bytes.toString('base64').replace(/=+$/, '');
  account.password_hash = `$argon2id$v=19$m=19456,t=2,p=1$${phc64(salt)}$${phc64(result)}`;
  credentials[role] = {id, username: account.profile.username, password};
}
for (const [key, raw] of Object.entries(discovery.endpoints)) {
  if (!raw) continue;
  const previous = new URL(raw);
  const base = ['ws:', 'wss:'].includes(previous.protocol) ? origin.replace(/^http/, 'ws') : origin;
  discovery.endpoints[key] = new URL(previous.pathname + previous.search, base).href.replace(/\/$/, '');
}
fs.mkdirSync(output, {mode: 0o700});
for (const [name, data] of Object.entries({
  'accounts.json': accounts, 'guild-messages-seed.json': world, 'discovery.json': discovery,
  'guild-credentials.json': credentials,
})) {
  fs.writeFileSync(path.join(output, name), JSON.stringify(data), {mode: 0o600, flag: 'wx'});
}
console.log('Wrote the three synthetic PostgreSQL fixture accounts and private test inputs.');
