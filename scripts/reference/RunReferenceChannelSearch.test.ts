// SPDX-License-Identifier: AGPL-3.0-or-later

// Copy into fluxer_api/src/api/test in the pinned upstream checkout. The API uses its test
// persistence/permissions adapters. FLUXER_REFERENCE_MEILI_URL selects a real isolated search
// engine; omit it to exercise the same controller with upstream's in-memory search adapter.
import {randomBytes} from 'node:crypto';
import {once} from 'node:events';
import {writeFileSync} from 'node:fs';
import {isAbsolute} from 'node:path';
import {setTimeout as delay} from 'node:timers/promises';
import {registerUser} from '@app/api/auth/tests/AuthTestUtils';
import {setInjectedMessageResponseDataService} from '@app/api/channel/services/message/MessageResponseDataService';
import {getConfig} from '@app/api/Config';
import {acceptInvite, createChannelInvite} from '@app/api/guild/tests/GuildTestUtils';
import {markChannelAsIndexed} from '@app/api/message/tests/MessageTestUtils';
import {getInstanceConfigRepository} from '@app/api/middleware/ServiceSingletons';
import {drainSearchTasks} from '@app/api/search/SearchTaskTracker';
import {initializeSearch, setInjectedSearchProvider, shutdownSearch} from '@app/api/SearchFactory';
import {createApiTestHarness} from '@app/api/test/ApiTestHarness';
import {RepositoryBackedMessageResponseDataService} from '@app/api/test/mocks/RepositoryBackedMessageResponseDataService';
import {server as mockServer} from '@app/api/test/msw/server';
import {AccountIdentityModes} from '@fluxer/constants/src/AccountIdentityConstants';
import {CaptchaProviders} from '@fluxer/constants/src/CaptchaConstants';
import type {ContentRefs} from '@fluxer/markdown_parser/ts/ContentRefs';
import {serve} from '@hono/node-server';
import {bypass, http, passthrough} from 'msw';
import {expect, test} from 'vitest';

function loopback(raw: string, protocol: 'nats:' | 'http:'): URL {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new Error('Expected an explicit loopback dependency URL');
  }
  if (url.protocol !== protocol || url.hostname !== '127.0.0.1' || !url.port || url.port === '0'
    || url.username || url.password || (url.pathname && url.pathname !== '/') || url.search || url.hash) {
    throw new Error('Dependency URL must use a numeric loopback port with no credentials or path');
  }
  return url;
}

function isolatedConfig() {
  const nats = loopback(process.env.FLUXER_REFERENCE_NATS_URL ?? '', 'nats:');
  for (const key of ['FLUXER_NATS_URL', 'FLUXER_NATS_CORE_URL', 'FLUXER_NATS_JETSTREAM_URL']) {
    if (process.env[key] !== nats.href) throw new Error(`Set ${key} to the disposable broker`);
  }
  const path = process.env.FLUXER_SEARCH_ORACLE_RESULT;
  if (!path || !isAbsolute(path)) throw new Error('Set FLUXER_SEARCH_ORACLE_RESULT to a new absolute scratch path');
  const meili = process.env.FLUXER_REFERENCE_MEILI_URL
    ? loopback(process.env.FLUXER_REFERENCE_MEILI_URL, 'http:').origin
    : null;
  const key = process.env.FLUXER_REFERENCE_MEILI_KEY;
  if (meili && (!key || key.length < 16)) throw new Error('Set the disposable search API key');
  return {path, meili, key};
}

function plainRefs(content: string): ContentRefs {
  // The pinned in-memory message adapter expects an out-of-tree Markdown WASM. This is
  // semantically empty for these letter-and-space-only messages; reject all other input.
  if (!/^[A-Za-z ]*$/u.test(content)) throw new Error('Search fixture must contain only plain letters and spaces');
  return {
    mentions: {users: [], roles: [], channels: [], everyone: false, here: false},
    mention_tokens: [], links: [], custom_emoji: [], standard_emoji: [], timestamps: [],
  };
}

class PlainSearchMessages extends RepositoryBackedMessageResponseDataService {
  override async extractMentions(contents: Array<string>) {
    return contents.map((content) => plainRefs(content).mentions);
  }

  protected override async requestContentRefs(contents: Array<string>) {
    return contents.map(plainRefs);
  }
}

interface WireResult {
  status: number;
  body: any;
}

test('channel-scoped stock search request, ordering, validation and mutation freshness', async () => {
  const scope = isolatedConfig();
  const config = getConfig();
  const originalSearch = {...config.search};
  const originalSelfHosted = config.instance.selfHosted;
  const originalBreachCheck = config.breachedPasswordCheck.enabled;
  setInjectedMessageResponseDataService(new PlainSearchMessages());
  const harness = await createApiTestHarness({search: 'enabled'});
  let server: ReturnType<typeof serve> | undefined;
  try {
    if (scope.meili) {
      const endpoint = scope.meili;
      mockServer.use(http.all(endpoint + '/*', () => passthrough()));
      if (process.env.FLUXER_REFERENCE_MEILI_VERSION !== '1.53.3') throw new Error('Verify the disposable instance version before enabling native search');
      await shutdownSearch();
      setInjectedSearchProvider(undefined);
      config.search.engine = 'meilisearch';
      config.search.url = endpoint;
      config.search.apiKey = scope.key!;
      await initializeSearch();
    }

    config.instance.selfHosted = true;
    config.breachedPasswordCheck.enabled = false;
    const repository = getInstanceConfigRepository();
    await repository.setAccountIdentityMode(AccountIdentityModes.USERNAME, 'setup');
    await repository.setAppPublicConfig({setup: {configured: true}});
    await repository.setRegistrationConfig({mode: 'open'});
    await repository.updateCaptchaConfig({provider: CaptchaProviders.NONE});
    await repository.setInstancePolicyConfig({guild_create_access: true, single_community_enabled: false});
    const password = `${randomBytes(20).toString('base64url')}Aa1!`;
    async function account(username: string) {
      const user = await registerUser(harness, {username, password, date_of_birth: '1995-05-15', consent: true});
      const flags = await harness.requestJson({
        method: 'PATCH', path: `/test/users/${user.user_id}/flags`,
        headers: {Authorization: user.token}, body: {flags: (1n << 39n).toString()},
      });
      if (![200, 204].includes(flags.status)) throw new Error(`Test session initialization HTTP ${flags.status}`);
      return user;
    }

    const owner = await account('searchowner');
    const outsider = await account('searchoutsider');
    const member = await account('searchmember');
    server = serve({fetch: harness.app.fetch, hostname: '127.0.0.1', port: 0});
    await once(server, 'listening');
    const address = server.address();
    if (!address || typeof address === 'string' || address.address !== '127.0.0.1') throw new Error('Expected loopback HTTP');
    const origin = `http://127.0.0.1:${address.port}`;
    async function request(path: string, method: string, token?: string, payload?: object): Promise<WireResult> {
      if (!path.startsWith('/v1/') || path.startsWith('//')) throw new Error('Expected one relative local API route');
      const headers: Record<string, string> = {
        'X-Forwarded-For': '127.0.0.1', 'Accept-Language': 'en-US',
        'X-Fluxer-Features': 'view_channel_members_permission,channel_threads,stage_channels',
      };
      if (token) headers.Authorization = token;
      if (payload) headers['Content-Type'] = 'application/json';
      const response = await fetch(bypass(origin + path, {
        method, headers, body: payload && JSON.stringify(payload), signal: AbortSignal.timeout(10000), redirect: 'manual',
      }));
      return {status: response.status, body: response.status === 204 ? null : await response.json()};
    }

    const guildResult = await request('/v1/guilds', 'POST', owner.token, {name: 'Search Oracle', icon: null});
    if (guildResult.status !== 200) throw new Error(`Fixture guild HTTP ${guildResult.status}`);
    const guild: string = guildResult.body.id;
    const channel: string = guildResult.body.system_channel_id;
    const otherResult = await request(`/v1/guilds/${guild}/channels`, 'POST', owner.token, {name: 'sibling', type: 0});
    if (otherResult.status !== 200) throw new Error(`Fixture sibling channel HTTP ${otherResult.status}`);
    const other: string = otherResult.body.id;
    const invite = await createChannelInvite(harness, owner.token, channel);
    await acceptInvite(harness, member.token, invite.code);
    const stock = {
      context_channel_id: channel, context_guild_id: guild, channel_id: [channel], channel_ids: [channel],
      scope: 'current', hits_per_page: 25, page: 1, sort_by: 'timestamp', sort_order: 'desc',
    };
    function search(filters: object, token = owner.token) {
      return request('/v1/search/messages', 'POST', token, {...stock, ...filters});
    }
    function compare(result: WireResult, ids: string[], total = ids.length, page = 1, hits = 25) {
      expect(result.status).toBe(200);
      expect(result.body).toMatchObject({total, page, hits_per_page: hits});
      expect(result.body.messages.map((entry: {id: string}) => entry.id)).toEqual(ids);
    }
    const outcomes: Record<string, WireResult> = {};
    outcomes.indexing = await search({content: 'lantern'});
    expect(outcomes.indexing).toEqual({status: 200, body: {indexing: true}});
    // No worker runs in the harness. Mark empty channels index-ready and exercise live index writes.
    const guildChannels = await request(`/v1/guilds/${guild}/channels`, 'GET', owner.token);
    if (guildChannels.status !== 200 || !Array.isArray(guildChannels.body)) throw new Error('Fixture channel list unavailable');
    for (const row of guildChannels.body) await markChannelAsIndexed(harness, row.id);
    const messagePaths = (target: string) => `/v1/channels/${target}/messages`;
    async function send(target: string, content: string): Promise<string> {
      const result = await request(messagePaths(target), 'POST', owner.token, {content});
      if (result.status !== 200 || typeof result.body.id !== 'string') {
        throw new Error(`Fixture message HTTP ${result.status} ${result.body?.code ?? ''}`);
      }
      await delay(8);
      return result.body.id;
    }
    const older = await send(channel, 'winter lantern old');
    const split = await send(channel, 'winter bright lantern middle');
    const newer = await send(channel, 'winter lantern new');
    const sibling = await send(other, 'winter lantern elsewhere');
    await drainSearchTasks();

    outcomes.plainNewest = await search({content: 'lantern'});
    compare(outcomes.plainNewest, [newer, split, older]);
    expect(outcomes.plainNewest.body.channels.map((entry: {id: string}) => entry.id)).toEqual([channel]);
    outcomes.plainOldest = await search({content: 'lantern', sort_order: 'asc'});
    compare(outcomes.plainOldest, [older, split, newer]);
    outcomes.exact = await search({exact_phrases: ['winter lantern']});
    compare(outcomes.exact, [newer, older]);
    if (scope.meili) {
      // The in-memory adapter treats an unquoted multiword query as an entire substring.
      outcomes.allTerms = await search({content: 'winter lantern'});
      // Native ranking places adjacent terms before separated terms, then applies timestamps.
      compare(outcomes.allTerms, [newer, older, split]);
    }
    outcomes.pageTwo = await search({content: 'lantern', hits_per_page: 1, page: 2});
    compare(outcomes.pageTwo, [split], 3, 2, 1);
    outcomes.pastLastPage = await search({content: 'lantern', hits_per_page: 1, page: 4});
    compare(outcomes.pastLastPage, [], 3, 4, 1);
    expect(outcomes.pastLastPage.body.channels).toEqual([]);
    outcomes.channelOnly = await request('/v1/search/messages', 'POST', owner.token, {context_channel_id: channel, content: 'lantern'});
    compare(outcomes.channelOnly, [newer, split, older]);
    outcomes.guildCurrent = await request('/v1/search/messages', 'POST', owner.token, {context_channel_id: channel, context_guild_id: guild, content: 'lantern', scope: 'current'});
    compare(outcomes.guildCurrent, [sibling, newer, split, older]);
    outcomes.noMatch = await search({content: 'octagon'});
    compare(outcomes.noMatch, []);
    expect(outcomes.noMatch.body.channels).toEqual([]);
    outcomes.outsiderExplicit = await search({content: 'lantern'}, outsider.token);
    expect(outcomes.outsiderExplicit).toMatchObject({status: 404, body: {code: 'UNKNOWN_GUILD'}});
    outcomes.outsiderGuild = await request('/v1/search/messages', 'POST', outsider.token,
      {context_guild_id: guild, context_channel_id: channel, content: 'lantern'});
    expect(outcomes.outsiderGuild).toMatchObject({status: 404, body: {code: 'UNKNOWN_GUILD'}});
    outcomes.outsiderChannelOnly = await request('/v1/search/messages', 'POST', outsider.token,
      {context_channel_id: channel, content: 'lantern'});
    expect(outcomes.outsiderChannelOnly).toMatchObject({status: 403, body: {code: 'ACCESS_DENIED'}});
    outcomes.memberAllowed = await search({content: 'lantern'}, member.token);
    compare(outcomes.memberAllowed, [newer, split, older]);
    const restriction = await request(`/v1/channels/${channel}/permissions/${member.user_id}`, 'PUT', owner.token,
      {type: 1, allow: '0', deny: (1n << 16n).toString()});
    if (restriction.status !== 204) throw new Error(`Fixture history restriction HTTP ${restriction.status}`);
    outcomes.memberRestricted = await search({content: 'lantern'}, member.token);
    expect(outcomes.memberRestricted).toMatchObject({status: 403, body: {code: 'MISSING_PERMISSIONS'}});
    outcomes.memberRestrictedChannelOnly = await request('/v1/search/messages', 'POST', member.token,
      {context_channel_id: channel, content: 'lantern'});
    compare(outcomes.memberRestrictedChannelOnly, []);
    outcomes.memberRestrictedGuild = await request('/v1/search/messages', 'POST', member.token,
      {context_guild_id: guild, context_channel_id: channel, content: 'lantern'});
    compare(outcomes.memberRestrictedGuild, [sibling]);
    const hidden = await request(`/v1/channels/${channel}/permissions/${member.user_id}`, 'PUT', owner.token,
      {type: 1, allow: '0', deny: (1n << 10n).toString()});
    if (hidden.status !== 204) throw new Error(`Fixture visibility restriction HTTP ${hidden.status}`);
    outcomes.memberHiddenChannelOnly = await request('/v1/search/messages', 'POST', member.token,
      {context_channel_id: channel, content: 'lantern'});
    expect(outcomes.memberHiddenChannelOnly).toMatchObject({status: 404, body: {code: 'UNKNOWN_CHANNEL'}});
    outcomes.memberHiddenExplicit = await search({content: 'lantern'}, member.token);
    expect(outcomes.memberHiddenExplicit).toMatchObject({status: 403, body: {code: 'MISSING_PERMISSIONS'}});
    outcomes.anonymous = await request('/v1/search/messages', 'POST', undefined, {...stock, content: 'lantern'});
    expect(outcomes.anonymous).toMatchObject({status: 401, body: {code: 'UNAUTHORIZED'}});
    outcomes.missingContext = await request('/v1/search/messages', 'POST', owner.token, {content: 'lantern'});
    expect(outcomes.missingContext).toMatchObject({status: 400, body: {code: 'INVALID_FORM_BODY'}});
    outcomes.badLimit = await search({content: 'lantern', hits_per_page: 26});
    expect(outcomes.badLimit.status).toBe(400);
    outcomes.badPage = await search({content: 'lantern', page: 401});
    expect(outcomes.badPage.status).toBe(400);
    outcomes.unknownChannel = await search({content: 'lantern', channel_id: ['1'], channel_ids: ['1']});
    expect(outcomes.unknownChannel.status).toBe(400);

    outcomes.edit = await request(`${messagePaths(channel)}/${newer}`, 'PATCH', owner.token, {content: 'harbor beacon edited'});
    expect(outcomes.edit.status).toBe(200);
    await drainSearchTasks();
    outcomes.editedOldQuery = await search({exact_phrases: ['winter lantern']});
    compare(outcomes.editedOldQuery, [older]);
    outcomes.editedNewQuery = await search({content: 'beacon'});
    compare(outcomes.editedNewQuery, [newer]);
    expect(outcomes.editedNewQuery.body.messages[0].content).toBe('harbor beacon edited');
    outcomes.remove = await request(`${messagePaths(channel)}/${newer}`, 'DELETE', owner.token);
    expect(outcomes.remove.status).toBe(204);
    await drainSearchTasks();
    outcomes.removedQuery = await search({content: 'beacon'});
    compare(outcomes.removedQuery, []);

    const aliases: Record<string, string> = {[channel]: 'CHANNEL', [other]: 'SIBLING_CHANNEL', [guild]: 'GUILD',
      [owner.user_id]: 'OWNER', [outsider.user_id]: 'OUTSIDER', [member.user_id]: 'MEMBER', [older]: 'OLDER', [split]: 'SPLIT',
      [newer]: 'NEWER', [sibling]: 'SIBLING_MESSAGE'};
    function sanitized(value: unknown, key = ''): unknown {
      if (typeof value === 'string') {
        if (key === 'cursor') return 'OPAQUE_CURSOR_PART';
        if (key === 'timestamp' || key === 'edited_timestamp') return 'TIMESTAMP';
        return aliases[value] ?? value;
      }
      if (Array.isArray(value)) return value.map((item) => sanitized(item, key));
      if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, sanitized(v, k)]));
      return value;
    }
    writeFileSync(scope.path, JSON.stringify({
      backend: scope.meili ? 'pinned Meilisearch 1.53.3' : 'upstream in-memory search test adapter',
      adapters: ['in-memory Cassandra/KV', 'repository-backed test Gateway (permissions only)', 'plain-format mention adapter'],
      request: sanitized(stock), outcomes: sanitized(outcomes),
    }, null, 2), {flag: 'wx'});
  } finally {
    if (server) {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server!.close(() => resolve()));
    }
    await harness.shutdown();
    Object.assign(config.search, originalSearch);
    config.instance.selfHosted = originalSelfHosted;
    config.breachedPasswordCheck.enabled = originalBreachCheck;
  }
}, 55_000);
