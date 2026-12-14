// SPDX-License-Identifier: AGPL-3.0-or-later

// Copy into fluxer_api/src/api/test in the pinned upstream checkout. HTTP is
// real loopback TCP. Gateway observations are API dispatch adapter calls.
import {randomBytes} from 'node:crypto';
import {once} from 'node:events';
import {writeFileSync} from 'node:fs';
import {isAbsolute} from 'node:path';
import {registerUser} from '@app/api/auth/tests/AuthTestUtils';
import {setInjectedMessageResponseDataService} from '@app/api/channel/services/message/MessageResponseDataService';
import {getConfig} from '@app/api/Config';
import {getInstanceConfigRepository} from '@app/api/middleware/ServiceSingletons';
import {createApiTestHarness} from '@app/api/test/ApiTestHarness';
import {RepositoryBackedMessageResponseDataService} from '@app/api/test/mocks/RepositoryBackedMessageResponseDataService';
import {NoopGatewayService} from '@app/api/test/NoopGatewayService';
import {AccountIdentityModes} from '@fluxer/constants/src/AccountIdentityConstants';
import {CaptchaProviders} from '@fluxer/constants/src/CaptchaConstants';
import {UserFlags} from '@fluxer/constants/src/UserConstants';
import type {ContentRefs} from '@fluxer/markdown_parser/ts/ContentRefs';
import {serve} from '@hono/node-server';
import {bypass} from 'msw';
import {expect, test, vi} from 'vitest';

function isolatedOutput(): string {
	const broker = new URL(process.env.FLUXER_REFERENCE_NATS_URL ?? '');
	if (broker.protocol !== 'nats:' || broker.hostname !== '127.0.0.1' || !broker.port || broker.port === '0' ||
		broker.username || broker.password || (broker.pathname && broker.pathname !== '/') || broker.search || broker.hash) {
		throw new Error('Set a disposable numeric loopback NATS URL');
	}
	for (const key of ['FLUXER_NATS_URL', 'FLUXER_NATS_CORE_URL', 'FLUXER_NATS_JETSTREAM_URL']) {
		if (process.env[key] !== broker.href) throw new Error(`Set ${key} to the disposable broker`);
	}
	const output = process.env.FLUXER_DM_ORACLE_RESULT;
	if (!output || !isAbsolute(output)) throw new Error('Set FLUXER_DM_ORACLE_RESULT to a new absolute scratch path');
	return output;
}

function plainRefs(content: string): ContentRefs {
	// The pinned Markdown WASM is not present in the test checkout. These
	// fixtures have no markup, mentions, links, emoji, or timestamps.
	if (!/^[A-Za-z ]*$/u.test(content)) throw new Error('DM fixture contains something other than letters and spaces');
	return {
		mentions: {users: [], roles: [], channels: [], everyone: false, here: false},
		mention_tokens: [], links: [], custom_emoji: [], standard_emoji: [], timestamps: [],
	};
}

class PlainDirectMessages extends RepositoryBackedMessageResponseDataService {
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

test('ordinary recipients consent, share one DM, and exclude third users from HTTP and dispatch', async () => {
	const output = isolatedOutput();
	const config = getConfig();
	const originalSelfHosted = config.instance.selfHosted;
	const originalBreachCheck = config.breachedPasswordCheck.enabled;
	const presence = vi.spyOn(NoopGatewayService.prototype, 'dispatchPresence');
	setInjectedMessageResponseDataService(new PlainDirectMessages());
	const harness = await createApiTestHarness();
	let server: ReturnType<typeof serve> | undefined;
	try {
		config.instance.selfHosted = true;
		config.breachedPasswordCheck.enabled = false;
		const repository = getInstanceConfigRepository();
		await repository.setAccountIdentityMode(AccountIdentityModes.USERNAME, 'setup');
		await repository.setAppPublicConfig({setup: {configured: true}});
		await repository.setRegistrationConfig({mode: 'open'});
		await repository.updateCaptchaConfig({provider: CaptchaProviders.NONE});
		await repository.setInstancePolicyConfig({friends_disabled: false, direct_messages_disabled: false});

		async function account(username: string) {
			const password = `${randomBytes(20).toString('base64url')}Aa1!`;
			const user = await registerUser(harness, {username, password, date_of_birth: '1995-05-15', consent: true});
			const flags = await harness.requestJson({
				method: 'PATCH', path: `/test/users/${user.user_id}/flags`,
				headers: {Authorization: user.token}, body: {flags: UserFlags.HAS_SESSION_STARTED.toString()},
			});
			expect([200, 204]).toContain(flags.status);
			return {...user, username};
		}
		const alice = await account('dmoraclealice');
		const bob = await account('dmoraclebob');
		const charlie = await account('dmoraclecharlie');
		const aliases = new Map([[alice.user_id, 'ALICE'], [bob.user_id, 'BOB'], [charlie.user_id, 'CHARLIE']]);

		server = serve({fetch: harness.app.fetch, hostname: '127.0.0.1', port: 0});
		await once(server, 'listening');
		const address = server.address();
		if (!address || typeof address === 'string' || address.address !== '127.0.0.1') throw new Error('Expected loopback HTTP');
		const origin = `http://127.0.0.1:${address.port}`;
		const outcomes: Record<string, WireResult> = {};
		const events: Record<string, Array<{user: string; event: string; data: unknown}>> = {};

		async function request(label: string, method: string, path: string, token?: string, payload?: object) {
			if (!path.startsWith('/v1/')) throw new Error('Expected one relative local API route');
			const headers: Record<string, string> = {'X-Forwarded-For': '127.0.0.1', 'Accept-Language': 'en-US'};
			if (token) headers.Authorization = token;
			if (payload !== undefined) headers['Content-Type'] = 'application/json';
			const response = await fetch(bypass(origin + path, {
				method, headers, body: payload === undefined ? undefined : JSON.stringify(payload),
				signal: AbortSignal.timeout(10000), redirect: 'manual',
			}));
			const result = {status: response.status, body: response.status === 204 ? null : await response.json()};
			outcomes[label] = result;
			return result;
		}

		function recordDispatches(label: string, names: Array<string>) {
			const entries = presence.mock.calls.flatMap(([call]) =>
				names.includes(call.event) ? [{user: String(call.userId), event: call.event, data: call.data}] : []);
			expect(entries.every((entry) => aliases.has(entry.user))).toBe(true);
			events[label] = entries;
			presence.mockClear();
			return entries;
		}
		function error(result: WireResult, status: number, code: string) {
			expect(result.status).toBe(status);
			expect(result.body).toMatchObject({code});
			expect(Object.keys(result.body).sort()).toEqual(['code', 'message']);
		}
		function ok(result: WireResult) {
			expect(result.status).toBe(200);
			return result.body;
		}
		const relationships = '/v1/users/@me/relationships';
		const settings = '/v1/users/@me/settings';
		const channels = '/v1/users/@me/channels';
		const accountTag = {username: bob.username, discriminator: '0000'};
		const channelPath = (id: string) => `/v1/channels/${id}`;
		const messagePath = (id: string) => `${channelPath(id)}/messages`;
		presence.mockClear();

		const initialSettings = ok(await request('defaults', 'GET', settings, bob.token));
		expect(initialSettings).toMatchObject({friend_source_flags: 7, default_guilds_restricted: false, restricted_guilds: []});
		outcomes.defaults.body = {
			friend_source_flags: initialSettings.friend_source_flags,
			default_guilds_restricted: initialSettings.default_guilds_restricted,
			restricted_guilds: initialSettings.restricted_guilds,
		};
		const profilePath = `/v1/users/${bob.user_id}/profile`;
		error(await request('unrelatedProfile', 'GET', profilePath, alice.token), 403, 'MISSING_ACCESS');
		expect(ok(await request('initialRelationships', 'GET', relationships, bob.token))).toEqual([]);

		const unconsented = ok(await request('nonfriendOpen', 'POST', channels, alice.token, {recipient_id: charlie.user_id}));
		expect(unconsented).toMatchObject({type: 1, recipients: [{id: charlie.user_id}]});
		aliases.set(unconsented.id, 'UNCONSENTED_DM');
		expect(ok(await request('nonfriendRecipientList', 'GET', channels, charlie.token))).toEqual([]);
		error(await request('nonfriendSend', 'POST', messagePath(unconsented.id), alice.token, {content: 'Before consent'}),
			400, 'CANNOT_SEND_MESSAGES_TO_USER');
		expect(recordDispatches('nonfriendOpenAndDeniedSend', ['CHANNEL_CREATE', 'MESSAGE_CREATE'])
			.map(({user, event}) => [user, event])).toEqual([[alice.user_id, 'CHANNEL_CREATE']]);

		const updated = ok(await request('friendRequestsOff', 'PATCH', settings, bob.token, {friend_source_flags: 0}));
		expect(updated.friend_source_flags).toBe(0);
		outcomes.friendRequestsOff.body = {friend_source_flags: updated.friend_source_flags};
		error(await request('friendRequestPrivacyDenied', 'POST', relationships, alice.token, accountTag), 400, 'FRIEND_REQUEST_BLOCKED');
		const restored = ok(await request('friendRequestsRestored', 'PATCH', settings, bob.token, {friend_source_flags: 7}));
		expect(restored.friend_source_flags).toBe(7);
		outcomes.friendRequestsRestored.body = {friend_source_flags: restored.friend_source_flags};
		error(await request('unknownRecipient', 'POST', relationships, alice.token, {username: 'dmoracleabsent', discriminator: '0000'}),
			400, 'NO_USERS_WITH_FLUXERTAG_EXIST');
		expect(recordDispatches('friendRequestDenials', ['RELATIONSHIP_ADD', 'RELATIONSHIP_UPDATE', 'CHANNEL_CREATE'])).toEqual([]);

		expect(ok(await request('sendFriendByTag', 'POST', relationships, alice.token, accountTag)))
			.toMatchObject({id: bob.user_id, type: 4, user: {id: bob.user_id}});
		expect(ok(await request('pendingRecipient', 'GET', relationships, bob.token)))
			.toMatchObject([{id: alice.user_id, type: 3, user: {id: alice.user_id}}]);
		const pendingProfile = ok(await request('pendingProfile', 'GET', profilePath, alice.token));
		expect(pendingProfile).toMatchObject({user: {id: bob.user_id, username: bob.username, discriminator: '0000'}, profile_limited: true});
		expect(pendingProfile.user).not.toHaveProperty('email');
		error(await request('cannotAcceptOutgoing', 'PUT', `${relationships}/${bob.user_id}`, alice.token), 404, 'UNKNOWN_USER');
		expect(recordDispatches('friendRequest', ['RELATIONSHIP_ADD']).map(({user, data}) => [user, (data as {type: number}).type]))
			.toEqual([[alice.user_id, 4], [bob.user_id, 3]]);

		expect(ok(await request('acceptFriend', 'PUT', `${relationships}/${alice.user_id}`, bob.token)))
			.toMatchObject({id: alice.user_id, type: 1, user: {id: alice.user_id}});
		expect(ok(await request('senderFriend', 'GET', relationships, alice.token))).toMatchObject([{id: bob.user_id, type: 1}]);
		const friendProfile = ok(await request('friendProfile', 'GET', profilePath, alice.token));
		expect(friendProfile).toMatchObject({user: {id: bob.user_id, username: bob.username, discriminator: '0000'}});
		expect(friendProfile).not.toHaveProperty('profile_limited');
		const bobChannels = ok(await request('acceptedRecipientChannels', 'GET', channels, bob.token));
		expect(bobChannels).toMatchObject([{type: 1, recipients: [{id: alice.user_id}]}]);
		const dm: string = bobChannels[0].id;
		expect(dm).not.toBe(unconsented.id);
		aliases.set(dm, 'CONSENTED_DM');
		const aliceChannels = ok(await request('acceptedSenderChannels', 'GET', channels, alice.token));
		expect(aliceChannels.filter((channel: {id: string}) => channel.id === dm))
			.toMatchObject([{type: 1, recipients: [{id: bob.user_id}]}]);
		const acceptedEvents = recordDispatches('friendAcceptance', ['RELATIONSHIP_UPDATE', 'CHANNEL_CREATE']);
		expect(acceptedEvents.map(({user, event}) => [user, event])).toEqual([
			[bob.user_id, 'RELATIONSHIP_UPDATE'], [alice.user_id, 'RELATIONSHIP_UPDATE'],
			[bob.user_id, 'CHANNEL_CREATE'], [alice.user_id, 'CHANNEL_CREATE'],
		]);
		expect(acceptedEvents[2]?.data).toMatchObject({id: dm, type: 1, recipients: [{id: alice.user_id}]});
		expect(acceptedEvents[3]?.data).toMatchObject({id: dm, type: 1, recipients: [{id: bob.user_id}]});

		const [reopenA, reopenB] = await Promise.all([
			request('reopenSender', 'POST', channels, alice.token, {recipient_id: bob.user_id}),
			request('reopenRecipient', 'POST', channels, bob.token, {recipient_id: alice.user_id}),
		]);
		expect(ok(reopenA)).toMatchObject({id: dm, type: 1, recipients: [{id: bob.user_id}]});
		expect(ok(reopenB)).toMatchObject({id: dm, type: 1, recipients: [{id: alice.user_id}]});
		expect(recordDispatches('reopen', ['CHANNEL_CREATE']).map(({user}) => user).sort()).toEqual([alice.user_id, bob.user_id].sort());

		const first = ok(await request('sendFirst', 'POST', messagePath(dm), alice.token, {content: 'Hello from Alice', nonce: '6684201'}));
		const second = ok(await request('sendSecond', 'POST', messagePath(dm), bob.token, {content: 'Hello from Bob', nonce: '6684202'}));
		expect(first).toMatchObject({channel_id: dm, content: 'Hello from Alice', type: 0, author: {id: alice.user_id}});
		expect(second).toMatchObject({channel_id: dm, content: 'Hello from Bob', type: 0, author: {id: bob.user_id}});
		aliases.set(first.id, 'FIRST_MESSAGE');
		aliases.set(second.id, 'SECOND_MESSAGE');
		const saved = recordDispatches('messages', ['MESSAGE_CREATE']);
		for (const message of [first, second]) {
			const matching = saved.filter(({data}) => (data as {id: string}).id === message.id);
			expect(matching.map(({user}) => user).sort()).toEqual([alice.user_id, bob.user_id].sort());
			for (const entry of matching) expect(entry.data).toMatchObject({id: message.id, channel_id: dm, channel_type: 1, content: message.content});
		}
		const history = (label: string, token: string) => request(label, 'GET', messagePath(dm) + '?limit=25', token);
		for (const [token, label] of [[alice.token, 'historyAlice'], [bob.token, 'historyBob']] as const) {
			expect(ok(await history(label, token)).map((entry: {id: string}) => entry.id)).toEqual([second.id, first.id]);
		}
		expect(ok(await request('participantGetChannel', 'GET', channelPath(dm), bob.token)))
			.toMatchObject({id: dm, last_message_id: second.id, type: 1, recipients: [{id: alice.user_id}]});
		expect(ok(await request('outsiderList', 'GET', channels, charlie.token))).toEqual([]);
		error(await request('outsiderGetChannel', 'GET', channelPath(dm), charlie.token), 404, 'UNKNOWN_CHANNEL');
		error(await history('outsiderHistory', charlie.token), 404, 'UNKNOWN_CHANNEL');
		error(await request('outsiderSend', 'POST', messagePath(dm), charlie.token, {content: 'Outsider message'}), 404, 'UNKNOWN_CHANNEL');
		error(await request('anonymousHistory', 'GET', messagePath(dm)), 401, 'UNAUTHORIZED');
		error(await request('outsiderClose', 'DELETE', channelPath(dm), charlie.token), 404, 'UNKNOWN_CHANNEL');
		error(await request('anonymousClose', 'DELETE', channelPath(dm)), 401, 'UNAUTHORIZED');
		expect(recordDispatches('closeDenials', ['CHANNEL_DELETE'])).toEqual([]);
		for (const [label, dispatch] of [['closeSender', 'closeCaller'], ['repeatCloseSender', 'repeatCloseCaller']] as const) {
			expect(await request(label, 'DELETE', channelPath(dm), alice.token)).toEqual({status: 204, body: null});
			expect(recordDispatches(dispatch, ['CHANNEL_DELETE'])).toEqual([{
				user: alice.user_id,
				event: 'CHANNEL_DELETE',
				data: {id: dm, type: 1, last_message_id: second.id, last_pin_timestamp: null},
			}]);
		}
		const callerList = ok(await request('closedSenderList', 'GET', channels, alice.token));
		expect(callerList.every(({id}: {id: string}) => id !== dm)).toBe(true);
		expect(ok(await request('peerListAfterClose', 'GET', channels, bob.token)).some(({id}: {id: string}) => id === dm)).toBe(true);
		expect(ok(await request('callerDetailWhileClosed', 'GET', channelPath(dm), alice.token)))
			.toMatchObject({id: dm, recipients: [{id: bob.user_id}]});
		expect(ok(await history('callerHistoryWhileClosed', alice.token)).map(({id}: {id: string}) => id)).toEqual([second.id, first.id]);
		expect(ok(await request('callerReopensClosed', 'POST', channels, alice.token, {recipient_id: bob.user_id})))
			.toMatchObject({id: dm, type: 1, recipients: [{id: bob.user_id}]});
		const reopened = recordDispatches('callerReopenAfterClose', ['CHANNEL_CREATE']);
		expect(reopened.map(({user}) => user)).toEqual([alice.user_id]);
		expect(reopened[0]?.data).toMatchObject({id: dm, type: 1, recipients: [{id: bob.user_id}]});

		await repository.setInstancePolicyConfig({direct_messages_disabled: true});
		error(await request('instanceDisabledOpen', 'POST', channels, alice.token, {recipient_id: bob.user_id}), 400, 'DIRECT_MESSAGES_DISABLED');
		error(await request('instanceDisabledSend', 'POST', messagePath(dm), alice.token, {content: 'While disabled'}), 400, 'DIRECT_MESSAGES_DISABLED');
		await repository.setInstancePolicyConfig({direct_messages_disabled: false});
		expect(recordDispatches('outsiderAndInstanceDenials', ['CHANNEL_CREATE', 'MESSAGE_CREATE'])).toEqual([]);

		expect(ok(await request('recipientBlocksSender', 'PUT', `${relationships}/${alice.user_id}`, bob.token, {type: 2})))
			.toMatchObject({id: alice.user_id, type: 2});
		expect(ok(await request('blockedAccountRelationships', 'GET', relationships, alice.token))).toEqual([]);
		error(await request('blockedIncomingSend', 'POST', messagePath(dm), alice.token, {content: 'Blocked sender'}),
			400, 'CANNOT_SEND_MESSAGES_TO_USER');
		error(await request('blockedOutgoingSend', 'POST', messagePath(dm), bob.token, {content: 'Blocking sender'}),
			400, 'CANNOT_SEND_MESSAGES_TO_USER');
		expect(ok(await history('historyAfterBlock', alice.token)).map((entry: {id: string}) => entry.id)).toEqual([second.id, first.id]);
		expect(ok(await request('reopenAfterBlock', 'POST', channels, alice.token, {recipient_id: bob.user_id})))
			.toMatchObject({id: dm, type: 1, recipients: [{id: bob.user_id}]});
		const blockedEvents = recordDispatches('block', ['RELATIONSHIP_ADD', 'RELATIONSHIP_REMOVE', 'CHANNEL_CREATE', 'MESSAGE_CREATE']);
		expect(blockedEvents.some(({event}) => event === 'MESSAGE_CREATE')).toBe(false);
		expect(blockedEvents.every(({user}) => user === alice.user_id || user === bob.user_id)).toBe(true);

		const json = JSON.stringify({
			service: 'Pinned Fluxer API controllers on numeric loopback TCP',
			adapters: ['in-memory Cassandra and KV', 'recorded Gateway presence adapter calls', 'plain-text mention extraction'],
			outcomes, events,
		}, (key, value: unknown) => {
			if (typeof value !== 'string') return value;
			if (aliases.has(value)) return aliases.get(value);
			if (['timestamp', 'edited_timestamp', 'since', 'pinned_at', 'joined_at', 'created_at'].includes(key)) return 'TIMESTAMP';
			if (value === alice.token || value === bob.token || value === charlie.token) throw new Error('Authentication material in oracle report');
			return value;
		}, 2);
		writeFileSync(output, json + '\n', {flag: 'wx'});
	} finally {
		try {
			const listener = server;
			if (listener) await new Promise<void>((resolve, reject) => listener.close((error) => error ? reject(error) : resolve()));
		} finally {
			await harness.shutdown();
			presence.mockRestore();
			setInjectedMessageResponseDataService(undefined);
			config.instance.selfHosted = originalSelfHosted;
			config.breachedPasswordCheck.enabled = originalBreachCheck;
		}
	}
}, 30000);
