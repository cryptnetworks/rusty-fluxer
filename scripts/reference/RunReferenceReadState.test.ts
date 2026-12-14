// SPDX-License-Identifier: AGPL-3.0-or-later

// Run in the pinned upstream checkout. HTTP is loopback TCP, while presence
// observations come from the pinned test Gateway dispatch adapter.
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
import {atPreviousMillisecond} from '@fluxer/snowflake/src/SnowflakeUtils';
import {serve} from '@hono/node-server';
import {bypass} from 'msw';
import {expect, test, vi} from 'vitest';

function isolatedOutput(): string {
	const broker = new URL(process.env.FLUXER_REFERENCE_NATS_URL ?? '');
	if (broker.protocol !== 'nats:' || broker.hostname !== '127.0.0.1' || !broker.port || broker.port === '0' ||
		broker.username || broker.password || (broker.pathname && broker.pathname !== '/') || broker.search || broker.hash) {
		throw new Error('Set a disposable numeric loopback NATS URL');
	}
	for (const name of ['FLUXER_NATS_URL', 'FLUXER_NATS_CORE_URL', 'FLUXER_NATS_JETSTREAM_URL']) {
		if (process.env[name] !== broker.href) throw new Error(`Set ${name} to the disposable broker`);
	}
	const output = process.env.FLUXER_READ_STATE_ORACLE_RESULT;
	if (!output || !isAbsolute(output)) throw new Error('Set FLUXER_READ_STATE_ORACLE_RESULT to a new absolute scratch path');
	return output;
}

function plainRefs(content: string): ContentRefs {
	if (!/^[A-Za-z ]*$/u.test(content)) throw new Error('The fixture requires plain text');
	return {
		mentions: {users: [], roles: [], channels: [], everyone: false, here: false},
		mention_tokens: [], links: [], custom_emoji: [], standard_emoji: [], timestamps: [],
	};
}

class PlainReadStateMessages extends RepositoryBackedMessageResponseDataService {
	override async extractMentions(contents: Array<string>) {
		return contents.map((content) => plainRefs(content).mentions);
	}

	protected override async requestContentRefs(contents: Array<string>) {
		return contents.map(plainRefs);
	}
}

test('pinned HTTP ordinary text read acknowledgements and presence dispatch', async () => {
	const output = isolatedOutput();
	const config = getConfig();
	const before = {selfHosted: config.instance.selfHosted, breachCheck: config.breachedPasswordCheck.enabled};
	const presence = vi.spyOn(NoopGatewayService.prototype, 'dispatchPresence');
	setInjectedMessageResponseDataService(new PlainReadStateMessages());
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
		await repository.setInstancePolicyConfig({guild_create_access: true, single_community_enabled: false});
		async function account(username: string) {
			const password = `${randomBytes(20).toString('base64url')}Aa1!`;
			const account = await registerUser(harness, {username, password, date_of_birth: '1995-05-15', consent: true});
			const flags = await harness.requestJson({
				method: 'PATCH', path: `/test/users/${account.user_id}/flags`,
				headers: {Authorization: account.token}, body: {flags: UserFlags.HAS_SESSION_STARTED.toString()},
			});
			expect([200, 204]).toContain(flags.status);
			return account;
		}
		const owner = await account('readoracleowner');
		const outsider = await account('readoracleoutsider');
		const aliases = new Map([[owner.user_id, 'OWNER'], [outsider.user_id, 'OUTSIDER']]);
		const absent = '320000000000001';
		aliases.set(absent, 'ABSENT');
		server = serve({fetch: harness.app.fetch, hostname: '127.0.0.1', port: 0});
		await once(server, 'listening');
		const address = server.address();
		if (!address || typeof address === 'string' || address.address !== '127.0.0.1') throw new Error('Expected loopback HTTP');
		const origin = `http://127.0.0.1:${address.port}/v1`;
		async function request(path: string, auth: string | undefined, data?: object) {
			const headers: Record<string, string> = {
				'X-Forwarded-For': '127.0.0.1',
				'Accept-Language': 'en-US',
				'X-Fluxer-Features': 'view_channel_members_permission,channel_threads,stage_channels',
			};
			if (auth) headers.Authorization = auth;
			if (data !== undefined) headers['Content-Type'] = 'application/json';
			const response = await fetch(bypass(origin + path, {
				method: data === undefined ? 'GET' : 'POST', headers, body: data === undefined ? undefined : JSON.stringify(data),
				signal: AbortSignal.timeout(10000), redirect: 'manual',
			}));
			return {status: response.status, body: response.status === 204 ? null : await response.json()};
		}
		const created = await request('/guilds', owner.token, {name: 'Read State Oracle', icon: null});
		expect(created.status).toBe(200);
		const guild: string = created.body.id;
		const channel: string = created.body.system_channel_id;
		aliases.set(guild, 'GUILD').set(channel, 'CHANNEL');
		const messages = `/channels/${channel}/messages`;
		const older = await request(messages, owner.token, {content: 'Older plain message', nonce: '669001'});
		const newer = await request(messages, owner.token, {content: 'Newer plain message', nonce: '669002'});
		expect([older.status, newer.status]).toEqual([200, 200]);
		const first: string = older.body.id;
		const last: string = newer.body.id;
		const previousMillisecond = atPreviousMillisecond(first);
		expect(BigInt(first) < BigInt(last)).toBe(true);
		aliases.set(first, 'FIRST').set(last, 'LAST').set(previousMillisecond, 'BEFORE_FIRST_MILLISECOND');

		const results: Record<string, Awaited<ReturnType<typeof request>> & {
			dispatches: Array<{user: string; event: string; data: unknown}>;
		}> = {};
		async function capture(label: string, path: string, auth: string | undefined, data?: object) {
			presence.mockClear();
			const response = await request(path, auth, data);
			const dispatches = presence.mock.calls.flatMap(([call]) => call.event === 'MESSAGE_ACK' ? [{
				user: String(call.userId), event: call.event, data: call.data,
			}] : []);
			expect(dispatches.every(({user}) => aliases.has(user))).toBe(true);
			results[label] = {...response, dispatches};
			return response;
		}
		const single = (messageId: string) => `${messages}/${messageId}/ack`;
		const entry = (messageId: string, channelId = channel) => ({channel_id: channelId, message_id: messageId});
		const batch = (messageId: string) => ({read_states: [entry(messageId)]});
		expect((await capture('advanceSingle', single(last), owner.token, {})).status).toBe(204);
		expect((await capture('olderSingle', single(first), owner.token, {mention_count: 2})).status).toBe(204);
		expect((await capture('olderAutomatic', '/read-states/ack', owner.token, batch(first))).status).toBe(200);
		expect((await capture('manualRewind', '/read-states/ack', owner.token, {
			read_states: [{...entry(first), manual: true, mention_count: 1}],
		})).status).toBe(200);
		await capture('manualClear', '/read-states/ack', owner.token, {read_states: [{...entry('0'), manual: true, mention_count: 0}]});
		await capture('manualChannelBaseline', '/read-states/ack', owner.token, {
			read_states: [{...entry(channel), manual: true, mention_count: 0}],
		});
		await capture('manualFirstPageBoundary', '/read-states/ack', owner.token, {
			read_states: [{...entry(previousMillisecond), manual: true, mention_count: 0}],
		});
		expect((await capture('advanceBulk', '/read-states/ack-bulk', owner.token, batch(last))).status).toBe(204);
		expect((await capture('olderBulk', '/read-states/ack-bulk', owner.token, batch(first))).status).toBe(204);
		await capture('emptyBatch', '/read-states/ack', owner.token, {read_states: []});
		await capture('missingChannelBatch', '/read-states/ack', owner.token, {read_states: [entry(last, absent)]});
		expect((await capture('anonymousSingle', single(last), undefined, {})).status).toBe(401);
		expect((await capture('outsiderHistory', messages, outsider.token)).status).toBe(403);

		const wireRows = [
			{label: 'advanceSingle', messageId: last, mentions: 0, single: true},
			{label: 'olderSingle', messageId: last, mentions: 0, single: true},
			{label: 'olderAutomatic', messageId: last, mentions: 0},
			{label: 'manualRewind', messageId: first, mentions: 1, manual: true},
			{label: 'manualClear', messageId: '0', mentions: 0, manual: true},
			{label: 'manualChannelBaseline', messageId: channel, mentions: 0, manual: true},
			{label: 'manualFirstPageBoundary', messageId: previousMillisecond, mentions: 0, manual: true},
			{label: 'advanceBulk', messageId: last, mentions: 0, single: true},
			{label: 'olderBulk', messageId: last, mentions: 0, single: true},
		];
		for (const {label, messageId, mentions, manual, single: emptyBody} of wireRows) {
			expect(results[label]?.status).toBe(emptyBody ? 204 : 200);
			expect(results[label]?.body).toEqual(emptyBody ? null : {
				read_states: [{
					id: channel, last_message_id: messageId, mention_count: mentions, last_pin_timestamp: null, version: '0',
				}],
			});
			expect(results[label]?.dispatches).toEqual([{
				user: owner.user_id, event: 'MESSAGE_ACK',
				data: {channel_id: channel, message_id: messageId, mention_count: mentions, version: '0', ...(manual ? {manual} : {})},
			}]);
		}
		expect(results.emptyBatch?.status).toBe(400);
		expect(results.missingChannelBatch).toEqual({status: 200, body: {read_states: []}, dispatches: []});

		function normalize(value: unknown): unknown {
			if (typeof value === 'string') return aliases.get(value) ?? value;
			if (Array.isArray(value)) return value.map(normalize);
			if (value && typeof value === 'object') {
				return Object.fromEntries(Object.entries(value).map(([key, field]) => [key, normalize(field)]));
			}
			return value;
		}
		writeFileSync(output, JSON.stringify(normalize({
			pinned: '59c8ccd2b5ea59df175581c3d1a70713b4d854fc',
			scope: 'actual loopback HTTP, test datastore and Gateway adapter',
			results,
		}), null, 2), {flag: 'wx'});
	} finally {
		if (server) {
			server.closeAllConnections();
			await new Promise<void>((resolve) => server!.close(() => resolve()));
		}
		await harness.shutdown();
		config.instance.selfHosted = before.selfHosted;
		config.breachedPasswordCheck.enabled = before.breachCheck;
		presence.mockRestore();
	}
}, 60000);
