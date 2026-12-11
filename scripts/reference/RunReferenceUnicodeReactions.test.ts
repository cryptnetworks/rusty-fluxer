// SPDX-License-Identifier: AGPL-3.0-or-later

// Run against the pinned upstream checkout. HTTP is real local TCP. Dispatches
// are captured at the API's test Gateway adapter, before the Gateway enriches them.
import {randomBytes} from 'node:crypto';
import {once} from 'node:events';
import {writeFileSync} from 'node:fs';
import {isAbsolute} from 'node:path';
import {registerUser} from '@app/api/auth/tests/AuthTestUtils';
import {getConfig} from '@app/api/Config';
import {setInjectedMessageResponseDataService} from '@app/api/channel/services/message/MessageResponseDataService';
import {getInstanceConfigRepository} from '@app/api/middleware/ServiceSingletons';
import {createApiTestHarness} from '@app/api/test/ApiTestHarness';
import {RepositoryBackedMessageResponseDataService} from '@app/api/test/mocks/RepositoryBackedMessageResponseDataService';
import {NoopGatewayService} from '@app/api/test/NoopGatewayService';
import {AccountIdentityModes} from '@fluxer/constants/src/AccountIdentityConstants';
import {CaptchaProviders} from '@fluxer/constants/src/CaptchaConstants';
import {Permissions} from '@fluxer/constants/src/ChannelConstants';
import {UserFlags} from '@fluxer/constants/src/UserConstants';
import type {ContentRefs} from '@fluxer/markdown_parser/ts/ContentRefs';
import {serve} from '@hono/node-server';
import {bypass} from 'msw';
import {expect, test, vi} from 'vitest';

const THUMB = '👍';
const HEART = '❤️';
const SESSION = 'reaction-probe-local';
const ABSENT = '320000000000001';

function isolatedOutput(): string {
	const broker = new URL(process.env.FLUXER_REFERENCE_NATS_URL ?? '');
	if (
		broker.protocol !== 'nats:' ||
		broker.hostname !== '127.0.0.1' ||
		!broker.port ||
		broker.port === '0' ||
		broker.username ||
		broker.password ||
		(broker.pathname && broker.pathname !== '/') ||
		broker.search ||
		broker.hash
	) {
		throw new Error('Set a disposable numeric loopback NATS URL');
	}
	for (const name of ['FLUXER_NATS_URL', 'FLUXER_NATS_CORE_URL', 'FLUXER_NATS_JETSTREAM_URL']) {
		if (process.env[name] !== broker.href) throw new Error(`Set ${name} to the disposable broker`);
	}
	const output = process.env.FLUXER_REACTION_ORACLE_RESULT;
	if (!output || !isAbsolute(output)) throw new Error('Set FLUXER_REACTION_ORACLE_RESULT to a new absolute path');
	return output;
}

function plainRefs(content: string): ContentRefs {
	if (!/^[A-Za-z ]*$/u.test(content)) throw new Error('The fixture requires plain text');
	return {
		mentions: {users: [], roles: [], channels: [], everyone: false, here: false},
		mention_tokens: [],
		links: [],
		custom_emoji: [],
		standard_emoji: [],
		timestamps: [],
	};
}

class PlainReactionMessages extends RepositoryBackedMessageResponseDataService {
	override async extractMentions(contents: Array<string>) {
		return contents.map((content) => plainRefs(content).mentions);
	}

	protected override async requestContentRefs(contents: Array<string>) {
		return contents.map(plainRefs);
	}
}

type Method = 'GET' | 'POST' | 'PUT' | 'DELETE';
type Dispatch = {guild: string; event: string; data: unknown};
type Observation = {status: number; body: unknown; dispatches: Array<Dispatch>};

function normalize(value: unknown, aliases: ReadonlyMap<string, string>): unknown {
	if (typeof value === 'string') return aliases.get(value) ?? value;
	if (Array.isArray(value)) return value.map((field) => normalize(field, aliases));
	if (value && typeof value === 'object') {
		return Object.fromEntries(Object.entries(value).map(([key, field]) => [key, normalize(field, aliases)]));
	}
	return value;
}

test('pinned HTTP Unicode guild reactions and Guild dispatch adapter', async () => {
	const output = isolatedOutput();
	const config = getConfig();
	const previous = {selfHosted: config.instance.selfHosted, breachCheck: config.breachedPasswordCheck.enabled};
	const guildDispatch = vi.spyOn(NoopGatewayService.prototype, 'dispatchGuild');
	setInjectedMessageResponseDataService(new PlainReactionMessages());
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
				method: 'PATCH',
				path: `/test/users/${account.user_id}/flags`,
				headers: {Authorization: account.token},
				body: {flags: UserFlags.HAS_SESSION_STARTED.toString()},
			});
			expect([200, 204]).toContain(flags.status);
			return account;
		}

		const owner = await account('reactionoracleowner');
		const member = await account('reactionoraclemember');
		const outsider = await account('reactionoracleoutsider');
		const aliases = new Map([
			[owner.user_id, 'OWNER'],
			[member.user_id, 'MEMBER'],
			[outsider.user_id, 'OUTSIDER'],
			[SESSION, 'SESSION'],
			[ABSENT, 'ABSENT'],
		]);
		server = serve({fetch: harness.app.fetch, hostname: '127.0.0.1', port: 0});
		await once(server, 'listening');
		const address = server.address();
		if (!address || typeof address === 'string' || address.address !== '127.0.0.1') {
			throw new Error('Expected loopback HTTP');
		}
		const origin = `http://127.0.0.1:${address.port}/v1`;

		async function request(method: Method, path: string, auth?: string, data?: object | null) {
			const headers: Record<string, string> = {
				'X-Forwarded-For': '127.0.0.1',
				'Accept-Language': 'en-US',
				'X-Fluxer-Features': 'view_channel_members_permission,channel_threads,stage_channels',
			};
			if (auth) headers.Authorization = auth;
			if (data !== undefined) headers['Content-Type'] = 'application/json';
			const response = await fetch(
				bypass(origin + path, {
					method,
					headers,
					body: data === undefined ? undefined : JSON.stringify(data),
					signal: AbortSignal.timeout(10000),
					redirect: 'manual',
				}),
			);
			return {status: response.status, body: response.status === 204 ? null : await response.json()};
		}

		const created = await request('POST', '/guilds', owner.token, {name: 'Unicode Reaction Oracle', icon: null});
		expect(created.status).toBe(200);
		const guild: string = created.body.id;
		const channel: string = created.body.system_channel_id;
		aliases.set(guild, 'GUILD').set(channel, 'CHANNEL');
		const invite = await request('POST', `/channels/${channel}/invites`, owner.token, {});
		expect(invite.status).toBe(200);
		const joined = await request('POST', `/invites/${invite.body.code}`, member.token, null);
		expect(joined.status).toBe(200);
		const privateRoom = await request('POST', `/guilds/${guild}/channels`, owner.token, {
			type: 0,
			name: 'private reaction fixture',
			permission_overwrites: [{type: 0, id: guild, allow: '0', deny: Permissions.VIEW_CHANNEL.toString()}],
		});
		expect(privateRoom.status).toBe(200);
		const hidden: string = privateRoom.body.id;
		aliases.set(hidden, 'HIDDEN');

		const messages = (channelId = channel) => `/channels/${channelId}/messages`;
		const original = await request('POST', messages(), owner.token, {content: 'Ordinary test message'});
		const privateMessage = await request('POST', messages(hidden), owner.token, {content: 'Private test message'});
		expect([original.status, privateMessage.status]).toEqual([200, 200]);
		const message: string = original.body.id;
		const hiddenMessage: string = privateMessage.body.id;
		aliases.set(message, 'MESSAGE').set(hiddenMessage, 'HIDDEN_MESSAGE');

		const results: Record<string, Observation> = {};
		const messagePath = (channelId = channel, messageId = message) => `${messages(channelId)}/${messageId}`;
		const reactionPath = (emoji = THUMB, channelId = channel, messageId = message, session?: string) =>
			`${messagePath(channelId, messageId)}/reactions/${encodeURIComponent(emoji)}/@me` +
			(session ? `?session_id=${encodeURIComponent(session)}` : '');
		async function capture(
			label: string,
			method: Method,
			path: string,
			auth?: string,
			history: 'single' | 'list' | 'presence' | false = false,
		) {
			guildDispatch.mockClear();
			const response = await request(method, path, auth);
			const dispatches = guildDispatch.mock.calls
				.filter(([call]) => ['MESSAGE_REACTION_ADD', 'MESSAGE_REACTION_REMOVE', 'MESSAGE_DELETE'].includes(call.event))
				.map(([call]) => ({
					guild: String(call.guildId),
					event: call.event,
					data: JSON.parse(JSON.stringify(call.data)),
				}));
			expect(dispatches.every(({guild: dispatchedGuild}) => dispatchedGuild === guild)).toBe(true);
			const messageBody =
				history === 'list' ? response.body.find((entry: {id: string}) => entry.id === message) : response.body;
			let body = response.body;
			if (history === 'presence' && response.status === 200) {
				body = {target_present: response.body.some((entry: {id: string}) => entry.id === message)};
			} else if (history && response.status === 200) {
				expect(messageBody?.id).toBe(message);
				body = Object.hasOwn(messageBody, 'reactions') ? {reactions: messageBody.reactions} : {};
			}
			const record = {status: response.status, body, dispatches};
			results[label] = record;
			return record;
		}

		function reaction(emoji: string, count: number, me: boolean) {
			return {emoji: {id: null, name: emoji}, count, me};
		}
		function expectEvent(
			observation: Observation,
			event: string,
			userId: string,
			options?: {
				emoji?: string;
				channelId?: string;
				messageId?: string;
				sessionId?: string;
			},
		) {
			expect(observation).toEqual({
				status: 204,
				body: null,
				dispatches: [
					{
						guild,
						event,
						data: {
							channel_id: options?.channelId ?? channel,
							message_id: options?.messageId ?? message,
							emoji: {name: options?.emoji ?? THUMB},
							user_id: userId,
							...(options?.sessionId ? {session_id: options.sessionId} : {}),
						},
					},
				],
			});
		}
		const noContent = {status: 204, body: null, dispatches: []};
		async function verifyHistory(
			label: string,
			auth: string,
			expected: Array<ReturnType<typeof reaction>>,
			list = false,
		) {
			const observation = await capture(
				label,
				'GET',
				list ? messages() : messagePath(),
				auth,
				list ? 'list' : 'single',
			);
			expect(observation.status).toBe(200);
			expect(observation.dispatches).toEqual([]);
			expect((observation.body as {reactions?: unknown}).reactions ?? []).toEqual(expected);
		}

		await verifyHistory('initialHistory', owner.token, [], true);
		expectEvent(
			await capture('addFirst', 'PUT', reactionPath(THUMB, channel, message, SESSION), owner.token),
			'MESSAGE_REACTION_ADD',
			owner.user_id,
			{sessionId: SESSION},
		);
		expect(await capture('repeatAdd', 'PUT', reactionPath(), owner.token)).toEqual(noContent);
		await verifyHistory('ownerAfterFirst', owner.token, [reaction(THUMB, 1, true)]);
		await verifyHistory('memberAfterFirst', member.token, [reaction(THUMB, 1, false)], true);
		expectEvent(
			await capture('addSecond', 'PUT', reactionPath(), member.token),
			'MESSAGE_REACTION_ADD',
			member.user_id,
		);
		await verifyHistory('ownerAfterSecond', owner.token, [reaction(THUMB, 2, true)]);
		await verifyHistory('memberAfterSecond', member.token, [reaction(THUMB, 2, true)], true);
		expectEvent(
			await capture('removeFirst', 'DELETE', reactionPath(THUMB, channel, message, SESSION), owner.token),
			'MESSAGE_REACTION_REMOVE',
			owner.user_id,
			{sessionId: SESSION},
		);
		expect(await capture('repeatRemove', 'DELETE', reactionPath(), owner.token)).toEqual(noContent);
		await verifyHistory('ownerAfterRemoval', owner.token, [reaction(THUMB, 1, false)], true);
		await verifyHistory('memberAfterRemoval', member.token, [reaction(THUMB, 1, true)]);
		expectEvent(
			await capture('removeLast', 'DELETE', reactionPath(), member.token),
			'MESSAGE_REACTION_REMOVE',
			member.user_id,
		);
		await verifyHistory('afterLastRemoval', owner.token, [], true);

		const overwrite = await request('PUT', `/channels/${channel}/permissions/${member.user_id}`, owner.token, {
			type: 1,
			allow: '0',
			deny: Permissions.ADD_REACTIONS.toString(),
		});
		expect(overwrite.status).toBe(204);
		const denied = await capture('denyNewKind', 'PUT', reactionPath(HEART), member.token);
		expect(denied.status).toBe(403);
		expect(denied.dispatches).toEqual([]);
		expectEvent(
			await capture('introduceKind', 'PUT', reactionPath(HEART), owner.token),
			'MESSAGE_REACTION_ADD',
			owner.user_id,
			{emoji: HEART},
		);
		expectEvent(
			await capture('joinExistingKind', 'PUT', reactionPath(HEART), member.token),
			'MESSAGE_REACTION_ADD',
			member.user_id,
			{emoji: HEART},
		);
		expectEvent(
			await capture('removeWithoutAdd', 'DELETE', reactionPath(HEART), member.token),
			'MESSAGE_REACTION_REMOVE',
			member.user_id,
			{emoji: HEART},
		);

		expectEvent(
			await capture('addTextPresentationHeart', 'PUT', reactionPath('❤'), owner.token),
			'MESSAGE_REACTION_ADD',
			owner.user_id,
			{emoji: '❤'},
		);
		const variants = await capture('distinctHeartVariants', 'GET', messagePath(), owner.token, 'single');
		expect(variants.status).toBe(200);
		expect((variants.body as {reactions?: unknown}).reactions).toEqual(
			expect.arrayContaining([reaction('❤', 1, true), reaction(HEART, 1, true)]),
		);

		for (const [label, status, path, auth] of [
			['anonymousAdd', 401, reactionPath(), undefined],
			['outsiderAdd', 403, reactionPath(), outsider.token],
			['privateMemberAdd', 404, reactionPath(THUMB, hidden, hiddenMessage), member.token],
			['wrongChannelMessage', 404, reactionPath(THUMB, channel, hiddenMessage), owner.token],
			['missingAdd', 404, reactionPath(THUMB, channel, ABSENT), owner.token],
			['invalidUnicode', 400, reactionPath('hello'), owner.token],
		] as const) {
			const observation = await capture(label, 'PUT', path, auth);
			expect(observation.status, label).toBe(status);
			expect(observation.dispatches).toEqual([]);
		}
		expect(await capture('missingRemove', 'DELETE', reactionPath(THUMB, channel, ABSENT), owner.token)).toEqual(
			noContent,
		);
		expectEvent(
			await capture('privateOwnerAdd', 'PUT', reactionPath(THUMB, hidden, hiddenMessage), owner.token),
			'MESSAGE_REACTION_ADD',
			owner.user_id,
			{channelId: hidden, messageId: hiddenMessage},
		);

		const deleted = await capture('deleteMessage', 'DELETE', messagePath(), owner.token);
		expect(deleted.status).toBe(204);
		expect(deleted.dispatches).toHaveLength(1);
		expect(deleted.dispatches[0]?.event).toBe('MESSAGE_DELETE');
		const addDeleted = await capture('addDeleted', 'PUT', reactionPath(HEART), owner.token);
		expect(addDeleted.status).toBe(404);
		expect(addDeleted.dispatches).toEqual([]);
		expect(await capture('removeDeleted', 'DELETE', reactionPath(HEART), owner.token)).toEqual(noContent);
		const afterDelete = await capture('historyAfterDelete', 'GET', messages(), owner.token, 'presence');
		expect(afterDelete).toEqual({status: 200, body: {target_present: false}, dispatches: []});

		writeFileSync(
			output,
			JSON.stringify(
				normalize(
					{
						pinned: '59c8ccd2b5ea59df175581c3d1a70713b4d854fc',
						scope: 'actual loopback HTTP, test datastore and pre-Gateway guild dispatch adapter',
						results,
					},
					aliases,
				),
				null,
				2,
			),
			{flag: 'wx'},
		);
	} finally {
		if (server) {
			server.closeAllConnections();
			await new Promise<void>((resolve) => server!.close(() => resolve()));
		}
		await harness.shutdown();
		setInjectedMessageResponseDataService(undefined);
		config.instance.selfHosted = previous.selfHosted;
		config.breachedPasswordCheck.enabled = previous.breachCheck;
		guildDispatch.mockRestore();
	}
}, 60000);
