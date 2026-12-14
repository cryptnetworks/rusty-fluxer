// SPDX-License-Identifier: AGPL-3.0-or-later

// Run against the pinned upstream checkout with the authorized local WSL launcher.
// The test API forwards ordinary reaction dispatches through the pinned NATS client.
import {spawn} from 'node:child_process';
import {randomBytes} from 'node:crypto';
import {once} from 'node:events';
import {writeFileSync} from 'node:fs';
import {createConnection, createServer, type Server as NetServer, type Socket} from 'node:net';
import {dirname, isAbsolute, join} from 'node:path';
import {createInterface} from 'node:readline';
import {setTimeout as delay} from 'node:timers/promises';
import {registerUser} from '@app/api/auth/tests/AuthTestUtils';
import {getConfig} from '@app/api/Config';
import {setInjectedMessageResponseDataService} from '@app/api/channel/services/message/MessageResponseDataService';
import {GatewayRpcClient} from '@app/api/infrastructure/GatewayRpcClient';
import {GatewayService} from '@app/api/infrastructure/GatewayService';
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
import {WebSocket} from 'undici';
import {expect, test, vi} from 'vitest';

const THUMB = '👍';
const WSL_DISTRIBUTION = process.env.FLUXER_LIVE_REACTION_WSL_DISTRIBUTION ?? 'Ubuntu-24.04';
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
	const output = process.env.FLUXER_LIVE_REACTION_RESULT;
	if (!output || !isAbsolute(output)) throw new Error('Set FLUXER_LIVE_REACTION_RESULT to a new absolute path');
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
function normalize(value: unknown, aliases: ReadonlyMap<string, string>): unknown {
	if (typeof value === 'string') return aliases.get(value) ?? value;
	if (Array.isArray(value)) return value.map((field) => normalize(field, aliases));
	if (value && typeof value === 'object') {
		return Object.fromEntries(Object.entries(value).map(([key, field]) => [key, normalize(field, aliases)]));
	}
	return value;
}

test('pinned HTTP reaction reaches authorized sessions over the live pinned Gateway', async () => {
	const output = isolatedOutput();
	const config = getConfig();
	const previous = {selfHosted: config.instance.selfHosted, breachCheck: config.breachedPasswordCheck.enabled};
	const guildDispatch = vi.spyOn(NoopGatewayService.prototype, 'dispatchGuild');
	setInjectedMessageResponseDataService(new PlainReactionMessages());
	const harness = await createApiTestHarness();
	let server: ReturnType<typeof serve> | undefined;
	let gatewayProcess: ReturnType<typeof spawn> | undefined;
	let stopMux: (() => void) | undefined;
	let forward: NetServer | undefined;
	const forwards = new Set<Socket>();
	const opened: Array<Peer> = [];
	const rpcTrace: Array<{type: string; status: number}> = [];
	const sensitive = new Set<string>();
	let runtimeOutput = '';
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
		for (const identity of [owner, member, outsider]) sensitive.add(identity.token);
		sensitive.add(config.internal.gatewayRpcAuthToken);
		const aliases = new Map([
			[owner.user_id, 'OWNER'],
			[member.user_id, 'MEMBER'],
			[outsider.user_id, 'OUTSIDER'],
		]);
		server = serve({
			fetch: async (request) => {
				const isRpc = new URL(request.url).pathname === '/internal/rpc';
				const input = isRpc ? await request.clone().json() : undefined;
				const response = await harness.app.fetch(request);
				if (isRpc && /^[a-z_]{1,40}$/u.test(input?.type ?? '')) {
					rpcTrace.push({type: input.type, status: response.status});
				}
				return response;
			},
			hostname: '127.0.0.1',
			port: 0,
		});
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

		const launcher = process.env.FLUXER_LIVE_REACTION_LAUNCHER ?? '';
		const gatewayRoot = process.env.FLUXER_LIVE_REACTION_WSL_GATEWAY ?? '';
		const otpRoot = process.env.FLUXER_LIVE_REACTION_WSL_OTP ?? '';
		const checkout = process.env.FLUXER_LIVE_REACTION_WSL_CHECKOUT ?? '';
		if (
			!/^\/mnt\/[a-z]\//u.test(launcher) ||
			!launcher.endsWith('/run-pinned-gateway-mux.sh') ||
			!gatewayRoot.startsWith('/') ||
			!otpRoot.startsWith('/') ||
			!checkout.startsWith('/') ||
			!/^[a-zA-Z0-9_.-]+$/u.test(WSL_DISTRIBUTION)
		) {
			throw new Error('Use the authorized disposable numeric-loopback WSL launcher');
		}
		const natsPort = new URL(process.env.FLUXER_REFERENCE_NATS_URL!).port;
		const pipe = multiplex(
			launcher.replace(/run-pinned-gateway-mux\.sh$/u, 'loopback-mux.py'),
			address.port,
			Number(natsPort),
		);
		stopMux = pipe.close;
		const endpoints = await pipe.ready;
		gatewayProcess = spawn(
			'wsl.exe',
			['-d', WSL_DISTRIBUTION, '--exec', 'bash', launcher, ...endpoints.map(String), gatewayRoot, otpRoot, checkout],
			{
				windowsHide: true,
				stdio: ['ignore', 'pipe', 'pipe'],
			},
		);
		let gatewayFailed = false;
		gatewayProcess.on('error', () => {
			gatewayFailed = true;
		});
		for (const output of [gatewayProcess.stdout, gatewayProcess.stderr]) {
			output?.setEncoding('utf8');
			output?.on('data', (content: string) => {
				runtimeOutput = (runtimeOutput + content).slice(-12000);
			});
		}
		const gatewayPort = await eventually(
			() => {
				if (gatewayFailed || gatewayProcess?.exitCode !== null)
					throw new Error('Cached pinned Gateway exited before readiness');
				const port = runtimeOutput.match(/GATEWAY_PORT (\d+)/)?.[1];
				return port;
			},
			'cached pinned Gateway loopback readiness',
			15000,
		);
		forward = createServer((client) => {
			forwards.add(client);
			const bridge = spawn(
				'wsl.exe',
				[
					'-d',
					WSL_DISTRIBUTION,
					'--exec',
					'python3',
					'-I',
					'-B',
					launcher.replace(/run-pinned-gateway-mux\.sh$/u, 'loopback-connect.py'),
					gatewayPort,
				],
				{
					windowsHide: true,
					stdio: ['pipe', 'pipe', 'ignore'],
				},
			);
			bridge.on('error', () => client.destroy());
			bridge.stdin.on('error', () => client.destroy());
			client.on('error', () => bridge.stdin.end());
			client.on('close', () => {
				forwards.delete(client);
				bridge.stdin.end();
			});
			client.pipe(bridge.stdin);
			bridge.stdout.pipe(client);
		});
		forward.listen(0, '127.0.0.1');
		await once(forward, 'listening');
		const tunnel = forward.address();
		if (!tunnel || typeof tunnel === 'string' || tunnel.address !== '127.0.0.1') {
			throw new Error('Dependency did not expose a strict local fixture socket');
		}
		const health = await fetch(bypass(`http://127.0.0.1:${tunnel.port}/_health`, {signal: AbortSignal.timeout(4000)}));
		if (health.status !== 200) throw new Error(`Pinned loopback Gateway health status ${health.status}`);
		await health.arrayBuffer();
		const gatewayUrl = `ws://127.0.0.1:${tunnel.port}/?v=1&encoding=json`;
		const peers = [owner, member, outsider].map((identity) => {
			const peer = new Peer(gatewayUrl, identity.user_id);
			opened.push(peer);
			return peer;
		});
		const [authorSocket, memberSocket, outsiderSocket] = peers;
		const [authorReady, memberReady, outsiderReady] = await Promise.all(
			peers.map((peer, index) => peer.identify([owner, member, outsider][index]!.token)),
		);
		expect(authorReady.guilds.some(({id}: {id: string}) => id === guild)).toBe(true);
		expect(memberReady.guilds.some(({id}: {id: string}) => id === guild)).toBe(true);
		expect(outsiderReady.guilds.some(({id}: {id: string}) => id === guild)).toBe(false);

		const liveService = new GatewayService();
		guildDispatch.mockImplementation(async (event) => {
			if (event.event === 'MESSAGE_REACTION_ADD' || event.event === 'MESSAGE_REACTION_REMOVE') {
				await liveService.dispatchGuild(event);
			}
		});
		const reactionPath = (channelId: string, messageId: string, session?: string) =>
			`${messages(channelId)}/${messageId}/reactions/${encodeURIComponent(THUMB)}/@me` +
			(session ? `?session_id=${encodeURIComponent(session)}` : '');
		async function assertEvent(peer: Peer, event: string, room: string, target: string) {
			const frame = await peer.wait((frame) => frame.t === event && frame.d?.message_id === target, event);
			expect(frame.d).toMatchObject({
				channel_id: room,
				message_id: target,
				guild_id: guild,
				user_id: owner.user_id,
				emoji: {name: THUMB},
				member: {user: {id: owner.user_id}},
			});
			if (!frame.d) throw new Error('Pinned reaction dispatch has no payload');
			expect(Object.hasOwn(frame.d, 'session_id')).toBe(false);
			return {
				event,
				data: {
					channel_id: room,
					message_id: target,
					guild_id: guild,
					user_id: owner.user_id,
					emoji: frame.d.emoji,
					member_user: frame.d.member.user.id,
				},
			};
		}
		const authorSession = authorReady.session_id;
		expect(typeof authorSession).toBe('string');
		aliases.set(authorSession, 'OWNER_SESSION');
		const added = await request('PUT', reactionPath(channel, message, authorSession), owner.token);
		expect(added).toEqual({status: 204, body: null});
		const memberAdd = await assertEvent(memberSocket, 'MESSAGE_REACTION_ADD', channel, message);
		const privateAdd = await request('PUT', reactionPath(hidden, hiddenMessage), owner.token);
		expect(privateAdd).toEqual({status: 204, body: null});
		const authorPrivateAdd = await assertEvent(authorSocket, 'MESSAGE_REACTION_ADD', hidden, hiddenMessage);
		const removed = await request('DELETE', reactionPath(channel, message, authorSession), owner.token);
		expect(removed).toEqual({status: 204, body: null});
		const memberRemove = await assertEvent(memberSocket, 'MESSAGE_REACTION_REMOVE', channel, message);
		await delay(750);
		expect(authorSocket.reactionsFor(message)).toEqual([]);
		expect(memberSocket.reactionsFor(hiddenMessage)).toEqual([]);
		expect(outsiderSocket.reactionsFor(message)).toEqual([]);
		expect(outsiderSocket.reactionsFor(hiddenMessage)).toEqual([]);
		writeFileSync(
			output,
			JSON.stringify(
				normalize(
					{
						pinned: '59c8ccd2b5ea59df175581c3d1a70713b4d854fc',
						scope: 'actual loopback API controllers and pinned Gleam/Erlang WebSockets via stock Gateway RPC over NATS',
						publicAdd: {
							status: added.status,
							authorizedMember: memberAdd,
							originatingSocketExcluded: true,
							outsiderExcluded: true,
						},
						privateAdd: {
							status: privateAdd.status,
							owner: authorPrivateAdd,
							hiddenFromOrdinaryMember: true,
							outsiderExcluded: true,
						},
						publicRemove: {
							status: removed.status,
							authorizedMember: memberRemove,
							originatingSocketExcluded: true,
							outsiderExcluded: true,
						},
					},
					aliases,
				),
				null,
				2,
			),
			{flag: 'wx'},
		);
	} catch (error) {
		if (gatewayProcess && !gatewayProcess.killed && gatewayProcess.exitCode === null) {
			console.error('Live comparison did not complete while the cached Gateway launcher was active.');
		}
		for (const value of sensitive) runtimeOutput = runtimeOutput.split(value).join('[fixture-secret]');
		writeFileSync(
			join(dirname(output), 'fixture-diagnostics.json'),
			JSON.stringify(
				{
					rpcTrace,
					socketEvents: opened.map((peer) => peer.events()),
					runtime: runtimeOutput,
				},
				null,
				2,
			),
			{flag: 'wx'},
		);
		throw error;
	} finally {
		for (const peer of opened) peer.close();
		for (const socket of forwards) socket.destroy();
		forward?.close();
		await GatewayRpcClient.resetForTests();
		if (gatewayProcess && gatewayProcess.exitCode === null) {
			writeFileSync(join(dirname(output), 'gateway.stop'), '', {flag: 'wx'});
			await Promise.race([once(gatewayProcess, 'exit'), delay(4000)]);
			if (gatewayProcess.exitCode === null) gatewayProcess.kill();
		}
		stopMux?.();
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
}, 90000);

async function eventually<T>(read: () => T | undefined, label: string, timeout = 6000): Promise<T> {
	const deadline = Date.now() + timeout;
	do {
		const value = read();
		if (value !== undefined) return value;
		await delay(25);
	} while (Date.now() < deadline);
	throw new Error(`Timed out awaiting ${label}`);
}

function multiplex(script: string, http: number, nats: number) {
	const child = spawn('wsl.exe', ['-d', WSL_DISTRIBUTION, '--exec', 'python3', '-I', '-B', script], {
		windowsHide: true,
		stdio: ['pipe', 'pipe', 'ignore'],
	});
	const sockets = new Map<string, Socket>();
	let bound: Array<number> | undefined;
	let failed = false;
	child.on('error', () => {
		failed = true;
	});
	child.stdin.on('error', () => {
		failed = true;
	});
	const write = (record: object) => {
		if (!child.stdin.destroyed && !child.stdin.writableEnded) child.stdin.write(`${JSON.stringify(record)}\n`);
	};
	createInterface({input: child.stdout}).on('line', (line) => {
		const frame = JSON.parse(line);
		switch (frame.op) {
			case 'ready':
				if (
					Array.isArray(frame.ports) &&
					frame.ports.length === 2 &&
					frame.ports.every((port: number) => Number.isInteger(port) && port > 1023 && port < 65536)
				)
					bound = frame.ports;
				return;
			case 'open': {
				const port = frame.lane === 'http' ? http : frame.lane === 'nats' ? nats : 0;
				if (!port || !/^[1-9][0-9]{0,4}$/u.test(frame.id) || sockets.size >= 30) return;
				const socket = createConnection(port, '127.0.0.1');
				sockets.set(frame.id, socket);
				socket.on('data', (chunk) => write({op: 'data', id: frame.id, payload: chunk.toString('base64')}));
				socket.on('error', () => socket.destroy());
				socket.on('close', () => {
					sockets.delete(frame.id);
					write({op: 'close', id: frame.id});
				});
				return;
			}
			case 'data':
				sockets.get(frame.id)?.write(Buffer.from(frame.payload, 'base64'));
				return;
			case 'close':
				sockets.get(frame.id)?.end();
		}
	});
	return {
		ready: eventually(() => {
			if (failed || child.exitCode !== null) throw new Error('Disposable multiplex bridge exited');
			return bound;
		}, 'two strict loopback pipe bindings'),
		close: () => {
			for (const socket of sockets.values()) socket.destroy();
			child.stdin.end();
			const timer = setTimeout(() => {
				if (child.exitCode === null) child.kill();
			}, 2000);
			timer.unref();
		},
	};
}

// READY carries fixture identity and other client boot fields. Copy only the
// specific fields needed for the assertions to the sanitized report.
type WireData = {
	message_id?: string;
	user?: {id: string};
	guilds: Array<{id: string}>;
	session_id: string;
	emoji: {name: string};
	member: {user: {id: string}};
};
type Frame = {op: number; t?: string; d?: WireData};

class Peer {
	private readonly socket: WebSocket;
	private readonly received: Array<Frame> = [];
	private problem?: string;
	constructor(
		url: string,
		readonly id: string,
	) {
		this.socket = new WebSocket(url);
		this.socket.addEventListener('message', (event) => {
			if (typeof event.data === 'string') {
				try {
					this.received.push(JSON.parse(event.data));
				} catch {
					this.problem = 'Invalid Gateway JSON';
				}
			}
		});
		this.socket.addEventListener('error', (event) => {
			const code = (event as ErrorEvent).error?.cause?.code;
			this.problem = typeof code === 'string' ? `WebSocket transport error (${code})` : 'WebSocket transport error';
		});
		this.socket.addEventListener('close', (event) => {
			this.problem = `Gateway closed the fixture socket (${event.code})`;
		});
	}
	async wait(matches: (frame: Frame) => boolean, label: string, timeout?: number) {
		return eventually(
			() => {
				if (this.problem) throw new Error(this.problem);
				return this.received.find(matches);
			},
			label,
			timeout,
		);
	}
	async identify(token: string) {
		await this.wait((frame) => frame.op === 10, 'HELLO');
		this.socket.send(
			JSON.stringify({
				op: 2,
				d: {
					token,
					flags: 28,
					properties: {os: 'windows', browser: 'Chrome', device: 'Chrome'},
				},
			}),
		);
		const ready = await this.wait((frame) => frame.t === 'READY', 'READY', 18000);
		expect(ready.d?.user?.id).toBe(this.id);
		if (!ready.d) throw new Error('Pinned Gateway READY has no payload');
		return ready.d;
	}
	reactionsFor(id: string) {
		return this.received.filter((frame) => frame.t?.startsWith('MESSAGE_REACTION') && frame.d?.message_id === id);
	}
	events() {
		return this.received.map((frame) => frame.t ?? frame.op);
	}
	close() {
		if (this.socket.readyState === WebSocket.OPEN) this.socket.close(1000);
	}
}
