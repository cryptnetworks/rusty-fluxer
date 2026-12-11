// SPDX-License-Identifier: AGPL-3.0-or-later

// Run from the pinned upstream API checkout with an isolated loopback NATS.
// The stock request shapes go through real TCP and pinned Hono controllers.
import {randomBytes} from 'node:crypto';
import {once} from 'node:events';
import {writeFileSync} from 'node:fs';
import {isAbsolute} from 'node:path';
import {getConfig} from '@app/api/Config';
import {getInstanceConfigRepository} from '@app/api/middleware/ServiceSingletons';
import {createApiTestHarness} from '@app/api/test/ApiTestHarness';
import {CaptchaProviders} from '@fluxer/constants/src/CaptchaConstants';
import {serve} from '@hono/node-server';
import {bypass} from 'msw';
import {expect, test} from 'vitest';

const REVISION = '59c8ccd2b5ea59df175581c3d1a70713b4d854fc';
const IDENTITY = '/instance/setup/account-identity';
const TOKEN = '/instance/setup/token-checks';
const CONFIG = '/admin/instance/config';
const RECOVERY = '/users/@me/recovery-kit';
const KIT = /^(?:[0-9A-HJKMNP-TV-Z]{4}-){7}[0-9A-HJKMNP-TV-Z]{4}$/;
type Mode = 'username' | 'email';

function outputPath(): string {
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
	)
		throw new Error('A disposable numeric loopback NATS URL is required');
	for (const setting of ['FLUXER_NATS_URL', 'FLUXER_NATS_CORE_URL', 'FLUXER_NATS_JETSTREAM_URL']) {
		if (process.env[setting] !== broker.href) throw new Error(`Set ${setting} to the same disposable broker`);
	}
	const path = process.env.FLUXER_SETUP_ORACLE_RESULT;
	if (!path || !isAbsolute(path)) throw new Error('Set FLUXER_SETUP_ORACLE_RESULT to a fresh local absolute path');
	return path;
}

async function observe(mode: Mode) {
	const config = getConfig();
	const before = {
		selfHosted: config.instance.selfHosted,
		mode: config.instance.accountIdentity,
		tag: config.instance.tagStyle,
		token: config.instance.setup.token,
		configured: config.instance.setup.configured,
		email: config.email.enabled,
		breachCheck: config.breachedPasswordCheck.enabled,
	};
	const setupToken = randomBytes(32).toString('base64url');
	const password = `${randomBytes(20).toString('base64url')}Aa1!`;
	const newPassword = `${randomBytes(20).toString('base64url')}Aa1!`;
	const username = `wizard${mode}`;
	const email = `${username}@example.com`;
	const login = mode === 'email' ? email : username;
	const observations: Record<string, unknown> = {};
	config.instance.selfHosted = true;
	config.instance.accountIdentity = null;
	config.instance.tagStyle = null;
	config.instance.setup.token = setupToken;
	config.instance.setup.configured = false;
	config.email.enabled = false;
	config.breachedPasswordCheck.enabled = false;
	let harness: Awaited<ReturnType<typeof createApiTestHarness>> | undefined;
	let listener: ReturnType<typeof serve> | undefined;
	try {
		harness = await createApiTestHarness();
		const repository = getInstanceConfigRepository();
		await repository.updateCaptchaConfig({provider: CaptchaProviders.NONE});
		listener = serve({fetch: harness.app.fetch, hostname: '127.0.0.1', port: 0});
		await once(listener, 'listening');
		const address = listener.address();
		if (!address || typeof address === 'string' || address.address !== '127.0.0.1') {
			throw new Error('Expected an ephemeral IPv4 loopback API listener');
		}
		const root = `http://127.0.0.1:${address.port}`;
		async function request(method: string, path: string, body?: object, token?: string) {
			const headers: Record<string, string> = {'X-Forwarded-For': '127.0.0.1', 'Accept-Language': 'en-US'};
			if (token) headers.Authorization = token;
			if (body) headers['Content-Type'] = 'application/json';
			const response = await fetch(
				bypass(root + (path.startsWith('/.well-known/') ? path : `/v1${path}`), {
					method,
					headers,
					body: body ? JSON.stringify(body) : undefined,
					signal: AbortSignal.timeout(10000),
					redirect: 'manual',
				}),
			);
			return {status: response.status, body: response.status === 204 ? null : await response.json()};
		}
		async function denied(name: string, status: number, response: Awaited<ReturnType<typeof request>>) {
			expect(response.status, name).toBe(status);
			observations[name] = {
				status,
				code: response.body?.code,
				...(response.body?.errors
					? {
							fields: response.body.errors.map(({path, code}: {path: string; code: string}) => ({path, code})),
						}
					: {}),
			};
		}
		async function discovery(name: string, configured: boolean, adminExists: boolean) {
			const response = await request('GET', '/.well-known/fluxer');
			expect(response.status).toBe(200);
			const setup = response.body.app_public.setup;
			expect(setup.configured).toBe(configured);
			expect(await repository.isAdminBootstrapped()).toBe(adminExists);
			const registrationMode = response.body.registration.mode;
			expect(registrationMode).toBe(configured ? 'closed' : 'open');
			observations[name] = {
				configured,
				registration_mode: registrationMode,
				account_identity: response.body.features.account_identity,
				tag_style: response.body.features.tag_style,
				account_identity_locked: setup.account_identity_locked,
				account_identity_lock_reason: setup.account_identity_lock_reason,
				setup_token_required: setup.setup_token_required,
			};
		}
		await discovery('fresh', false, false);
		await denied('anonymousConfig', 401, await request('GET', CONFIG));
		await denied('missingToken', 400, await request('PUT', IDENTITY, {mode}));
		await denied('wrongToken', 400, await request('POST', TOKEN, {setup_token: randomBytes(32).toString('base64url')}));
		const checked = await request('POST', TOKEN, {setup_token: setupToken});
		expect(checked.status).toBe(204);
		observations.validToken = {status: checked.status};
		if (mode === 'username') {
			await denied(
				'invalidUsernameTags',
				400,
				await request('PUT', IDENTITY, {mode, tag_style: 'random', setup_token: setupToken}),
			);
		} else {
			const shared = await request('PUT', IDENTITY, {mode, tag_style: 'random', setup_token: setupToken});
			expect(shared).toEqual({status: 200, body: {mode, tag_style: 'random'}});
			observations.sharedTags = shared;
		}
		const transition = await request('PUT', IDENTITY, {mode, tag_style: 'none', setup_token: setupToken});
		expect(transition).toEqual({status: 200, body: {mode, tag_style: 'none'}});
		observations.identity = transition;
		await discovery('draft', false, false);
		const registered = await request('POST', '/auth/register', {
			username,
			password,
			...(mode === 'email' ? {email} : {}),
			setup_token: setupToken,
			date_of_birth: '1995-05-15',
			theme: 'dark',
			consent: true,
		});
		expect(registered.status).toBe(200);
		const session: string = registered.body.token;
		const id: string = registered.body.user_id;
		expect(Boolean(session) && Boolean(id) && registered.body.user?.username === username).toBe(true);
		observations.register = {status: registered.status, authenticated: true};
		await discovery('ownerClaimed', false, true);
		await denied('identityLocked', 409, await request('PUT', IDENTITY, {mode: 'email'}));
		const ownerConfig = await request('GET', CONFIG, undefined, session);
		expect(ownerConfig.status).toBe(200);
		expect(ownerConfig.body.account_identity).toMatchObject({mode, tag_style: 'none', locked: true});
		const {account_identity, app_public, integrations, media, policy, push_relay, registration} = ownerConfig.body;
		observations.ownerConfig = {
			status: ownerConfig.status,
			account_identity,
			shape: {
				sections: Object.keys(ownerConfig.body),
				branding: app_public.branding,
				policy,
				registrationMode: registration.mode,
				attachmentDecay: media.attachment_decay,
				pushRelayKeyNames: Object.keys(push_relay),
				pushRelayConsent: push_relay.relay_consent_accepted,
				emailKeyNames: Object.keys(integrations.email),
				emailSmtpKeyNames: Object.keys(integrations.email.smtp),
				gifKeyNames: Object.keys(integrations.gif),
				youtubeKeyNames: Object.keys(integrations.youtube),
			},
		};
		let currentSession = session;
		if (mode === 'username') {
			const emptyKit = await request('GET', RECOVERY, undefined, session);
			expect(emptyKit).toEqual({status: 200, body: {has_recovery_kit: false, created_at: null}});
			observations.emptyKit = emptyKit;
			await denied('needsSudo', 403, await request('POST', RECOVERY, {}, session));
			const kit = await request('POST', RECOVERY, {password}, session);
			expect(kit.status).toBe(200);
			expect(typeof kit.body.recovery_key === 'string' && KIT.test(kit.body.recovery_key)).toBe(true);
			observations.createKit = {status: kit.status, hasExpectedKey: true};
			const oldKey: string = kit.body.recovery_key;
			const recovered = await request('POST', '/auth/recover', {login, recovery_key: oldKey, password: newPassword});
			expect(recovered.status).toBe(200);
			expect(recovered.body.user_id === id && Boolean(recovered.body.token)).toBe(true);
			expect(
				typeof recovered.body.recovery_key === 'string' &&
					KIT.test(recovered.body.recovery_key) &&
					recovered.body.recovery_key !== oldKey,
			).toBe(true);
			observations.recover = {status: recovered.status, sameAccount: true, rotated: true};
			await denied('oldSession', 401, await request('GET', '/users/@me', undefined, session));
			await denied(
				'usedRecoveryKey',
				400,
				await request('POST', '/auth/recover', {login, recovery_key: oldKey, password: newPassword}),
			);
			currentSession = recovered.body.token;
		} else {
			await denied('emailKitDisabled', 400, await request('GET', RECOVERY, undefined, session));
		}
		const retention = await request('PATCH', CONFIG, {media: {attachment_decay: {enabled: false}}}, currentSession);
		expect(retention.status).toBe(200);
		observations.retention = {status: retention.status, enabled: retention.body.media.attachment_decay.enabled};
		const finished = await request(
			'PATCH',
			CONFIG,
			{
				registration: {mode: 'closed'},
				policy: {single_community_enabled: false},
				app_public: {setup: {configured: true}, branding: {product_name: 'Wizard Protocol Test'}},
			},
			currentSession,
		);
		expect(finished.status).toBe(200);
		expect(finished.body.app_public.setup.configured).toBe(true);
		observations.finish = {status: finished.status, configured: true, registration: finished.body.registration.mode};
		await discovery('finished', true, true);
		await denied(
			'closedRegistration',
			403,
			await request('POST', '/auth/register', {
				username: `second${mode}`,
				password,
				...(mode === 'email' ? {email: `second${mode}@example.com`} : {}),
				date_of_birth: '1995-05-15',
				theme: 'dark',
				consent: true,
			}),
		);
		const signedIn = await request('POST', '/auth/login', {login, password: mode === 'email' ? password : newPassword});
		expect(signedIn.status).toBe(200);
		expect(signedIn.body.user_id === id && Boolean(signedIn.body.token)).toBe(true);
		observations.signIn = {status: signedIn.status, sameAccount: true};
		return observations;
	} finally {
		if (listener) {
			listener.closeAllConnections();
			await new Promise<void>((resolve) => listener?.close(() => resolve()));
		}
		await harness?.shutdown();
		config.instance.selfHosted = before.selfHosted;
		config.instance.accountIdentity = before.mode;
		config.instance.tagStyle = before.tag;
		config.instance.setup.token = before.token;
		config.instance.setup.configured = before.configured;
		config.email.enabled = before.email;
		config.breachedPasswordCheck.enabled = before.breachCheck;
	}
}

test('fresh pinned self-hosted setup, first actor, configuration, recovery, and sign-in', async () => {
	const path = outputPath();
	const username = await observe('username');
	const email = await observe('email');
	writeFileSync(
		path,
		JSON.stringify(
			{pinned: REVISION, scope: 'actual loopback HTTP with upstream test datastore', username, email},
			null,
			2,
		),
		{flag: 'wx'},
	);
}, 90000);
