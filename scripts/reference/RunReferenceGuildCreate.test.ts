// SPDX-License-Identifier: AGPL-3.0-or-later

import {randomBytes} from 'node:crypto';
import {once} from 'node:events';
import {writeFileSync} from 'node:fs';
import {createAuthHarness, registerUser} from '@app/api/auth/tests/AuthTestUtils';
import {getConfig} from '@app/api/Config';
import {getInstanceConfigRepository} from '@app/api/middleware/ServiceSingletons';
import {AccountIdentityModes} from '@fluxer/constants/src/AccountIdentityConstants';
import {CaptchaProviders} from '@fluxer/constants/src/CaptchaConstants';
import {serve} from '@hono/node-server';
import {bypass} from 'msw';
import {expect, test} from 'vitest';

test('pinned guild create HTTP and default artifacts', async () => {
  const nats = new URL(process.env.FLUXER_REFERENCE_NATS_URL!);
  expect(nats.protocol).toBe('nats:');
  expect(nats.hostname).toBe('127.0.0.1');
  expect(nats.port).not.toBe('');
  for (const variable of ['FLUXER_NATS_URL', 'FLUXER_NATS_CORE_URL', 'FLUXER_NATS_JETSTREAM_URL']) {
    expect(process.env[variable]).toBe(nats.href);
  }
  const harness = await createAuthHarness();
  let server: ReturnType<typeof serve> | undefined;
  try {
    const config = getConfig();
    config.instance.selfHosted = true;
    config.breachedPasswordCheck.enabled = false;
    const repository = getInstanceConfigRepository();
    await repository.setAccountIdentityMode(AccountIdentityModes.USERNAME, 'setup');
    await repository.setAppPublicConfig({setup: {configured: true}});
    await repository.setRegistrationConfig({mode: 'open'});
    await repository.updateCaptchaConfig({provider: CaptchaProviders.NONE});
    await repository.setInstancePolicyConfig({guild_create_access: true, single_community_enabled: false});
    const password = `${randomBytes(20).toString('base64url')}Aa1!`;
    const makeAccount = async (username: string) => {
      const registered = await registerUser(harness, {
        username, password, date_of_birth: '1995-05-15', consent: true,
      });
      const flags = await harness.requestJson({
        method: 'PATCH', path: `/test/users/${registered.user_id}/flags`,
        headers: {Authorization: registered.token},
        body: {flags: (1n << 39n).toString()},
      });
      if (flags.status !== 200 && flags.status !== 204) throw new Error(`Fixture flag setup HTTP ${flags.status}`);
      return registered.user_id;
    };
    const owner = await makeAccount('oracleowner');
    const ordinary = await makeAccount('oraclemember');
    server = serve({fetch: harness.app.fetch, hostname: '127.0.0.1', port: 0});
    await once(server, 'listening');
    const address = server.address();
    if (!address || typeof address === 'string' || address.address !== '127.0.0.1') throw new Error('Not loopback');
    async function request(path: string, method = 'GET', body?: object, token?: string, features?: string) {
      const headers: Record<string, string> = {'Accept-Language': 'en-US', 'X-Forwarded-For': '127.0.0.1'};
      if (body) headers['Content-Type'] = 'application/json';
      if (token) headers.Authorization = token;
      if (features) headers['X-Fluxer-Features'] = features;
      const response = await fetch(bypass(`http://127.0.0.1:${address.port}/v1${path}`, {
        method, headers, body: body && JSON.stringify(body), signal: AbortSignal.timeout(10000),
      }));
      return {status: response.status, data: await response.json()};
    }
    const login = async (username: string) => {
      const {status, data} = await request('/auth/login', 'POST', {login: username, password});
      if (status !== 200 || typeof data.token !== 'string') throw new Error(`Synthetic HTTP login ${status}`);
      return data.token as string;
    };
    const token = await login('oracleowner');
    const outsider = await login('oraclemember');
    const form = {name: 'First Community', icon: null};
    const anonymous = await request('/guilds', 'POST', form);
    const created = await request('/guilds', 'POST', form, token);
    if (created.status !== 200 || typeof created.data.id !== 'string') {
      throw new Error(`Guild create HTTP ${created.status}: ${JSON.stringify(created.data)}`);
    }
    const id = created.data.id;
    const endpoints = await Promise.all([
      request(`/guilds/${id}/channels`, 'GET', undefined, token),
      request(`/guilds/${id}/roles`, 'GET', undefined, token),
      request(`/guilds/${id}/members/${owner}`, 'GET', undefined, token),
      request(`/guilds/${id}/channels`, 'GET', undefined, outsider),
    ]);
    const capableRoles = await request(`/guilds/${id}/roles`, 'GET', undefined, token,
      'view_channel_members_permission,channel_threads,stage_channels');
    const emptyFeatures = await request('/guilds', 'POST', {name: 'Empty Features Community', icon: null, empty_features: true}, token);
    await repository.setInstancePolicyConfig({guild_create_access: false});
    const denied = await request('/guilds', 'POST', form, outsider);
    await repository.setInstancePolicyConfig({guild_create_access: true, single_community_enabled: true});
    const single = await request('/guilds', 'POST', form, outsider);
    const names = new Map<string, string>([[owner,'OWNER'], [ordinary,'NONMEMBER'], [id,'GUILD']]);
    if (Array.isArray(endpoints[0].data)) for (const channel of endpoints[0].data) {
      names.set(channel.id, `CHANNEL_${channel.type}_${channel.name.replace(/[^a-z0-9]/gi,'_')}`);
    }
    if (emptyFeatures.status === 200) {
      names.set(emptyFeatures.data.id, 'EMPTY_FEATURES_GUILD');
      names.set(emptyFeatures.data.system_channel_id, 'EMPTY_FEATURES_TEXT');
    }
    function sanitize(value: unknown, key = ''): unknown {
      if (typeof value === 'string') {
        if (names.has(value)) return names.get(value);
        if (key === 'joined_at') return 'JOINED_AT';
        return value;
      }
      if (Array.isArray(value)) return value.map((item) => sanitize(item));
      if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, sanitize(v, k)]));
      return value;
    }
    writeFileSync(process.env.FLUXER_GUILD_ORACLE_RESULT!, JSON.stringify(sanitize({
      anonymous, created, channels: endpoints[0], roles: endpoints[1], owner: endpoints[2],
      nonmemberChannelDiscovery: endpoints[3], denied, single, capableRoles, emptyFeatures,
    }), null, 2), {flag: 'wx'});
    expect(anonymous.status).toBe(401);
    expect(created.data.owner_id).toBe(owner);
    expect(endpoints.slice(0, 3).map(({status}) => status)).toEqual([200, 200, 200]);
    expect(endpoints[0].data).toHaveLength(4);
    expect(endpoints[1].data).toHaveLength(1);
    expect(endpoints[3].status).toBeGreaterThanOrEqual(400);
    expect(denied).toMatchObject({status: 403, data: {code: 'GUILD_CREATION_PERMISSION_REQUIRED'}});
    expect(single.status).toBe(400);
    expect(capableRoles).toMatchObject({status: 200, data: [{permissions: '18014918304714305'}]});
    expect(emptyFeatures).toMatchObject({status: 200, data: {features: []}});
    expect(endpoints[2].data.user.global_name).toBeNull();
  } finally {
    if (server) {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server!.close(() => resolve()));
    }
    await harness.shutdown();
  }
});
