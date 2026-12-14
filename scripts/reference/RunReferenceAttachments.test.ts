// SPDX-License-Identifier: AGPL-3.0-or-later

// Copy this test to fluxer_api/src/api/test in a disposable checkout of the pinned upstream.
// It runs the real API over TCP with upstream test adapters and an isolated loopback NATS.
import {createHash, randomBytes} from 'node:crypto';
import {once} from 'node:events';
import {writeFileSync} from 'node:fs';
import {isAbsolute} from 'node:path';
import {Readable} from 'node:stream';
import {createAuthHarness, registerUser} from '@app/api/auth/tests/AuthTestUtils';
import {getConfig} from '@app/api/Config';
import {getInstanceConfigRepository} from '@app/api/middleware/ServiceSingletons';
import {server as mockServer} from '@app/api/test/msw/server';
import {AccountIdentityModes} from '@fluxer/constants/src/AccountIdentityConstants';
import {CaptchaProviders} from '@fluxer/constants/src/CaptchaConstants';
import {serve} from '@hono/node-server';
import {bypass, HttpResponse, http} from 'msw';
import {expect, test} from 'vitest';

const filename = 'harmless.txt';
const source = Buffer.from('Rusty Fluxer attachment contract.\nOnly plain text.\n', 'utf8');
const sha256 = (content: Uint8Array) => createHash('sha256').update(content).digest('hex');
const headerNames = [
  'content-type', 'content-length', 'accept-ranges', 'content-range', 'content-disposition',
  'etag', 'last-modified', 'cache-control', 'cdn-cache-control', 'vary',
  'x-content-type-options', 'referrer-policy', 'content-security-policy', 'cross-origin-resource-policy',
];

async function recordFile(response: Response) {
  const bytes = Buffer.from(await response.arrayBuffer());
  const headers = Object.fromEntries(headerNames.flatMap((key) => {
    const value = response.headers.get(key);
    return value === null ? [] : [[key, key === 'last-modified' ? '<HTTP-DATE>' : value]];
  }));
  return {status: response.status, headers, bytes: bytes.length, sha256: sha256(bytes)};
}

function publicError(status: number, body: any) {
  return {status, ...(body?.code ? {code: body.code, message: body.message} : {})};
}

function isolatedResultPath(): string {
  let broker: URL;
  try {
    broker = new URL(process.env.FLUXER_REFERENCE_NATS_URL ?? '');
  } catch {
    throw new Error('Set FLUXER_REFERENCE_NATS_URL to the disposable loopback broker');
  }
  if (broker.protocol !== 'nats:' || broker.hostname !== '127.0.0.1' || !broker.port || broker.port === '0'
    || broker.username || broker.password || broker.pathname || broker.search || broker.hash) {
    throw new Error('FLUXER_REFERENCE_NATS_URL must be a numeric loopback NATS URL with a port');
  }
  for (const key of ['FLUXER_NATS_URL', 'FLUXER_NATS_CORE_URL', 'FLUXER_NATS_JETSTREAM_URL']) {
    if (process.env[key] !== broker.href) throw new Error(`Set ${key} to FLUXER_REFERENCE_NATS_URL`);
  }
  const result = process.env.FLUXER_ATTACHMENT_ORACLE_RESULT;
  if (!result || !isAbsolute(result)) throw new Error('Set FLUXER_ATTACHMENT_ORACLE_RESULT to a new absolute scratch path');
  return result;
}

test('real pinned attachment API with in-memory storage and a media proxy adapter', async () => {
  const resultPath = isolatedResultPath();
  const harness = await createAuthHarness();
  const config = getConfig();
  const baseline = {api: config.endpoints.apiClient, media: config.endpoints.media, host: config.mediaProxy.host, port: config.mediaProxy.port};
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
    await repository.setInstanceMediaConfig({proxy_attachments_through_api: true});
    const password = `${randomBytes(20).toString('base64url')}Aa1!`;
    const makeAccount = async (username: string) => {
      const registered = await registerUser(harness, {username, password, date_of_birth: '1995-05-15', consent: true});
      const flags = await harness.requestJson({
        method: 'PATCH', path: `/test/users/${registered.user_id}/flags`,
        headers: {Authorization: registered.token}, body: {flags: (1n << 39n).toString()},
      });
      if (![200,204].includes(flags.status)) throw new Error(`Test session initialization HTTP ${flags.status}`);
    };
    await makeAccount('attachmentowner');
    await makeAccount('attachmentoutsider');
    server = serve({fetch: harness.app.fetch, hostname: '127.0.0.1', port: 0});
    await once(server, 'listening');
    const address = server.address();
    if (!address || typeof address === 'string' || address.address !== '127.0.0.1') throw new Error('Expected loopback listener');
    const origin = `http://127.0.0.1:${address.port}`;
    config.endpoints.apiClient = `${origin}/v1`;
    config.endpoints.media = 'http://127.0.0.1:1/media';
    config.mediaProxy.host = '127.0.0.1';
    config.mediaProxy.port = 1;

    const mediaRequests: Array<{method:string; signedKeys:string[]; range:string|null; conditional:boolean; download:boolean; credentialForwarded:boolean}> = [];
    mockServer.use(http.all('http://127.0.0.1:1/attachments/*', async ({request}) => {
      const url = new URL(request.url);
      const range = request.headers.get('range');
      const key = url.pathname.slice(1).split('/').map(decodeURIComponent).join('/');
      mediaRequests.push({
        method: request.method, range,
        signedKeys: [...url.searchParams.keys()].sort(),
        conditional: request.headers.has('if-none-match'),
        download: url.searchParams.get('download') === '1',
        credentialForwarded: request.headers.has('authorization') || request.headers.has('cookie') || url.searchParams.has('mt'),
      });
      const metadata = await harness.storageService.getObjectMetadata(config.s3.buckets.cdn, key);
      if (!metadata) return new HttpResponse(null, {status: 404});
      const headers = new Headers({
        'Content-Type': 'text/plain', 'Accept-Ranges': 'bytes',
        'Cache-Control': 'public, max-age=31536000', 'CDN-Cache-Control': 'public, max-age=31536000',
        'ETag': metadata.etag || '"attachment-oracle"', 'Last-Modified': 'Thu, 10 Dec 2026 00:00:00 GMT',
      });
      if (url.searchParams.get('download') === '1') headers.set('Content-Disposition', `attachment; filename="${filename}"`);
      if (headers.get('etag') === request.headers.get('if-none-match')) return new HttpResponse(null, {status: 304, headers});
      try {
        const object = await harness.storageService.streamObject({bucket: config.s3.buckets.cdn, key, ...(range ? {range} : {})});
        if (!object) return new HttpResponse(null, {status: 404});
        headers.set('Content-Length', String(object.contentLength));
        if (object.contentRange) headers.set('Content-Range', object.contentRange);
        if (request.method === 'HEAD') object.body.destroy();
        return new HttpResponse(request.method === 'HEAD' ? null : Readable.toWeb(object.body), {
          status: object.contentRange ? 206 : 200, headers,
        });
      } catch (error) {
        if ((error as Error).name !== 'StorageObjectRangeNotSatisfiableError') throw error;
        return new HttpResponse(null, {status: 416, headers: {'Content-Range': `bytes */${metadata.contentLength}`}});
      }
    }));

    async function request(path: string, method = 'GET', token?: string, body?: FormData | object, extra: Record<string, string> = {}) {
      if (!path.startsWith('/v1/') || path.startsWith('//')) throw new Error('Expected one absolute local API path');
      const headers: Record<string, string> = {
        'X-Forwarded-For': '127.0.0.1', 'Accept-Language': 'en-US',
        'X-Fluxer-Features': 'view_channel_members_permission,channel_threads,stage_channels', ...extra,
      };
      if (token) headers.Authorization = token;
      if (body && !(body instanceof FormData)) headers['Content-Type'] = 'application/json';
      return fetch(bypass(`${origin}${path}`, {
        method, headers, body: body instanceof FormData ? body : body && JSON.stringify(body),
        signal: AbortSignal.timeout(10000), redirect: 'manual',
      }));
    }
    const signer = async (username: string) => {
      const response = await request('/v1/auth/login', 'POST', undefined, {login: username, password});
      const payload = await response.json();
      if (response.status !== 200 || typeof payload.token !== 'string') throw new Error(`Fixture login HTTP ${response.status}`);
      return payload.token as string;
    };
    const owner = await signer('attachmentowner');
    const outsider = await signer('attachmentoutsider');
    const guildResponse = await request('/v1/guilds', 'POST', owner, {name: 'Attachment Oracle', icon: null});
    const guild = await guildResponse.json();
    if (guildResponse.status !== 200 || typeof guild.system_channel_id !== 'string') throw new Error(`Fixture guild HTTP ${guildResponse.status}`);
    const channel = guild.system_channel_id;
    const messages = `/v1/channels/${channel}/messages`;
    function multipart(includeMetadata = true) {
      const data = new FormData();
      data.set('payload_json', JSON.stringify({...(includeMetadata ? {attachments:[{id:0, filename, description:'Plain text fixture'}]} : {})}));
      data.set('files[0]', new Blob([source], {type: 'text/plain'}), filename);
      return data;
    }
    const denied = await request(messages, 'POST', outsider, multipart());
    const deniedSend = publicError(denied.status, await denied.json());
    const uploaded = await request(messages, 'POST', owner, multipart());
    const message = await uploaded.json();
    if (uploaded.status !== 200 || message.attachments?.length !== 1) {
      throw new Error(`Reference multipart HTTP ${uploaded.status} ${message?.code || 'no attachment'}`);
    }
    const item = message.attachments[0];
    const uri = new URL(item.url);
    if (uri.origin !== origin) throw new Error('Attachment wire did not use local API origin');
    const path = uri.pathname + uri.search;
    const storedKey = `attachments/${channel}/${item.id}/${filename}`;
    const storedSha = await harness.storageService.computeObjectSha256(config.s3.buckets.cdn, storedKey);
    const historyResponse = await request(`${messages}/${message.id}`, 'GET', owner);
    const history = await historyResponse.json();
    const missingAuth = await request(path);
    const noPermission = await request(path, 'GET', outsider);
    const inline = await recordFile(await request(path, 'GET', owner));
    const download = await recordFile(await request(`${path}&download=1`, 'GET', owner));
    const head = await recordFile(await request(path, 'HEAD', owner));
    const range = await recordFile(await request(path, 'GET', owner, undefined, {Range: 'bytes=0-9'}));
    const unsatisfiable = await recordFile(await request(path, 'GET', owner, undefined, {Range: 'bytes=999-1000'}));
    const notModified = await recordFile(await request(path, 'GET', owner, undefined, {'If-None-Match': inline.headers.etag}));
    const mintDenied = await request('/v1/users/@me/attachment-token', 'POST', outsider, {url:item.url});
    const mintedAt = Date.now();
    const minted = await request('/v1/users/@me/attachment-token', 'POST', owner, {url:item.url});
    const file = await minted.json();
    if (minted.status !== 200 || typeof file.token !== 'string' || typeof file.expires_at !== 'string') {
      throw new Error(`File token mint HTTP ${minted.status}`);
    }
    const tokenPath = `${path}&mt=${encodeURIComponent(file.token)}`;
    const signedInline = await recordFile(await request(tokenPath));
    const signedDownload = await recordFile(await request(`${tokenPath}&download=1`));
    const logout = await request('/v1/auth/logout', 'POST', owner);
    const revoked = await recordFile(await request(tokenPath));

    const messageWire = {
      keys: Object.keys(message).sort(), content: message.content, type: message.type, flags: message.flags,
      normalizedUrl: uri.pathname.replace(channel, 'CHANNEL').replace(item.id, 'ATTACHMENT') + '?mid=MESSAGE',
      attachment: Object.fromEntries(Object.entries(item).filter(([name]) => !['id','url','proxy_url','placeholder','content_hash'].includes(name))),
      attachmentKeys: Object.keys(item).sort(), proxyUrlMatches: item.proxy_url === item.url,
      reread: historyResponse.status, rereadMatches: JSON.stringify(history.attachments) === JSON.stringify(message.attachments),
    };
    const captured = {
      source: {bytes: source.length, sha256: sha256(source), firstTenSha256: sha256(source.subarray(0,10))},
      storage: {sha256: storedSha}, upload: {status: uploaded.status, ...messageWire}, deniedSend,
      missingAuth: publicError(missingAuth.status, missingAuth.headers.get('content-type')?.includes('json') ? await missingAuth.json() : null),
      nonmember: await recordFile(noPermission), inline, download, head, range, unsatisfiable, notModified,
      token: {mintStatus: minted.status, fields: Object.keys(file).sort(), approximateTtlSeconds: Math.round((Date.parse(file.expires_at)-mintedAt)/1000), mintDenied: await recordFile(mintDenied),
              inline: signedInline, download: signedDownload, logout: logout.status, revoked}, mediaRequests,
    };
    writeFileSync(resultPath, JSON.stringify(captured, null, 2), {flag: 'wx'});

    expect(storedSha).toBe(sha256(source));
    expect(messageWire.rereadMatches).toBe(true);
    expect(deniedSend.status).toBeGreaterThanOrEqual(400);
    expect(missingAuth.status).toBe(401);
    expect(noPermission.status).toBe(404);
    expect(mintDenied.status).toBe(404);
    expect(inline).toMatchObject({status:200, sha256:sha256(source), headers:{'cache-control':'private, max-age=3600','cdn-cache-control':'no-store'}});
    expect(download).toMatchObject({status:200, sha256:sha256(source), headers:{'content-disposition':`attachment; filename="${filename}"`}});
    expect(head).toMatchObject({status:200, bytes:0, headers:{'content-length':String(source.length)}});
    expect(range).toMatchObject({status:206, sha256:sha256(source.subarray(0,10)), headers:{'content-range':`bytes 0-9/${source.length}`}});
    expect(unsatisfiable.status).toBe(416);
    expect(notModified.status).toBe(304);
    expect(captured.token.approximateTtlSeconds).toBe(300);
    expect(signedInline).toMatchObject({status:200, sha256:sha256(source), headers:{'cache-control':'private, no-store'}});
    expect(signedDownload).toMatchObject({status:200, sha256:sha256(source), headers:{'cache-control':'private, no-store','content-disposition':`attachment; filename="${filename}"`}});
    expect(captured.token.revoked.status).toBe(401);
    expect(mediaRequests.every((entry) => !entry.credentialForwarded && entry.signedKeys.includes('hm'))).toBe(true);
  } finally {
    if (server) {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server!.close(() => resolve()));
    }
    config.endpoints.apiClient = baseline.api;
    config.endpoints.media = baseline.media;
    config.mediaProxy.host = baseline.host;
    config.mediaProxy.port = baseline.port;
    await harness.shutdown();
  }
});
