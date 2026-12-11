// SPDX-License-Identifier: AGPL-3.0-or-later

// Use the pinned checkout's test project, adapters, and disposable loopback NATS.
// Sharp generates safe artificial swatches and emulates the private media transform boundary.
import {createHash, randomBytes} from 'node:crypto';
import {once} from 'node:events';
import {writeFileSync} from 'node:fs';
import {isAbsolute} from 'node:path';
import {createAuthHarness, registerUser} from '@app/api/auth/tests/AuthTestUtils';
import {getConfig} from '@app/api/Config';
import {getInstanceConfigRepository} from '@app/api/middleware/ServiceSingletons';
import {server as mockServer} from '@app/api/test/msw/server';
import {AccountIdentityModes} from '@fluxer/constants/src/AccountIdentityConstants';
import {CaptchaProviders} from '@fluxer/constants/src/CaptchaConstants';
import {serve} from '@hono/node-server';
import {bypass, HttpResponse, http} from 'msw';
import sharp from 'sharp';
import {expect, test} from 'vitest';

const sha256 = (data: Uint8Array) => createHash('sha256').update(data).digest('hex');
const mediaHeaders = ['content-type', 'content-disposition', 'cache-control', 'cdn-cache-control', 'vary'];

function scope(): string {
  let broker: URL;
  try {
    broker = new URL(process.env.FLUXER_REFERENCE_NATS_URL ?? '');
  } catch {
    throw new Error('Set FLUXER_REFERENCE_NATS_URL to the disposable loopback broker');
  }
  if (broker.protocol !== 'nats:' || broker.hostname !== '127.0.0.1' || !broker.port || broker.port === '0'
    || broker.username || broker.password || broker.pathname || broker.search || broker.hash) {
    throw new Error('Expected numeric loopback NATS with a port and no credentials');
  }
  for (const key of ['FLUXER_NATS_URL', 'FLUXER_NATS_CORE_URL', 'FLUXER_NATS_JETSTREAM_URL']) {
    if (process.env[key] !== broker.href) throw new Error(`Set ${key} to FLUXER_REFERENCE_NATS_URL`);
  }
  const result = process.env.FLUXER_IMAGE_ORACLE_RESULT;
  if (!result || !isAbsolute(result)) throw new Error('Set FLUXER_IMAGE_ORACLE_RESULT to a new absolute scratch path');
  return result;
}

async function file(response: Response) {
  const body = Buffer.from(await response.arrayBuffer());
  const image = response.status === 200 && body.length !== 0 ? await sharp(body).metadata() : null;
  const headers = Object.fromEntries(mediaHeaders.map((name) => [name, response.headers.get(name)]));
  return {
    status: response.status, headers, data: {bytes: body.length, sha256: sha256(body),
      format: image?.format, width: image?.width, height: image?.height},
  };
}

test('pinned PNG and JPEG message upload, stock-like display variants, and download', async () => {
  const outputPath = scope();
  const harness = await createAuthHarness();
  const config = getConfig();
  const saved = {api: config.endpoints.apiClient, media: config.endpoints.media, host: config.mediaProxy.host, port: config.mediaProxy.port};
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
    const account = async (username: string) => {
      const registered = await registerUser(harness, {username, password, date_of_birth: '1995-05-15', consent: true});
      const flags = await harness.requestJson({
        method: 'PATCH', path: `/test/users/${registered.user_id}/flags`,
        headers: {Authorization: registered.token}, body: {flags: (1n << 39n).toString()},
      });
      if (![200,204].includes(flags.status)) throw new Error(`Test session initialization HTTP ${flags.status}`);
      return registered.token;
    };
    const owner = await account('imageowner');
    const outsider = await account('imageoutsider');
    server = serve({fetch: harness.app.fetch, hostname: '127.0.0.1', port: 0});
    await once(server, 'listening');
    const address = server.address();
    if (!address || typeof address === 'string' || address.address !== '127.0.0.1') throw new Error('Expected loopback listener');
    const origin = `http://127.0.0.1:${address.port}`;
    config.endpoints.apiClient = `${origin}/v1`;
    config.endpoints.media = 'http://127.0.0.1:1/media';
    config.mediaProxy.host = '127.0.0.1';
    config.mediaProxy.port = 1;

    const images = [
      {name: 'swatch.png', mime: 'image/png', width: 320, height: 180, variantWidth: 128, variantHeight: 72,
        bytes: await sharp({create: {width: 320, height: 180, channels: 4, background: '#2d608a99'}}).png().toBuffer()},
      {name: 'swatch.jpg', mime: 'image/jpeg', width: 192, height: 120, variantWidth: 128, variantHeight: 80,
        bytes: await sharp({create: {width: 192, height: 120, channels: 3, background: '#a37034'}}).jpeg().toBuffer()},
    ];
    const upstream: Array<Record<string, unknown>> = [];
    mockServer.use(http.get('http://127.0.0.1:1/attachments/*', async ({request}) => {
      const url = new URL(request.url);
      const params = url.searchParams;
      const key = url.pathname.slice(1).split('/').map(decodeURIComponent).join('/');
      const input = await harness.storageService.getObjectMetadata(config.s3.buckets.cdn, key);
      if (!input) return new HttpResponse(null, {status: 404});
      const original = Buffer.from(await harness.storageService.readObject(config.s3.buckets.cdn, key));
      const name = key.split('/').at(-1);
      const download = params.get('download') === 'true';
      const format = params.get('format');
      const width = Number(params.get('width')) || undefined;
      const height = Number(params.get('height')) || undefined;
      upstream.push({
        name, format, width, height, download, signParametersExist: ['is','ex','hm'].every((key) => params.has(key)),
        credentialForwarded: request.headers.has('authorization') || params.has('mt'),
      });
      let body = original;
      if (format === 'webp') {
        const pipeline = sharp(original);
        if (width || height) pipeline.resize(width, height, {fit: 'inside', withoutEnlargement: true});
        body = await pipeline.webp().toBuffer();
      }
      const headers = {
        'Content-Type': format === 'webp' ? 'image/webp' : input.contentType,
        'Content-Length': String(body.length),
        'Content-Disposition': `${download ? 'attachment' : 'inline'}; filename="${name}"`,
      };
      return new HttpResponse(new Uint8Array(body), {status: 200, headers});
    }));

    function request(path: string, method = 'GET', token?: string, payload?: FormData | object): Promise<Response> {
      if (!path.startsWith('/v1/') || path.startsWith('//')) throw new Error('Expected one relative local API route');
      const headers: Record<string, string> = {
        'X-Forwarded-For': '127.0.0.1', 'Accept-Language': 'en-US',
        'X-Fluxer-Features': 'view_channel_members_permission,channel_threads,stage_channels',
      };
      if (token) headers.Authorization = token;
      if (payload && !(payload instanceof FormData)) headers['Content-Type'] = 'application/json';
      return fetch(bypass(`${origin}${path}`, {
        method, headers, body: payload instanceof FormData ? payload : payload && JSON.stringify(payload),
        signal: AbortSignal.timeout(10000), redirect: 'manual',
      }));
    }
    const guildResponse = await request('/v1/guilds', 'POST', owner, {name: 'Image Oracle', icon: null});
    const guild = await guildResponse.json();
    if (guildResponse.status !== 200 || typeof guild.system_channel_id !== 'string') throw new Error(`Fixture guild HTTP ${guildResponse.status}`);
    const channel = guild.system_channel_id;
    const data = new FormData();
    data.set('payload_json', JSON.stringify({
      attachments: images.map(({name}, id) => ({id, filename: name, description: 'Generated swatch'})),
    }));
    images.forEach(({name, mime, bytes}, id) => data.set(`files[${id}]`, new Blob([new Uint8Array(bytes)], {type: mime}), name));
    const messages = `/v1/channels/${channel}/messages`;
    const created = await request(messages, 'POST', owner, data);
    const message = await created.json();
    if (created.status !== 200 || message.attachments?.length !== images.length) {
      throw new Error(`Pinned image upload HTTP ${created.status} ${message?.code || 'no complete image list'}`);
    }
    const read = await request(`${messages}/${message.id}`, 'GET', owner);
    const reread = await read.json();
    expect(read.status).toBe(200);
    expect(reread.attachments).toEqual(message.attachments);

    const observations = [];
    for (const image of images) {
      const item = message.attachments.find((entry: {filename: string}) => entry.filename === image.name);
      const uri = new URL(item.url);
      if (uri.origin !== origin) throw new Error('Image wire did not use local API origin');
      const path = uri.pathname + uri.search;
      const transform = `${path}&format=webp&width=${image.variantWidth}&height=${image.variantHeight}`;
      const original = await file(await request(path, 'GET', owner));
      const compatible = await file(await request(`${path}&format=webp`, 'GET', owner));
      const sized = await file(await request(transform, 'GET', owner));
      const calls = upstream.length;
      const bad = await request(`${path}&format=webp&width=8193`, 'GET', owner);
      const denied = await request(transform, 'GET', outsider);
      const anonymous = await request(transform);
      expect(upstream.length).toBe(calls);
      const mint = await request('/v1/users/@me/attachment-token', 'POST', owner, {url: item.url});
      const minted = await mint.json();
      if (mint.status !== 200 || typeof minted.token !== 'string') throw new Error(`Image token mint HTTP ${mint.status}`);
      const downloaded = await file(await request(`${path}&download=true&mt=${encodeURIComponent(minted.token)}`));
      observations.push({
        source: {name: image.name, mime: image.mime, width: image.width, height: image.height,
          size: image.bytes.length, sha256: sha256(image.bytes)},
        wire: {keys: Object.keys(item).sort(), name: item.filename, url: uri.pathname.replace(channel, 'CHANNEL').replace(item.id, 'ATTACHMENT') + '?mid=MESSAGE',
          proxyUrlMatches: item.proxy_url === item.url, title: item.title, description: item.description,
          mime: item.content_type, width: item.width, height: item.height, size: item.size, contentHash: item.content_hash,
          placeholderLength: item.placeholder?.length, placeholderBase64: /^[A-Za-z0-9+/]+={0,2}$/.test(item.placeholder),
          flags: item.flags, nsfw: item.nsfw, duration: item.duration, waveform: item.waveform, expired: item.expired},
        original, compatible, sized, downloaded,
        denied: {status: denied.status, cache: denied.headers.get('cache-control')},
        anonymous: anonymous.status, invalidDimension: bad.status, mint: mint.status,
      });
      expect(item.proxy_url).toBe(item.url);
      expect(uri.searchParams.get('mid')).toBe(message.id);
      // The pinned TestMediaService falls back to PNG for the extensionless staging key.
      expect(item).toMatchObject({content_type: 'image/png', size: image.bytes.length, content_hash: sha256(image.bytes),
        width: 100, height: 100, nsfw: false, flags: 0, duration: null, waveform: null, expired: false});
      expect(typeof item.placeholder).toBe('string');
      expect(original).toMatchObject({status: 200, data: {sha256: sha256(image.bytes), format: image.mime.split('/')[1]},
        headers: {'content-type': 'image/png', 'content-disposition': `inline; filename="${image.name}"`}});
      expect(compatible).toMatchObject({status: 200, data: {format: 'webp', width: image.width, height: image.height},
        headers: {'content-type': 'image/webp', 'cache-control': 'private, max-age=3600'}});
      expect(sized).toMatchObject({status: 200, data: {format: 'webp', width: image.variantWidth, height: image.variantHeight}});
      expect(downloaded).toMatchObject({status: 200, data: {sha256: sha256(image.bytes), format: image.mime.split('/')[1]},
        headers: {'content-type': 'image/png', 'content-disposition': `attachment; filename="${image.name}"`, 'cache-control': 'private, no-store'}});
      expect([denied.status, anonymous.status, bad.status]).toEqual([404, 401, 400]);
    }
    expect(upstream.every((entry) => entry.signParametersExist && !entry.credentialForwarded)).toBe(true);
    writeFileSync(outputPath, JSON.stringify({
      upload: created.status, reread: read.status,
      mediaAdapter: 'Sharp transform stub on the pinned API storage adapter',
      metadataAdapter: 'TestMediaService uses final 100x100, synthetic placeholder, and PNG MIME for the staged JPEG',
      images: observations, upstream,
    }, null, 2), {flag: 'wx'});
  } finally {
    if (server) {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server!.close(() => resolve()));
    }
    config.endpoints.apiClient = saved.api;
    config.endpoints.media = saved.media;
    config.mediaProxy.host = saved.host;
    config.mediaProxy.port = saved.port;
    await harness.shutdown();
  }
});
