// SPDX-License-Identifier: AGPL-3.0-or-later
'use strict';

const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const {spawn} = require('node:child_process');
const {setTimeout: pause} = require('node:timers/promises');

function requireCheck(condition, message) {
  if (!condition) throw new Error(message);
}

async function eventually(action, failure, timeout = 8000) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    const result = await action();
    if (result) return result;
    await pause(120);
  }
  throw new Error(failure);
}

async function connect(url) {
  const socket = new WebSocket(url);
  await new Promise((resolve, reject) => {
    socket.addEventListener('open', resolve, {once: true});
    socket.addEventListener('error', reject, {once: true});
  });
  const pending = new Map();
  const handlers = new Map();
  let sequence = 0;
  socket.addEventListener('message', ({data}) => {
    const message = JSON.parse(data);
    if (message.id && pending.has(message.id)) {
      const finish = pending.get(message.id);
      pending.delete(message.id);
      finish(message.error ? null : (message.result || {}));
    } else {
      handlers.get(message.method)?.(message.params);
    }
  });
  const send = (method, params = {}) => {
    const id = ++sequence;
    const reply = Promise.withResolvers();
    pending.set(id, reply.resolve);
    socket.send(JSON.stringify({id, method, params}));
    return Promise.race([reply.promise, pause(5000).then(() => null)]);
  };
  return {send, on: (method, callback) => handlers.set(method, callback), close: () => socket.close()};
}

async function main() {
  const [origin, username, passwordFile, browser = 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe'] =
    process.argv.slice(2);
  requireCheck(/^http:\/\/127\.0\.0\.1:\d+$/.test(origin) && username && passwordFile,
               'Use a numeric loopback operator origin, a disposable username and a protected password file.');
  const password = (await fs.readFile(passwordFile, 'utf8')).replace(/\r?\n$/, '');
  const temp = await fs.realpath(os.tmpdir());
  const profile = await fs.mkdtemp(path.join(temp, 'rusty-operator-chrome-'));
  const child = spawn(browser, [
    '--headless=new', '--no-first-run', '--disable-sync', '--disable-background-networking',
    '--disable-component-update', '--remote-debugging-port=0', '--remote-debugging-address=127.0.0.1',
    `--user-data-dir=${profile}`, 'about:blank',
  ], {stdio: 'ignore', windowsHide: true});
  child.on('error', () => {});
  let page;
  let browserControl;
  try {
    const portFile = await eventually(
      () => fs.readFile(path.join(profile, 'DevToolsActivePort'), 'utf8').catch(() => null),
      'The isolated browser debugger did not start.');
    const [port, debuggerPath] = portFile.trim().split(/\r?\n/);
    requireCheck(/^\d{1,5}$/.test(port) && debuggerPath.startsWith('/devtools/browser/'), 'Unexpected debugger binding.');
    browserControl = await connect(`ws://127.0.0.1:${port}${debuggerPath}`);
    const tabs = await (await fetch(`http://127.0.0.1:${port}/json/list`, {signal: AbortSignal.timeout(5000)})).json();
    const tab = tabs.find((item) => item.type === 'page' && item.url === 'about:blank');
    requireCheck(tab?.webSocketDebuggerUrl.startsWith(`ws://127.0.0.1:${port}/`), 'No isolated tab was available.');
    page = await connect(tab.webSocketDebuggerUrl);
    await page.send('Page.enable');
    await page.send('Network.enable');
    const responses = [];
    const submits = [];
    page.on('Network.responseReceived', ({response}) => {
      const url = new URL(response.url);
      if (url.origin === origin) responses.push(`${url.pathname} ${response.status}`);
    });
    page.on('Fetch.requestPaused', ({requestId, request}) => {
      const pass = new URL(request.url).origin === origin;
      if (pass && request.method === 'POST') {
        const sentOrigin = Object.entries(request.headers).find(([name]) => name.toLowerCase() === 'origin')?.[1];
        submits.push(sentOrigin === origin ? 'same-origin' : sentOrigin === 'null' ? 'null' : 'missing or foreign');
      }
      void page.send(pass ? 'Fetch.continueRequest' : 'Fetch.failRequest',
        pass ? {requestId} : {requestId, errorReason: 'BlockedByClient'});
    });
    await page.send('Fetch.enable', {patterns: [{urlPattern: '*'}]});
    await page.send('Page.navigate', {url: origin + '/admin/login'});
    const evaluate = async (expression) => {
      const reply = await page.send('Runtime.evaluate', {expression, returnByValue: true, awaitPromise: true});
      return reply?.result?.value;
    };
    await eventually(() => evaluate("!!document.querySelector('form input[type=password]')"),
      'The private operator login form did not render.');
    const submit = `(() => {
      const form = document.querySelector('form input[type=password]').form;
      form.querySelector('[name=username]').value = ${JSON.stringify(username)};
      form.querySelector('[name=password]').value = ${JSON.stringify(password)};
      form.requestSubmit();
      return true;
    })()`;
    requireCheck(await evaluate(submit), 'The login form did not submit.');
    try {
      await eventually(() => evaluate("location.pathname !== '/admin/login' && document.body.textContent.includes('PostgreSQL')"),
        'The signed-in PostgreSQL dashboard did not render.');
    } catch {
      throw new Error(`The signed-in dashboard did not render. Form origins ${submits.join(', ')}. Local responses ${responses.join(', ')}.`);
    }
    async function checkJson(route, assertion) {
      const routeText = JSON.stringify(route);
      await page.send('Page.navigate', {url: origin + route});
      await eventually(() => evaluate(`location.pathname === ${routeText} && !!document.querySelector('pre') && (${assertion})`),
        `Unexpected browser response at ${route}.`);
    }
    await checkJson('/admin/api/status', `JSON.parse(document.querySelector('pre').textContent).database === 'ready'`);
    await checkJson('/admin/api/config', `JSON.parse(document.querySelector('pre').textContent).database_tls === true`);
    await page.send('Page.navigate', {url: origin + '/admin/instance-config'});
    await eventually(() => evaluate("location.pathname === '/admin/instance-config' && document.body.textContent.includes('PostgreSQL')"),
      'The live configuration page did not render.');
    requireCheck(await evaluate("document.querySelector('form[action=\"/admin/logout\"]').requestSubmit(); true"),
      'The Sign out form did not submit.');
    await eventually(() => evaluate("location.pathname === '/admin/login'"), 'Sign out did not return to the login page.');
    await page.send('Page.navigate', {url: origin + '/admin/api/status'});
    await eventually(async () => responses.includes('/admin/api/status 401'),
      'The browser session remained authorized after logout.');
    const version = await browserControl.send('Browser.getVersion');
    requireCheck(submits.length === 2 && submits.every((item) => item === 'same-origin'), 'Unexpected form Origin evidence.');
    console.log(JSON.stringify({browser: version?.product, signedIn: true, liveConfig: true, sameOriginForms: true, logoutRevoked: true}));
  } finally {
    if (browserControl) await browserControl.send('Browser.close');
    page?.close();
    browserControl?.close();
    if (child.exitCode === null) child.kill();
    const within = path.relative(temp, profile);
    requireCheck(/^rusty-operator-chrome-[^\\/]+$/.test(within), 'Refusing to remove an unexpected browser directory.');
    await fs.rm(profile, {recursive: true, force: true, maxRetries: 10, retryDelay: 150});
  }
}

main().catch((error) => {
  console.error(error instanceof Error && Object.getPrototypeOf(error) === Error.prototype
    ? error.message : 'The disposable browser check encountered an infrastructure error.');
  process.exitCode = 1;
});
