// SPDX-License-Identifier: AGPL-3.0-or-later
'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const vm = require('node:vm');
const {rowState, observeReopenFocus} = require('./stock_open_chat_check.cjs');

test('stock DM row query compiles and reads the matching visible link', async () => {
  const attributes = {role: 'link', 'aria-current': 'page', 'aria-label': 'Synthetic peer, selected, unread'};
  const hidden = {getClientRects: () => []};
  const row = {
    tabIndex: 0,
    getClientRects: () => [1],
    getAttribute: (name) => attributes[name],
    querySelector: (selector) => selector === '.peer' ? {textContent: 'Synthetic peer'} : {},
  };
  const page = {send: async (command, {expression}) => {
    assert.equal(command, 'Runtime.evaluate');
    const result = vm.runInNewContext(expression, {document: {querySelectorAll: () => [hidden, row]}});
    return {result: {value: JSON.parse(JSON.stringify(result))}};
  }};
  assert.deepEqual(await rowState(page, {selector: '.dm-row', labelSelector: '.peer', label: 'Synthetic peer'}), {
    link: true, focusable: true, current: true, selectedNameSuffix: true, unreadNameSuffix: true, unreadIndicator: true,
  });
});

test('the reopen observer records the clicked button and stable document focus without changing focus', () => {
  class FixtureElement {
    constructor(localName, label) {
      this.localName = localName;
      this.label = label;
    }

    getAttribute(name) {
      return name === 'aria-label' ? this.label : null;
    }

    closest(selector) {
      return selector === '.send-message' && this.localName === 'button' ? this : null;
    }
  }

  const body = new FixtureElement('body');
  const button = new FixtureElement('button', 'Send message');
  const location = {pathname: '/friends'};
  const frames = [];
  const listeners = new Map();
  const document = {
    activeElement: body,
    hasFocus: () => true,
    querySelector: () => ({getClientRects: () => [1]}),
    addEventListener: (event, handler) => listeners.set(event, handler),
    removeEventListener: (event) => listeners.delete(event),
  };
  const window = {};
  const args = {home: '/friends', destination: '/chat', message: '.marker', peerName: 'Fixture peer',
    selectors: {friendAction: '.send-message'}};
  vm.runInNewContext(`(${observeReopenFocus})(${JSON.stringify(args)})`, {
    document, location, window, Element: FixtureElement,
    requestAnimationFrame: (handler) => frames.push(handler), cancelAnimationFrame: () => {},
  });
  document.activeElement = button;
  listeners.get('focusin')({type: 'focusin'});
  listeners.get('click')({target: button, isTrusted: true});
  document.activeElement = body;
  listeners.get('focusout')({type: 'focusout'});
  location.pathname = '/chat';
  for (const ms of [0, 250, 750, 1500]) frames.shift()(ms);

  const observation = window.__stockReopenFocus();
  assert.equal(observation.trustedClick.trusted, true);
  assert.equal(observation.trustedClick.focus.name, 'Send message');
  assert.equal(observation.navigation.focus.role, 'document');
  assert.equal(observation.visibleHistory.focus.tag, 'body');
  assert.deepEqual(Array.from(observation.samples, ({afterHistoryMs, focus}) => [afterHistoryMs, focus.tag]),
    [[250, 'body'], [750, 'body'], [1500, 'body']]);
  assert.equal(document.activeElement, body);
  assert.equal(listeners.size, 0);
});
