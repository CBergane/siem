'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const read = name => fs.readFileSync(path.join(__dirname, '..', name), 'utf8');

function navigation(width = 390, delayedClose = false) {
  assert.ok(fs.existsSync(path.join(__dirname, '../static/js/mobile-navigation.js')), 'Mobile controller is missing');
  const document = { activeElement: null, body: { style: { overflow: 'auto', position: 'relative', top: '3px', width: '98%' } } };
  const closing = [];
  function element() {
    return { listeners: {}, attributes: {}, open: false,
      addEventListener(name, callback) { this.listeners[name] = callback; },
      setAttribute(name, value) { this.attributes[name] = String(value); },
      focus() { document.activeElement = this; },
      fire(name, properties = {}) { const event = { target: this, preventDefault() { this.defaultPrevented = true; }, ...properties }; this.listeners[name]?.(event); return event; },
      showModal() { this.open = true; this.showCalls = (this.showCalls || 0) + 1; },
      close() { this.open = false; if (delayedClose) closing.push(() => this.fire('close')); else this.fire('close'); },
      closest() { return null; },
      getBoundingClientRect() { return { left: 0, right: 320, top: 0, bottom: 800 }; },
    };
  }
  const trigger = element(), drawer = element(), close = element(), desktopLink = element();
  const ids = { 'mobile-nav-toggle': trigger, 'mobile-navigation': drawer, 'mobile-nav-close': close };
  document.getElementById = id => ids[id] || null;
  document.querySelector = selector => selector === '#desktop-navigation a' ? desktopLink : null;
  const media = { matches: width >= 1280, addEventListener(name, callback) { this.change = callback; } };
  const scrolled = [];
  const window = { scrollX: 17, scrollY: 240, matchMedia(query) { assert.equal(query, '(min-width: 1280px)'); return media; },
    scrollTo(x, y) { scrolled.push([x, y]); } };
  vm.runInNewContext(read('static/js/mobile-navigation.js'), { document, window });
  return { trigger, drawer, close, desktopLink, document, media, scrolled,
    flushClose() { while (closing.length) closing.shift()(); } };
}

test('mobile and tablet activation opens a modal, labels its state, focuses close and locks background scroll', () => {
  for (const width of [390, 768]) {
    const view = navigation(width); view.trigger.focus(); view.trigger.fire('click');
    assert.equal(view.trigger.hidden, false);
    assert.equal(view.drawer.open, true);
    assert.equal(view.trigger.attributes['aria-expanded'], 'true');
    assert.equal(view.document.activeElement, view.close);
    assert.equal(view.document.body.style.overflow, 'hidden');
    assert.equal(view.document.body.style.position, 'fixed');
    assert.equal(view.document.body.style.top, '-240px');
  }
});

test('Escape cancel closes the drawer and restores focus, scroll position and original body styles', () => {
  const view = navigation(); view.trigger.fire('click');
  const event = view.drawer.fire('cancel');
  assert.equal(event.defaultPrevented, true);
  assert.equal(view.drawer.open, false);
  assert.equal(view.trigger.attributes['aria-expanded'], 'false');
  assert.equal(view.document.activeElement, view.trigger);
  assert.deepEqual(view.document.body.style, { overflow: 'auto', position: 'relative', top: '3px', width: '98%' });
  assert.deepEqual(view.scrolled, [[17, 240]]);
});

test('close button and pointer or touch link activation close without preventing navigation', () => {
  const view = navigation(); view.trigger.fire('click'); view.close.fire('click');
  assert.equal(view.drawer.open, false);
  view.trigger.fire('click');
  const event = view.drawer.fire('click', { target: { closest: () => ({ href: '/logs/' }) } });
  assert.equal(view.drawer.open, false); assert.equal(event.defaultPrevented, undefined);
});

test('logout submit closes the drawer while preserving normal POST form submission', () => {
  const view = navigation(); view.trigger.fire('click');
  const event = view.drawer.fire('submit');
  assert.equal(view.drawer.open, false); assert.equal(event.defaultPrevented, undefined);
});

test('backdrop activation closes while inside drawer padding does not', () => {
  const view = navigation(); view.trigger.fire('click');
  view.drawer.fire('click', { clientX: 120, clientY: 100 }); assert.equal(view.drawer.open, true);
  view.drawer.fire('click', { clientX: 360, clientY: 100 }); assert.equal(view.drawer.open, false);
});

test('desktop widths never open the drawer and resizing an open drawer restores desktop focus', () => {
  for (const width of [1440, 1920]) {
    const view = navigation(width); view.trigger.fire('click'); assert.equal(view.drawer.open, false);
    assert.equal(view.trigger.hidden, true);
  }
  const view = navigation(); view.trigger.fire('click');
  view.media.matches = true; view.media.change({ matches: true });
  assert.equal(view.drawer.open, false); assert.equal(view.document.activeElement, view.desktopLink);
  assert.equal(view.document.body.style.position, 'relative');
});

test('repeated activation is idempotent and reopening preserves later body styles', () => {
  const view = navigation(); view.trigger.fire('click'); view.trigger.fire('click');
  assert.equal(view.drawer.showCalls, 1); view.close.fire('click');
  view.document.body.style.overflow = 'scroll';
  view.trigger.fire('click'); view.close.fire('click');
  assert.equal(view.document.body.style.overflow, 'scroll');
  assert.equal(view.drawer.showCalls, 2);
});

test('queued native close events cannot unlock a reopened drawer or lose original scroll styles', () => {
  const view = navigation(390, true);
  view.trigger.fire('click'); view.close.fire('click');
  assert.equal(view.document.body.style.position, 'relative', 'Restore before link navigation or history caching');
  view.trigger.fire('click'); view.flushClose();
  assert.equal(view.drawer.open, true);
  assert.equal(view.document.body.style.overflow, 'hidden');
  assert.equal(view.trigger.attributes['aria-expanded'], 'true');
  view.close.fire('click'); view.flushClose();
  assert.equal(view.document.body.style.position, 'relative');
  assert.equal(view.document.body.style.overflow, 'auto');
});

test('controller needs no eval, injected HTML, external resource or inline event attributes', () => {
  assert.ok(fs.existsSync(path.join(__dirname, '../static/js/mobile-navigation.js')), 'Mobile controller is missing');
  assert.doesNotMatch(read('static/js/mobile-navigation.js'), /\beval\s*\(|new Function|innerHTML|https?:\/\//);
  const partial = read('templates/partials/mobile_navigation.html');
  assert.doesNotMatch(partial, /\bon\w+=|x-data|@click/);
});

test('responsive CSS exposes the mobile alternative at 390/768 and retains desktop presentation at 1440/1920', () => {
  assert.ok(fs.existsSync(path.join(__dirname, '../static/css/mobile-navigation.css')), 'Mobile stylesheet is missing');
  const css = read('static/css/mobile-navigation.css');
  assert.match(css, /#desktop-navigation,\s*#desktop-account\s*\{\s*display:\s*none/);
  assert.match(css, /#mobile-nav-toggle\s*\{[^}]*display:\s*inline-flex/);
  assert.match(css, /@media\s*\(min-width:\s*1280px\)/);
  assert.match(css, /focus-visible/);
  assert.match(css, /min-height:\s*2\.75rem/);
  assert.match(css, /::backdrop/);
  assert.doesNotMatch(css, /@import|https?:\/\//);
});
