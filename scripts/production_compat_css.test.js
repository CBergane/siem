'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');

const root = path.resolve(__dirname, '..');
const asset = 'static/css/production-compat.css';
const read = name => fs.readFileSync(path.join(root, name), 'utf8');
const compact = value => value.replace(/\s+/g, '').replace(/;$/, '');
const declarations = value => value.trim().replace(/\s+/g, ' ')
  .replace(/\s*([:;,/()!])\s*/g, '$1').replace(/;$/, '');
const hash = name => createHash('sha256').update(fs.readFileSync(path.join(root, name))).digest('hex');
const frozen = {
  'static/css/output.css': 'dacc111d9b695b9e0083061a6b568a3ac5ee454d3a3c7719f695eccd640aa3cf',
  'static/css/public-auth.css': 'c6622c3ca4c6ea1804bbb033166d68a3536c9860d2332e49074f26e9ed7f92f6',
  'static/css/public-landing.css': 'dee1228e64907673e12ffc5ed663a65054b4da4e4ac071389d1221801ec49f99',
  'static/css/input.css': 'bfc8f995d77ad767c512d14f4cd0f690b41056e2cf194f7fb69ad1fec4894076',
  'package.json': '59e54b8ae2a47c9b6a69721a1a10efb45f778d11cefaa316d7517107a98e559b',
  'package-lock.json': '43994dc99e9e3d4881befab5c3a189263a325d8f526d6e917fa36f82d4a904d1',
};

// Approved production declarations, independently recorded before implementation.
const approved = {
  '': {
    '[x-cloak]': 'display:none!important',
    '.gradient-bg': 'background:linear-gradient(135deg,#667eea,#764ba2)',
    '.card-hover': 'transition:transform .2s ease,box-shadow .2s ease',
    '.card-hover:hover': 'transform:translateY(-4px);box-shadow:0 20px 25px -5px rgba(0,0,0,.3)',
    '.animate-fade-in': 'animation:fadeIn .3s ease-out',
    '.anim-delay-100': 'animation-delay:.1s',
    '.anim-delay-200': 'animation-delay:.2s',
    '.h-20': 'height:5rem',
    '.w-56': 'width:14rem',
    '.min-w-full': 'min-width:100%',
    '.max-w-5xl': 'max-width:64rem',
    '.max-w-6xl': 'max-width:72rem',
    '.gap-1': 'gap:.25rem',
    '.hover\\:text-blue-200:hover': '--tw-text-opacity:1;color:rgb(191 219 254/var(--tw-text-opacity,1))',
    '.whitespace-pre-wrap': 'white-space:pre-wrap',
    '.break-words': 'overflow-wrap:break-word',
    '.text-slate-200': '--tw-text-opacity:1;color:rgb(226 232 240/var(--tw-text-opacity,1))',
    '.text-slate-300': '--tw-text-opacity:1;color:rgb(203 213 225/var(--tw-text-opacity,1))',
    '.text-slate-400': '--tw-text-opacity:1;color:rgb(148 163 184/var(--tw-text-opacity,1))',
  },
  '@keyframesfadeIn': { '0%': 'opacity:0', to: 'opacity:1' },
  '@media(min-width:640px)': {
    '.sm\\:flex-row': 'flex-direction:row',
    '.sm\\:items-center': 'align-items:center',
    '.sm\\:justify-between': 'justify-content:space-between',
  },
  '@media(min-width:1024px)': {
    '.lg\\:flex-row': 'flex-direction:row',
    '.lg\\:items-center': 'align-items:center',
    '.lg\\:justify-between': 'justify-content:space-between',
  },
  '@media(prefers-reduced-motion:reduce)': {
    '.animate-fade-in': 'animation:none!important',
    '.anim-delay-100': 'animation:none!important',
    '.anim-delay-200': 'animation:none!important',
    '.card-hover': 'transition:none!important;transform:none!important',
    '.card-hover:hover': 'transition:none!important;transform:none!important',
  },
};

function source() {
  assert.ok(fs.existsSync(path.join(root, asset)), 'Missing approved compatibility stylesheet');
  return read(asset).replace(/\/\*[\s\S]*?\*\//g, '');
}

// A deliberately narrow contract reader: reject anything beyond flat rules and one wrapper.
function flatRules(source, context) {
  const matches = [...source.matchAll(/([^{}]+)\{([^{}]*)\}/g)];
  assert.equal(compact(matches.map(match => match[0]).join('')), compact(source), 'Unexpected CSS structure');
  return matches.flatMap(([, selectors, body]) => selectors.split(',').map(selector =>
    [context, selector.trim(), declarations(body)]));
}

function rules() {
  const wrapped = [];
  const top = source().replace(/(@(?:media|keyframes)[^{}]+)\{((?:[^{}]*\{[^{}]*\})*\s*)\}/g,
    (_, context, body) => {
      wrapped.push(...flatRules(body, compact(context)));
      return '';
    });
  return [...flatRules(top, ''), ...wrapped];
}

function templateSources() {
  const directories = ['templates', ...fs.readdirSync(path.join(root, 'apps'))
    .map(name => 'apps/' + name + '/templates')
    .filter(name => fs.existsSync(path.join(root, name)))];
  return directories.flatMap(directory => fs.readdirSync(path.join(root, directory), { recursive: true })
    .filter(name => name.endsWith('.html')).map(name => read(directory + '/' + name)));
}

function templateClasses(templates) {
  return new Set(templates.flatMap(source => [...source.matchAll(/\bclass=["']([^"']*)["']/g)]
    .flatMap(match => match[1].split(/\s+/))));
}

// Expectations come from the approved inventory, never from the implemented rules.
for (const [context, selectors] of Object.entries(approved)) {
  for (const [selector, body] of Object.entries(selectors)) {
    test('required production rule is present: ' + context + ' ' + selector, () => {
      assert.ok(rules().some(([actualContext, actualSelector, actualBody]) =>
        actualContext === context && actualSelector === selector && actualBody === declarations(body)),
      'Missing required production rule: ' + context + ' ' + selector);
    });
  }
}

test('compatibility CSS contains exactly the approved selectors and contexts, without resets or imports', () => {
  const actual = rules().map(([context, selector]) => [context, selector]);
  const expected = Object.entries(approved).flatMap(([context, selectors]) =>
    Object.keys(selectors).map(selector => [context, selector]));
  assert.deepEqual(actual.sort(), expected.sort());
});

test('compatibility declarations, fade keyframes, escaped responsive classes and breakpoints match approval', () => {
  for (const [context, selector, body] of rules()) {
    assert.equal(body, declarations(approved[context]?.[selector] || ''), context + ' ' + selector);
  }
});

test('every compatibility class has an exact current template consumer', () => {
  const templates = templateSources();
  const classes = templateClasses(templates);
  for (const [, selector] of rules()) {
    if (!selector.startsWith('.')) continue;
    const name = selector.slice(1).replace(/:hover$/, '').replaceAll('\\:', ':');
    assert.ok(classes.has(name), 'Unused compatibility class: ' + name);
  }
  assert.ok(templates.some(source => source.includes('x-cloak')));
});

test('base loads compatibility exactly once immediately after output and before navigation or page CSS', () => {
  const base = read('templates/base.html');
  const links = [...base.matchAll(/<link\b[^>]*href="\{% static '([^']+)' %\}"[^>]*>/g)]
    .map(match => match[1]);
  assert.deepEqual(links.slice(0, 3), ['css/output.css', 'css/production-compat.css', 'css/mobile-navigation.css']);
  const templates = templateSources().join('\n');
  assert.equal((templates.match(/css\/production-compat\.css/g) || []).length, 1);
  assert.ok(base.indexOf("'css/production-compat.css'") < base.indexOf('{% block extra_head %}'));
});

test('protected CSS and package files retain their original SHA-256 values', () => {
  for (const [name, expected] of Object.entries(frozen)) assert.equal(hash(name), expected, name);
});

test('checksum manifest retains original entries and adds exactly the compatibility file hash', () => {
  const lines = read('scripts/reviewed-css.sha256').trim().split('\n');
  assert.deepEqual(lines.slice(0, 3), Object.entries(frozen).slice(0, 3).map(([name, hash]) => hash + '  ' + name));
  assert.equal(lines.length, 4);
  assert.equal(lines[3], hash(asset) + '  ' + asset);
});

test('reduced motion disables the new fade and hover movement while SIEM main keeps animation none', () => {
  const entries = rules();
  const reduced = entries.filter(([context]) => context === '@media(prefers-reduced-motion:reduce)');
  assert.deepEqual(reduced, [
    ['@media(prefers-reduced-motion:reduce)', '.animate-fade-in', 'animation:none!important'],
    ['@media(prefers-reduced-motion:reduce)', '.anim-delay-100', 'animation:none!important'],
    ['@media(prefers-reduced-motion:reduce)', '.anim-delay-200', 'animation:none!important'],
    ['@media(prefers-reduced-motion:reduce)', '.card-hover', 'transition:none!important;transform:none!important'],
    ['@media(prefers-reduced-motion:reduce)', '.card-hover:hover', 'transition:none!important;transform:none!important'],
  ]);
  assert.ok(source().lastIndexOf('@media (prefers-reduced-motion: reduce)') > source().indexOf('.card-hover:hover'));
  const fade = entries.find(([context, selector]) => !context && selector === '.animate-fade-in');
  assert.equal(fade[2], 'animation:fadeIn .3s ease-out');
  assert.match(read('static/css/siem-ui.css'), /\.frc-siem > main\s*\{[^}]*animation:\s*none\s*;/);
  for (const name of ['templates/dashboard/overview.html', 'templates/organizations/org_keys.html']) {
    assert.match(read(name), /frc-siem/);
    assert.match(read(name), /css\/siem-ui\.css/);
  }
});

test('reduced motion stops newly delayed slide elements without changing ordinary slide animation', () => {
  const entries = rules();
  for (const [name, delay] of [['anim-delay-100', '.1s'], ['anim-delay-200', '.2s']]) {
    assert.match(read('templates/logs/log_list.html'), new RegExp('animate-slide-in ' + name));
    assert.ok(entries.some(([context, selector, body]) =>
      context === '@media(prefers-reduced-motion:reduce)' && selector === '.' + name &&
      body === 'animation:none!important'), 'Reduced motion must stop ' + name);
    assert.ok(entries.some(([context, selector, body]) =>
      context === '' && selector === '.' + name && body === 'animation-delay:' + delay));
  }
  assert.match(read('static/css/output.css'), /@keyframes slide-in\{0%\{opacity:0;transform:translateY\(1rem\)\}to\{opacity:1;transform:translateY\(0\)\}\}\.animate-slide-in\{animation:slide-in \.3s ease-out\}/);
});

test('auth and landing overlays keep cascade priority and existing slide timing is not replaced', () => {
  for (const [name, overlay] of [
    ['core/landing.html', 'public-landing.css'],
    ['registration/login.html', 'public-auth.css'],
    ['core/request_join.html', 'public-auth.css'],
  ]) {
    const template = read('templates/' + name);
    assert.match(template, /\{% extends "base\.html" %\}/);
    assert.match(template, new RegExp("block extra_head[^]*css/" + overlay.replace('.', '\\.') + "[^]*endblock"));
  }
  assert.doesNotMatch(source(), /frc-auth|frc-landing|animate-slide-in|font-family|z-index/);
  assert.match(read('static/css/output.css'), /\.animate-slide-in\{animation:slide-in \.3s ease-out\}/);
  assert.match(read('static/css/public-landing.css'), /@keyframes fadeIn\{0%\{opacity:0\}to\{opacity:1\}\}/);
});
