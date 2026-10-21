'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const css = require('./build_css');

const root = path.resolve(__dirname, '..');
const modules = process.env.CSS_NODE_MODULES || path.join(root, 'node_modules');
let parser;
try { parser = css.loadParser(modules); } catch { /* Report parser-dependent coverage as skipped. */ }

function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'frc-css-test-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function installed(t) {
  const dir = fixture(t);
  const lock = { packages: {
    'node_modules/tailwindcss': { version: '3.4.18', resolved: 'offline:tailwind', integrity: 'sha512-test' },
    'node_modules/postcss': { version: '8.5.6', resolved: 'offline:postcss', integrity: 'sha512-test' },
    'node_modules/postcss-selector-parser': { version: '6.1.2', resolved: 'offline:selectors', integrity: 'sha512-test' },
  } };
  for (const [name, entry] of Object.entries(lock.packages)) {
    fs.mkdirSync(path.join(dir, name), { recursive: true });
    fs.writeFileSync(path.join(dir, name, 'package.json'), JSON.stringify({ version: entry.version }));
  }
  fs.writeFileSync(path.join(dir, 'node_modules/.package-lock.json'), JSON.stringify(lock));
  return { dir, lock, modules: path.join(dir, 'node_modules') };
}

test('accepts the locked compiler and complete installed lock inventory', t => {
  const f = installed(t);
  assert.equal(css.verifyDependencies(f.lock, f.modules).versions['node_modules/tailwindcss'], '3.4.18');
});

test('rejects a newer Tailwind compiler', t => {
  const f = installed(t);
  fs.writeFileSync(path.join(f.modules, 'tailwindcss/package.json'), '{"version":"3.4.19"}');
  assert.throws(() => css.verifyDependencies(f.lock, f.modules), /tailwindcss.*3\.4\.19.*3\.4\.18/);
});

test('rejects a transitive dependency mismatch even with the right Tailwind', t => {
  const f = installed(t);
  fs.writeFileSync(path.join(f.modules, 'postcss/package.json'), '{"version":"8.5.29"}');
  assert.throws(() => css.verifyDependencies(f.lock, f.modules), /postcss.*8\.5\.29.*8\.5\.6/);
});

test('missing compiler fails clearly without invoking a package manager', t => {
  assert.throws(() => css.verifyDependencies({ packages: {} }, fixture(t)), /Missing compiler/);
});

test('rejects missing or different installed integrity metadata', t => {
  const f = installed(t);
  fs.writeFileSync(path.join(f.modules, '.package-lock.json'), '{"packages":{}}');
  assert.throws(() => css.verifyDependencies(f.lock, f.modules), /provenance/);
});

test('rejects undeclared packages even if installed lock metadata omits them', t => {
  const f = installed(t);
  fs.mkdirSync(path.join(f.modules, 'unreviewed'));
  fs.writeFileSync(path.join(f.modules, 'unreviewed/package.json'), '{"version":"1.0.0"}');
  assert.throws(() => css.verifyDependencies(f.lock, f.modules), /Unreviewed installed dependency/);
});

test('records dependency payload changes even when version metadata matches', t => {
  const f = installed(t);
  const before = css.verifyDependencies(f.lock, f.modules).treeSHA256;
  fs.writeFileSync(path.join(f.modules, 'tailwindcss/index.js'), 'changed payload');
  assert.notEqual(css.verifyDependencies(f.lock, f.modules).treeSHA256, before);
});

test('rejects dependencies symlinked outside the selected tree', t => {
  const f = installed(t);
  fs.symlinkSync(fixture(t), path.join(f.modules, 'tailwindcss/external'));
  assert.throws(() => css.verifyDependencies(f.lock, f.modules), /symlink escapes/);
});

test('default inspection needs no compiler and leaves tracked CSS unchanged', () => {
  const before = css.assetHashes(root);
  const report = css.inspect(root, parser);
  assert.deepEqual(css.assetHashes(root), before);
  assert.equal(report.compilation, 'UNVERIFIED (not requested)');
  assert.equal(report.assets['public-auth.css'].baseline, 'MATCH');
  assert.match(report.knownDrift, /historical/);
  assert.deepEqual(report.errors, []);
  assert.equal(report.parser, parser ? 'VERIFIED' : 'UNVERIFIED (parser unavailable)');
});

test('missing CSS assets fail inspection', t => {
  const report = css.inspect(fixture(t), parser);
  assert.ok(report.errors.some(message => /Missing asset.*output.css/.test(message)));
});

test('a changed asset fails the baseline hash check using disposable bytes', t => {
  const dir = fixture(t);
  fs.mkdirSync(path.join(dir, 'static/css'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'static/css/public-auth.css'), '.frc-auth{color:red}');
  const report = css.inspect(dir, parser);
  assert.equal(report.assets['public-auth.css'].baseline, 'CHANGED');
  assert.ok(report.errors.some(message => /Unexpected bytes.*public-auth.css/.test(message)));
});

test('rejects an auth overlay moved outside its extra_head inheritance block', t => {
  const dir = fixture(t);
  for (const name of ['base.html', 'core/landing.html', 'registration/login.html', 'core/request_join.html']) {
    const dest = path.join(dir, 'templates', name);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    let source = fs.readFileSync(path.join(root, 'templates', name), 'utf8');
    if (name === 'registration/login.html') source = source.replace('{% block extra_head %}', '{% block content %}');
    fs.writeFileSync(dest, source);
  }
  assert.ok(css.inspect(dir).errors.some(message => /Page asset contract: registration\/login.html/.test(message)));
});

function parsedTest(name, fn) {
  test(name, { skip: !parser && 'BLOCKED: PostCSS/selector parser unavailable; no installation attempted' }, fn);
}

parsedTest('rejects unexpanded Tailwind directives in generated CSS', () => {
  for (const directive of ['@tailwind utilities;', '@apply px-4;', '@layer components{.x{color:red}}']) {
    assert.ok(css.analyze(directive, parser, false).errors.some(message => /Unexpanded/.test(message)));
  }
});

parsedTest('parser failures are reported as failures', () => {
  assert.throws(() => css.analyze('.frc-auth { color:red', parser, true), /Unclosed/);
});

parsedTest('rejects escaped authentication scope, global utilities and keyframes', () => {
  for (const source of [
    '.frc-auth .x,body{color:red}', '.frc-auth-extra{color:red}',
    '.frc-auth + .outside{color:red}', '.frc-auth~p{color:red}',
    ':is(.frc-auth, body){color:red}', '.p-4{padding:1rem}',
    '@keyframes spin{to{transform:rotate(360deg)}}', '@font-face{font-family:x;src:url(x)}',
  ]) assert.ok(css.analyze(source, parser, true).errors.length, source);
});

parsedTest('accepts scoped selector lists, responsive rules and reduced motion', () => {
  assert.deepEqual(css.analyze('@media (width:1px){.frc-auth .a,.frc-auth *::before{color:red}}', parser, true).errors, []);
});

parsedTest('identifies duplicated full Tailwind reset signatures', () => {
  const reset = '*,::before,::after{box-sizing:border-box;border:0 solid #e5e7eb}html,:host{line-height:1.5}body{margin:0;line-height:inherit}input,button{font:inherit}';
  assert.equal(css.analyze(reset + reset, parser, false).preflight, 2);
  assert.equal(css.analyze('.frc-auth{margin:0}', parser, true).preflight, 0);
});

parsedTest('reports known drift, duplicate landing foundation and auth scope', () => {
  const report = css.inspect(root, parser);
  assert.deepEqual(report.errors, []);
  assert.equal(report.duplicateFoundation, true);
  assert.equal(report.assets['public-auth.css'].analysis.rules, 49);
  assert.equal(report.assets['public-auth.css'].analysis.selectors, 62);
  assert.equal(report.drift['.gradient-bg']['output.css'].length, 0);
  assert.ok(report.drift['.gradient-bg']['public-landing.css'].length);
  assert.equal(report.drift['[x-cloak]']['output.css'].length, 0);
});

test('two independent temporary builds detect nondeterminism and reviewed-byte differences', t => {
  const dir = fixture(t);
  const outputs = [];
  const generate = (source, output) => {
    assert.ok(output.startsWith(dir + path.sep));
    outputs.push(output);
    fs.writeFileSync(output, outputs.length === 1 ? 'first' : 'second');
  };
  assert.throws(() => css.compareBuilds(dir, Buffer.from('first'), generate), /Nondeterministic/);
  assert.notEqual(outputs[0], outputs[1]);
  assert.throws(() => css.compareBuilds(fixture(t), Buffer.from('reviewed'), (_, output) => fs.writeFileSync(output, 'different')), /Reviewed artifact differs/);
  assert.equal(css.compareBuilds(fixture(t), Buffer.from('same'), (_, output) => fs.writeFileSync(output, 'same')).matches, true);
});

test('temporary storage cannot be located inside the repository', () => {
  assert.throws(() => css.assertOutside(root, path.join(root, 'static/css')), /outside/);
});

test('release generation and output overrides fail without writing', () => {
  const before = css.assetHashes(root);
  for (const args of [['release'], ['inspect', '--output', 'static/css/output.css']]) {
    const result = spawnSync(process.execPath, [path.join(__dirname, 'build_css.js'), ...args], { encoding: 'utf8' });
    assert.ifError(result.error);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /UNIMPLEMENTED|No output overrides/);
  }
  assert.deepEqual(css.assetHashes(root), before);
});

test('inspection reports missing parser capability without compiling or writing', t => {
  const before = css.assetHashes(root);
  const result = spawnSync(process.execPath, [path.join(__dirname, 'build_css.js')], {
    encoding: 'utf8', env: { ...process.env, CSS_NODE_MODULES: fixture(t) },
  });
  assert.ifError(result.error);
  assert.equal(result.status, 2);
  assert.equal(JSON.parse(result.stdout).parser, 'UNVERIFIED (parser unavailable)');
  assert.deepEqual(css.assetHashes(root), before);
});

for (const asset of ['output.css', 'public-landing.css', 'public-auth.css']) test('exact reproduction status: ' + asset, t => {
  try {
    css.verifyDependencies(JSON.parse(fs.readFileSync(path.join(root, 'package-lock.json'))), modules);
  } catch (error) {
    t.diagnostic('Exact compilation UNVERIFIED: ' + error.message);
    t.skip('BLOCKED: locked build dependencies unavailable');
    return;
  }
  const result = spawnSync(process.execPath, [path.join(__dirname, 'build_css.js'), 'reproduce', asset], { encoding: 'utf8' });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.equal(JSON.parse(result.stdout).matches, true);
});
