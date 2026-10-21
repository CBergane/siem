'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');
const css = require('./build_css');

const root = path.resolve(__dirname, '..');
const sourceName = 'static/css/public-auth.input.css';
const modules = process.env.CSS_NODE_MODULES || path.join(root, 'node_modules');
const reviewedTree = '1ca8626e6d6d847f339c1537924c9f4559c458d0c3d3e5c6ce464a6bfa03deb8';
let parser;
try { parser = css.loadParser(modules); } catch { /* Missing tools are explicit blocked skips. */ }

test('dedicated auth source exists and exactly equals the final marked suffix', () => {
  const parts = fs.readFileSync(path.join(root, 'static/css/input.css'), 'utf8').split('/* UI-1b public forms */');
  assert.equal(parts.length, 2, 'Expected exactly one final authentication section');
  assert.deepEqual(fs.readFileSync(path.join(root, sourceName)), Buffer.from(parts[1]));
});

test('candidate remains outside the existing production build path', () => {
  for (const name of ['package.json', 'Dockerfile', 'scripts/build_css.js', 'static/css/input.css']) {
    assert.ok(!fs.readFileSync(path.join(root, name), 'utf8').includes('public-auth.input.css'), name);
  }
});

test('authored auth rules are scoped without a global reset, utilities or keyframes', {
  skip: !parser && 'BLOCKED: existing PostCSS/selector parser unavailable',
}, () => {
  const source = fs.readFileSync(path.join(root, sourceName), 'utf8');
  const analysis = css.analyze(source, parser, false, true);
  assert.equal(analysis.rules, 41);
  assert.equal(analysis.scopedRules, analysis.rules);
  assert.equal(analysis.preflight, 0);
  assert.deepEqual(analysis.keyframes, []);
  parser.postcss.parse(source).walkAtRules(rule => {
    assert.ok(['apply', 'media'].includes(rule.name), 'Unexpected authored directive: ' + rule.name);
  });
});

test('dedicated current source compiles twice to the exact served auth bytes without tracked CSS writes', t => {
  let dependencies;
  try {
    dependencies = css.verifyDependencies(JSON.parse(fs.readFileSync(path.join(root, 'package-lock.json'))), modules);
  } catch (error) {
    t.skip('BLOCKED: locked build dependencies unavailable: ' + error.message);
    return;
  }
  assert.equal(dependencies.treeSHA256, reviewedTree, 'STOP: investigate changed builder payload before compilation');
  const before = css.assetHashes(root);
  const names = execFileSync('git', ['-C', root, 'ls-files', '-z']).toString().split('\0').filter(name =>
    ['package.json', 'package-lock.json', 'tailwind.config.js'].includes(name) ||
    /^(templates\/.*\.html|apps\/.*(?:\/templates\/.*\.html|\/forms\.py)|static\/.*\.js)$/.test(name));
  names.push(sourceName);
  const snapshot = names.map(name => {
    const file = path.join(root, name);
    assert.ok(fs.lstatSync(file).isFile(), 'Expected regular scan input: ' + name);
    return [name, fs.readFileSync(file)];
  });
  css.assertOutside(root, os.tmpdir());
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'frc-auth-source-'));
  t.diagnostic('Retained compilation evidence: ' + directory);
  const expected = fs.readFileSync(path.join(root, 'static/css/public-auth.css'));
  const expectedAnalysis = css.analyze(expected.toString(), parser, true);
  try {
    const result = css.compareBuilds(directory, expected, (source, output) => {
      for (const [name, bytes] of snapshot) {
        const destination = path.join(source, name);
        fs.mkdirSync(path.dirname(destination), { recursive: true });
        fs.writeFileSync(destination, bytes);
      }
      fs.symlinkSync(fs.realpathSync(modules), path.join(source, 'node_modules'), 'dir');
      const compiled = spawnSync(process.execPath, [path.join(fs.realpathSync(modules), 'tailwindcss/lib/cli.js'),
        '-c', path.join(source, 'tailwind.config.js'), '-i', path.join(source, sourceName), '-o', output, '--minify'], {
        cwd: source, timeout: 60000, stdio: ['ignore', 'pipe', 'pipe'],
        env: { PATH: process.env.PATH, LANG: 'C.UTF-8', TZ: 'UTC', npm_config_offline: 'true' },
      });
      fs.writeFileSync(path.join(path.dirname(output), 'compiler.stdout'), compiled.stdout || '');
      fs.writeFileSync(path.join(path.dirname(output), 'compiler.stderr'), compiled.stderr || '');
      assert.ifError(compiled.error);
      assert.equal(compiled.status, 0, String(compiled.stderr));
      const generated = fs.readFileSync(output);
      const analysis = css.analyze(generated.toString(), parser, true);
      assert.deepEqual(analysis.errors, []);
      assert.equal(analysis.rules, analysis.scopedRules);
      assert.equal(analysis.preflight, 0);
      assert.deepEqual(analysis.keyframes, []);
      assert.deepEqual(analysis, expectedAnalysis, 'Unexpected contextual selector/declaration difference');
    });
    t.diagnostic(JSON.stringify(result));
  } finally {
    assert.deepEqual(css.assetHashes(root), before, 'Protected CSS changed during temporary compilation');
  }
});
