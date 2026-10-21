'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const css = require('./build_css');

const root = path.resolve(__dirname, '..');
const sourceName = 'static/css/public-landing.input.css';
const modules = process.env.CSS_NODE_MODULES || path.join(root, 'node_modules');
const reviewedTree = '1ca8626e6d6d847f339c1537924c9f4559c458d0c3d3e5c6ce464a6bfa03deb8';
const read = name => fs.readFileSync(path.join(root, name), 'utf8');
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
let parser;
try { parser = css.loadParser(modules); } catch { /* Missing tools are explicit blocked skips. */ }
const parsed = (name, fn) => test(name, { skip: !parser && 'BLOCKED: PostCSS/selector parser unavailable' }, fn);

function scoped(selector) {
  const nodes = selector.nodes.filter(node => node.type !== 'comment');
  const boundary = nodes.find(node => node.type === 'combinator');
  return nodes[0]?.type === 'class' && nodes[0].value === 'frc-landing' &&
    (!boundary || [' ', '>'].includes(boundary.value));
}

function validate(ast, authored = false) {
  ast.walkAtRules(rule => {
    assert.ok(['media', 'supports', ...(authored ? ['apply'] : [])].includes(rule.name), 'Unexpected at-rule: ' + rule.name);
    if (rule.name === 'apply') assert.equal(rule.parent.type, 'rule');
  });
  ast.walkDecls(decl => assert.equal(decl.parent.type, 'rule', 'Declaration outside scoped rule'));
  ast.walkRules(rule => {
    assert.ok(['root', 'atrule'].includes(rule.parent.type), 'Unexpected nested rule');
    parser.selectors().astSync(rule.selector).each(selector => {
      assert.ok(scoped(selector), 'Unscoped landing selector: ' + selector);
    });
  });
}

// Keep rule grouping, wrapper boundaries, branch order and duplicate declarations.
function projection(container) {
  return (container.nodes || []).flatMap(node => {
    if (node.type === 'rule') {
      const selectors = parser.selectors().astSync(node.selector).nodes.filter(scoped).map(selector => selector.toString().trim());
      return selectors.length ? [{ selectors, declarations: (node.nodes || []).map(decl => {
        assert.equal(decl.type, 'decl', 'Projection requires expanded declarations');
        return [decl.prop, decl.value, Boolean(decl.important)];
      }) }] : [];
    }
    if (node.type === 'atrule') {
      const children = projection(node);
      return children.length ? [{ name: node.name, params: node.params, children }] : [];
    }
    return [];
  });
}

function fixture(t) {
  css.assertOutside(root, os.tmpdir());
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'frc-landing-test-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test('dedicated landing source exists', () => {
  assert.ok(fs.existsSync(path.join(root, sourceName)), 'Missing inactive landing source');
});

test('candidate remains outside templates and existing production build inputs', () => {
  const names = execFileSync('git', ['-C', root, 'ls-files', '-z']).toString().split('\0').filter(name =>
    ['package.json', 'Dockerfile', 'tailwind.config.js', 'scripts/build_css.js'].includes(name) ||
    /^(static\/css\/.*\.css|templates\/.*\.html|apps\/.*\/templates\/.*\.html)$/.test(name));
  for (const name of names.filter(name => name !== sourceName)) {
    assert.ok(!read(name).includes('public-landing.input.css'), 'Candidate activated by ' + name);
  }
});

parsed('candidate owns exactly the first authored component section without its layer wrapper', () => {
  const original = parser.postcss.parse(read('static/css/input.css'));
  const layers = original.nodes.filter(node => node.type === 'atrule' && node.name === 'layer' && node.params === 'components');
  assert.equal(layers.length, 2);
  const candidate = parser.postcss.parse(read(sourceName));
  validate(candidate, true);
  const body = nodes => nodes.filter(node => node.type !== 'comment').map(node => node.toString().trim());
  assert.deepEqual(body(candidate.nodes), body(layers[0].nodes));
});

parsed('scope guard rejects resets, utilities, keyframes and selector escapes in disposable fixtures', t => {
  const dir = fixture(t);
  for (const [index, source] of [
    '*,::before,::after{box-sizing:border-box;border:0 solid red}',
    'html,body{margin:0}', 'input:focus{outline:none}', '[x-cloak]{display:none}',
    '.p-4{padding:1rem}', '.frc-landing .x,body{color:red}', '.frc-landing-extra{color:red}',
    '.frc-landing + .outside{color:red}', '.frc-landing~p{color:red}', ':is(.frc-landing,body){color:red}',
    '@keyframes spin{to{transform:rotate(1turn)}}', '@font-face{font-family:x;src:url(x)}',
    '@tailwind base;', '@layer components{.frc-landing .x{color:red}}',
    '@media (width:1px){color:red}', '.frc-landing .x{@apply p-4;}',
  ].entries()) {
    const file = path.join(dir, index + '.css');
    fs.writeFileSync(file, source);
    assert.throws(() => validate(parser.postcss.parse(fs.readFileSync(file, 'utf8'))), undefined, source);
  }
  validate(parser.postcss.parse('@media (width:1px){.frc-landing .x,.frc-landing *::before{color:red!important}}'));
});

parsed('projection detects selector, declaration, important, media and ordering mutations', t => {
  const source = '.frc-landing .x,.frc-landing a:focus-visible{color:red;color:blue!important}@media (min-width:640px){.frc-landing .y{padding:1rem}}';
  const expected = [
    { selectors: ['.frc-landing .x', '.frc-landing a:focus-visible'], declarations: [['color', 'red', false], ['color', 'blue', true]] },
    { name: 'media', params: '(min-width:640px)', children: [{ selectors: ['.frc-landing .y'], declarations: [['padding', '1rem', false]] }] },
  ];
  assert.deepEqual(projection(parser.postcss.parse(source)), expected);
  const dir = fixture(t);
  const mutations = [
    source.replace('.x', '.z'), source.replace(',.frc-landing', ',body'),
    source.replace('red', 'green'), source.replace('color:red;', ''),
    source.replace('color:red;color:blue!important', 'color:blue!important;color:red'),
    source.replace('!important', ''), source.replace('640px', '768px'),
    source.replace('a:focus-visible', 'a:hover'), source + '.frc-landing .extra{color:red}',
    '@media (min-width:640px){.frc-landing .y{padding:1rem}}' + source.split('@media')[0],
    source.replace('.frc-landing .x,.frc-landing a:focus-visible', '.frc-landing a:focus-visible,.frc-landing .x'),
    source.replace('padding:1rem', '--new:1;padding:var(--new)'),
  ];
  for (const [index, mutant] of mutations.entries()) {
    const file = path.join(dir, index + '.css');
    fs.writeFileSync(file, mutant);
    assert.throws(() => assert.deepEqual(projection(parser.postcss.parse(fs.readFileSync(file, 'utf8'))), expected), undefined, mutant);
  }
});

test('incompatible compiler inventories are rejected without executing a compiler', t => {
  const dir = fixture(t);
  const lock = JSON.parse(read('package-lock.json'));
  for (const [name, version] of [['tailwindcss', '3.4.19'], ['postcss', '8.5.29'], ['postcss-selector-parser', '6.1.4']]) {
    for (const dependency of ['tailwindcss', 'postcss', 'postcss-selector-parser']) {
      fs.mkdirSync(path.join(dir, dependency), { recursive: true });
      fs.writeFileSync(path.join(dir, dependency, 'package.json'), JSON.stringify({
        version: dependency === name ? version : lock.packages['node_modules/' + dependency].version,
      }));
    }
    assert.throws(() => css.verifyDependencies(lock, dir), new RegExp(name + ': installed ' + version.replaceAll('.', '\\.') + ', locked'));
  }
});

test('two independent current-source builds are deterministic and match the served component projection', t => {
  let dependencies;
  try { dependencies = css.verifyDependencies(JSON.parse(read('package-lock.json')), modules); }
  catch (error) { t.skip('BLOCKED: locked builder unavailable: ' + error.message); return; }
  assert.equal(dependencies.treeSHA256, reviewedTree, 'STOP: investigate changed builder payload before compilation');
  const protectedNames = ['input.css', 'output.css', 'public-landing.css', 'public-auth.css', 'public-auth.input.css'];
  const before = protectedNames.map(name => fs.readFileSync(path.join(root, 'static/css', name)));
  const names = execFileSync('git', ['-C', root, 'ls-files', '-z']).toString().split('\0').filter(name =>
    ['package.json', 'package-lock.json', 'tailwind.config.js'].includes(name) ||
    /^(templates\/.*\.html|apps\/.*(?:\/templates\/.*\.html|\/forms\.py)|static\/.*\.js)$/.test(name));
  names.push(sourceName);
  const snapshot = names.map(name => {
    assert.ok(fs.lstatSync(path.join(root, name)).isFile(), 'Nonregular scan input: ' + name);
    return [name, fs.readFileSync(path.join(root, name))];
  });
  css.assertOutside(root, os.tmpdir());
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'frc-landing-source-'));
  t.diagnostic('Retained compilation evidence: ' + directory);
  const expected = projection(parser.postcss.parse(read('static/css/public-landing.css')));
  const outputs = [];
  try {
    for (const run of ['first', 'second']) {
      const work = path.join(directory, run);
      const source = path.join(work, 'source');
      for (const [name, bytes] of snapshot) {
        const dest = path.join(source, name);
        fs.mkdirSync(path.dirname(dest), { recursive: true });
        fs.writeFileSync(dest, bytes);
      }
      fs.writeFileSync(path.join(work, 'source-inventory.json'), JSON.stringify(snapshot.map(([name, bytes]) => [name, hash(bytes)]), null, 2) + '\n');
      fs.symlinkSync(fs.realpathSync(modules), path.join(source, 'node_modules'), 'dir');
      const output = path.join(work, 'generated.css');
      const compiled = spawnSync(process.execPath, [path.join(fs.realpathSync(modules), 'tailwindcss/lib/cli.js'),
        '-c', path.join(source, 'tailwind.config.js'), '-i', path.join(source, sourceName), '-o', output, '--minify'], {
        cwd: source, timeout: 60000, stdio: ['ignore', 'pipe', 'pipe'],
        env: { PATH: process.env.PATH, LANG: 'C.UTF-8', TZ: 'UTC', npm_config_offline: 'true' },
      });
      fs.writeFileSync(path.join(work, 'compiler.stdout'), compiled.stdout || '');
      fs.writeFileSync(path.join(work, 'compiler.stderr'), compiled.stderr || '');
      assert.ifError(compiled.error);
      assert.equal(compiled.status, 0, String(compiled.stderr));
      const bytes = fs.readFileSync(output);
      outputs.push(bytes);
      const ast = parser.postcss.parse(bytes.toString());
      validate(ast);
      const actual = projection(ast);
      fs.writeFileSync(path.join(work, 'projection.json'), JSON.stringify({ expected, actual }, null, 2) + '\n');
      assert.deepEqual(actual, expected, 'Scoped component projection differs: ' + run);
    }
    assert.deepEqual(outputs[0], outputs[1], 'Nondeterministic temporary builds');
    assert.equal(hash(outputs[0]), hash(outputs[1]));
    t.diagnostic(JSON.stringify({ evidence: directory, buildHashes: outputs.map(hash), bytes: outputs[0].length, snapshotFiles: snapshot.length }));
  } finally {
    assert.deepEqual(protectedNames.map(name => fs.readFileSync(path.join(root, 'static/css', name))), before, 'Existing CSS changed');
  }
});
