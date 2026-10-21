'use strict';

// UI-2b freezes served bytes. Historical snapshots are forensic inputs, not release sources.
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const BASELINE = '31901b367cc48c5f095ff9f318d064752e55c7b4';
const ASSETS = {
  'output.css': { hash: 'dacc111d9b695b9e0083061a6b568a3ac5ee454d3a3c7719f695eccd640aa3cf', revision: '36653b0a929d9f67584a14ac9c352a2b562355cb' },
  'public-landing.css': { hash: 'dee1228e64907673e12ffc5ed663a65054b4da4e4ac071389d1221801ec49f99', revision: '1f0db09b55390988da43a6c67425ff2c3e2cb47a' },
  'public-auth.css': { hash: 'c6622c3ca4c6ea1804bbb033166d68a3536c9860d2332e49074f26e9ed7f92f6', revision: BASELINE },
  'input.css': { hash: 'bfc8f995d77ad767c512d14f4cd0f690b41056e2cf194f7fb69ad1fec4894076' },
};
const DRIFT = [
  'body', '.gradient-bg', '.gradient-bg-green', '.gradient-bg-red', '.gradient-bg-yellow',
  '.card-hover', '.card-hover:hover', '.animate-fade-in', '.animate-pulse-soft', '.animate-slide-in',
  ...[50, 100, 150, 200, 300, 400, 500].map(n => '.anim-delay-' + n), '[x-cloak]',
  '.leaflet-container', '.leaflet-popup-content', '.leaflet-tooltip', '#topCountries',
  '#worldMap', '#worldMap .leaflet-pane', '#worldMap .leaflet-top', '#worldMap .leaflet-bottom',
  '#worldMap .leaflet-control', '.helptext', 'ul.errorlist', 'ul.errorlist > li',
  '.h-96', '.text-slate-300', '.bg-slate-950',
];
const sha256 = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const readJSON = file => JSON.parse(fs.readFileSync(file, 'utf8'));

function assertOutside(root, destination) {
  const relative = path.relative(fs.realpathSync(root), fs.realpathSync(destination));
  if (!relative || (!relative.startsWith('..' + path.sep) && relative !== '..' && !path.isAbsolute(relative))) {
    throw Error('Temporary storage must be outside the repository');
  }
}

function assetHashes(root) {
  return Object.fromEntries(Object.keys(ASSETS).map(name => {
    const file = path.join(root, 'static/css', name);
    return [name, fs.existsSync(file) ? sha256(fs.readFileSync(file)) : null];
  }));
}

function loadParser(modules) {
  const directory = fs.realpathSync(modules);
  const postcss = require(path.join(directory, 'postcss'));
  const selectors = require(path.join(directory, 'postcss-selector-parser'));
  return {
    postcss, selectors,
    versions: Object.fromEntries(['postcss', 'postcss-selector-parser'].map(name =>
      [name, readJSON(path.join(directory, name, 'package.json')).version])),
    directory,
  };
}

function scoped(selector) {
  const nodes = selector.nodes.filter(node => node.type !== 'comment');
  if (nodes[0]?.type !== 'class' || nodes[0].value !== 'frc-auth') return false;
  const combinator = nodes.find(node => node.type === 'combinator');
  return !combinator || [' ', '>'].includes(combinator.value);
}

function analyze(source, parser, auth, authored = false) {
  const ast = parser.postcss.parse(source);
  const result = { rules: 0, selectors: 0, preflight: 0, keyframes: [], globalRisks: [], globalClasses: [], scopedRules: 0, index: {}, errors: [] };
  ast.walkAtRules(rule => {
    if (!authored && ['tailwind', 'apply', 'layer', 'screen', 'variants', 'responsive'].includes(rule.name.toLowerCase())) {
      result.errors.push('Unexpanded directive: @' + rule.name);
    }
    if (/keyframes$/i.test(rule.name)) result.keyframes.push(rule.params);
    if (auth && !['media', 'supports'].includes(rule.name.toLowerCase())) {
      result.errors.push('Unexpected auth at-rule: @' + rule.name);
    }
  });
  ast.walkRules(rule => {
    result.rules++;
    const selectorList = parser.selectors().astSync(rule.selector);
    const declarations = (rule.nodes || []).filter(node => node.type === 'decl')
      .map(node => [node.prop, node.value, Boolean(node.important)]);
    const context = [];
    for (let parent = rule.parent; parent?.type !== 'root'; parent = parent.parent) {
      if (parent.type === 'atrule') context.unshift('@' + parent.name + ' ' + parent.params);
    }
    let allScoped = true;
    selectorList.each(selector => {
      result.selectors++;
      const text = selector.toString().trim();
      (result.index[text] ||= []).push({ context, declarations });
      const inScope = scoped(selector);
      allScoped &&= inScope;
      if (auth && !inScope) result.errors.push('Unscoped auth selector: ' + text);
      if (!inScope && !text.startsWith('.frc-landing ')) selector.walkClasses(node => result.globalClasses.push(node.value));
      if (!context.some(value => /keyframes/.test(value)) && selector.nodes.some(node =>
        node.type === 'tag' || node.type === 'universal' || node.type === 'attribute' ||
        (node.type === 'pseudo' && [':root', ':host'].includes(node.value)))) {
        if (!inScope && !text.startsWith('.frc-landing ')) result.globalRisks.push({ selector: text, context, declarations });
      }
    });
    if (allScoped) result.scopedRules++;
    const universal = selectorList.nodes.some(selector => selector.toString().trim() === '*');
    if (universal && declarations.some(([prop, value]) => prop === 'box-sizing' && value === 'border-box') &&
      declarations.some(([prop]) => prop === 'border' || prop === 'border-width')) result.preflight++;
  });
  result.globalClasses = [...new Set(result.globalClasses)].sort();
  return result;
}

function inspect(root, parser) {
  const report = {
    compilation: 'UNVERIFIED (not requested)', parser: parser ? 'VERIFIED' : 'UNVERIFIED (parser unavailable)',
    parserEnvironment: parser && { directory: parser.directory, versions: parser.versions },
    knownDrift: 'Known historical source/output differences; baseline hashes freeze bytes, not source freshness. Reconciliation requires separate review.',
    assets: {}, drift: {}, errors: [],
  };
  const hashes = assetHashes(root);
  for (const [name, baseline] of Object.entries(ASSETS)) {
    if (!hashes[name]) { report.errors.push('Missing asset: ' + name); continue; }
    const entry = report.assets[name] = { sha256: hashes[name], expected: baseline.hash, baseline: hashes[name] === baseline.hash ? 'MATCH' : 'CHANGED' };
    if (entry.baseline === 'CHANGED') report.errors.push('Unexpected bytes: ' + name);
    if (!parser) continue;
    try {
      entry.analysis = analyze(fs.readFileSync(path.join(root, 'static/css', name), 'utf8'), parser, name === 'public-auth.css', name === 'input.css');
      report.errors.push(...entry.analysis.errors.map(error => name + ': ' + error));
    } catch (error) { report.errors.push(name + ': parser failed: ' + error.message); }
  }
  if (parser) {
    report.duplicateFoundation = ['output.css', 'public-landing.css'].every(name => report.assets[name]?.analysis?.preflight > 0);
    for (const selector of DRIFT) {
      report.drift[selector] = Object.fromEntries(Object.entries(report.assets).map(([name, entry]) =>
        [name, entry.analysis?.index[selector] || []]));
    }
  }
  try {
    const base = fs.readFileSync(path.join(root, 'templates/base.html'), 'utf8');
    if (!(base.indexOf("'css/output.css'") >= 0 && base.indexOf("'css/output.css'") < base.indexOf('{% block extra_head %}'))) throw Error('Foundation must precede extra_head');
    for (const [file, overlay, scope] of [
      ['core/landing.html', 'public-landing.css', 'frc-landing'],
      ['registration/login.html', 'public-auth.css', 'frc-auth'],
      ['core/request_join.html', 'public-auth.css', 'frc-auth'],
    ]) {
      const source = fs.readFileSync(path.join(root, 'templates', file), 'utf8');
      const head = source.match(/{%\s*block\s+extra_head\s*%}([\s\S]*?){%\s*endblock\s*%}/)?.[1];
      if (!source.includes('{% extends "base.html" %}') || !head?.includes("'css/" + overlay + "'") || !source.includes(scope)) throw Error('Page asset contract: ' + file);
      if (file !== 'registration/login.html' && !source.includes('{{ block.super }}')) throw Error('Inherited authenticated navigation: ' + file);
    }
    report.loadOrder = 'VERIFIED in template source: output.css before page overlay; authenticated public navigation inherited (not rendered)';
  } catch (error) { report.errors.push('Template contract: ' + error.message); }
  // The complete index is used for comparison above; keep CLI reports focused on the compatibility baseline.
  for (const entry of Object.values(report.assets)) if (entry.analysis) delete entry.analysis.index;
  return report;
}

function treeFingerprint(directory) {
  const digest = crypto.createHash('sha256');
  function walk(relative) {
    for (const name of fs.readdirSync(path.join(directory, relative)).sort()) {
      const file = path.join(relative, name);
      const absolute = path.join(directory, file);
      const stat = fs.lstatSync(absolute);
      if (stat.isDirectory()) walk(file);
      else if (stat.isSymbolicLink()) {
        const target = fs.realpathSync(absolute);
        if (!target.startsWith(directory + path.sep)) throw Error('Dependency symlink escapes selected tree: ' + file);
        digest.update(JSON.stringify([file, 'symlink', fs.readlinkSync(absolute)]));
      } else if (stat.isFile()) digest.update(JSON.stringify([file, sha256(fs.readFileSync(absolute))]));
      else throw Error('Unsupported dependency file: ' + file);
    }
  }
  walk('');
  return digest.digest('hex');
}

function verifyDependencies(lock, modules) {
  if (!fs.existsSync(path.join(modules, 'tailwindcss/package.json'))) throw Error('Missing compiler: select an existing locked node_modules with CSS_NODE_MODULES; no install or fallback is performed');
  modules = fs.realpathSync(modules);
  for (const name of ['tailwindcss', 'postcss', 'postcss-selector-parser']) {
    const actual = readJSON(path.join(modules, name, 'package.json')).version;
    const expected = lock.packages['node_modules/' + name]?.version;
    if (actual !== expected) throw Error(name + ': installed ' + actual + ', locked ' + expected);
  }
  const installed = readJSON(path.join(modules, '.package-lock.json'));
  const versions = {};
  const omitted = [];
  for (const [key, entry] of Object.entries(lock.packages)) {
    if (!key) continue;
    if (!key.startsWith('node_modules/') || key.includes('..')) throw Error('Unsupported lock path: ' + key);
    const packageFile = path.join(modules, key.slice('node_modules/'.length), 'package.json');
    if (!fs.existsSync(packageFile) && entry.optional && entry.os && !entry.os.includes(process.platform)) { omitted.push(key); continue; }
    if (!fs.existsSync(packageFile)) throw Error('Missing locked dependency: ' + key);
    const actual = readJSON(packageFile).version;
    if (actual !== entry.version) throw Error(key + ': installed ' + actual + ', locked ' + entry.version);
    if (!installed.packages?.[key] || ['version', 'integrity', 'resolved'].some(field => installed.packages[key][field] !== entry[field])) throw Error('Installed lock provenance mismatch: ' + key);
    versions[key] = actual;
  }
  for (const key of Object.keys(installed.packages || {})) {
    if (key && !lock.packages[key]) throw Error('Unreviewed installed dependency: ' + key);
  }
  function checkPackageDirectories(directory, prefix) {
    for (const name of fs.readdirSync(directory).filter(name => !name.startsWith('.'))) {
      const absolute = path.join(directory, name);
      const key = prefix + name;
      if (fs.lstatSync(absolute).isSymbolicLink()) throw Error('Linked package is not a locked installation: ' + key);
      if (name.startsWith('@')) { checkPackageDirectories(absolute, key + '/'); continue; }
      if (!lock.packages[key]) throw Error('Unreviewed installed dependency: ' + key);
      const nested = path.join(absolute, 'node_modules');
      if (fs.existsSync(nested)) checkPackageDirectories(nested, key + '/node_modules/');
    }
  }
  checkPackageDirectories(modules, 'node_modules/');
  return { versions, omitted, treeSHA256: treeFingerprint(modules), provenance: 'Installed versions/resolved/integrity metadata match lock; tree fingerprint records bytes, not independent package authentication' };
}

function environment(root, modules) {
  const lockBytes = fs.readFileSync(path.join(root, 'package-lock.json'));
  let npm = 'UNAVAILABLE';
  try { npm = readJSON(path.resolve(path.dirname(process.execPath), '../lib/node_modules/npm/package.json')).version; } catch { /* npm is not used to compile. */ }
  const report = {
    node: process.version, nodeExecutable: process.execPath, npm, platform: process.platform, architecture: process.arch,
    osRelease: os.release(), identity: process.env.CSS_BUILD_IDENTITY || 'local:' + os.hostname(),
    modules: path.resolve(modules), lockSHA256: sha256(lockBytes),
    compiler: 'UNVERIFIED',
    detectedVersions: {},
  };
  for (const name of ['tailwindcss', 'postcss', 'postcss-selector-parser']) {
    try { report.detectedVersions[name] = readJSON(path.join(modules, name, 'package.json')).version; }
    catch { report.detectedVersions[name] = 'MISSING'; }
  }
  try {
    report.dependencies = verifyDependencies(JSON.parse(lockBytes), modules);
    report.compiler = 'LOCK INVENTORY VERIFIED (compilation not requested)';
  } catch (error) { report.error = error.message; }
  return report;
}

function compareBuilds(directory, expected, generate) {
  assertOutside(ROOT, directory);
  const results = [];
  for (const run of ['first', 'second']) {
    const work = path.join(directory, run);
    fs.mkdirSync(work);
    const source = path.join(work, 'source');
    fs.mkdirSync(source);
    const output = path.join(work, 'generated.css');
    generate(source, output);
    results.push(fs.readFileSync(output));
  }
  const buildHashes = results.map(sha256);
  if (!results[0].equals(results[1])) throw Error('Nondeterministic generation; STOP. SHA-256 ' + buildHashes.join(' / ') + '. Evidence: ' + directory);
  if (!results[0].equals(expected)) throw Error('Reviewed artifact differs; STOP. Generated SHA-256 ' + sha256(results[0]) + '; expected ' + sha256(expected) + '. Evidence: ' + directory);
  return { matches: true, sha256: buildHashes[0], buildHashes, evidence: directory, independentBuilds: 2 };
}

function reproduce(root, name, modules) {
  if (!ASSETS[name]?.revision) throw Error('Choose output.css, public-landing.css or public-auth.css');
  const provenance = environment(root, modules);
  if (provenance.error) throw Error(provenance.error);
  const parser = loadParser(modules);
  const revision = ASSETS[name].revision;
  const git = args => execFileSync('git', ['-C', root, ...args], { maxBuffer: 16 * 1024 * 1024 });
  const files = git(['ls-tree', '-r', '-z', revision]).toString().split('\0').filter(Boolean)
    .map(line => line.split('\t')).filter(([, file]) =>
      ['package.json', 'package-lock.json', 'tailwind.config.js', 'static/css/input.css'].includes(file) ||
      /^(templates\/.*\.html|apps\/.*(?:\/templates\/.*\.html|\/forms\.py)|static\/.*\.js)$/.test(file));
  const snapshot = files.map(([metadata, file]) => {
    if (!/^100(644|755) blob /.test(metadata)) throw Error('Nonregular source input: ' + file);
    return [file, git(['show', revision + ':' + file])];
  });
  const historicalLock = snapshot.find(([file]) => file === 'package-lock.json')[1];
  const historicalDependencies = verifyDependencies(JSON.parse(historicalLock), modules);
  const expected = fs.readFileSync(path.join(root, 'static/css', name));
  if (sha256(expected) !== ASSETS[name].hash) throw Error('Unexpected bytes in reviewed artifact: ' + name);
  assertOutside(root, os.tmpdir());
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'frc-css-reproduce-'));
  const before = assetHashes(root);
  const result = compareBuilds(directory, expected, (source, output) => {
    for (const [file, bytes] of snapshot) {
      fs.mkdirSync(path.dirname(path.join(source, file)), { recursive: true });
      fs.writeFileSync(path.join(source, file), bytes);
    }
    fs.symlinkSync(fs.realpathSync(modules), path.join(source, 'node_modules'), 'dir');
    let input = path.join(source, 'static/css/input.css');
    if (name === 'public-auth.css') {
      const parts = fs.readFileSync(input, 'utf8').split('/* UI-1b public forms */');
      if (parts.length !== 2) throw Error('Expected exactly one UI-1b auth source marker');
      input = path.join(path.dirname(output), 'auth-input.css');
      fs.writeFileSync(input, parts[1]);
    }
    execFileSync(process.execPath, [path.join(fs.realpathSync(modules), 'tailwindcss/lib/cli.js'),
      '-c', path.join(source, 'tailwind.config.js'), '-i', input, '-o', output, '--minify'], {
      cwd: source, timeout: 60000, stdio: ['ignore', 'pipe', 'pipe'],
      env: { PATH: process.env.PATH, LANG: 'C.UTF-8', TZ: 'UTC', npm_config_offline: 'true' },
    });
    const validation = analyze(fs.readFileSync(output, 'utf8'), parser, name === 'public-auth.css');
    if (validation.errors.length) throw Error(validation.errors.join('; '));
  });
  if (JSON.stringify(before) !== JSON.stringify(assetHashes(root))) throw Error('Protected CSS changed during reproduction');
  return { ...result, asset: name, revision, historicalLockSHA256: sha256(historicalLock), historicalDependencies, environment: provenance,
    command: 'node <locked modules>/tailwindcss/lib/cli.js -c <snapshot>/tailwind.config.js -i <snapshot input> -o <temporary>/generated.css --minify',
    buildEnvironment: { LANG: 'C.UTF-8', TZ: 'UTC', npm_config_offline: 'true', browserTargets: 'Tailwind CLI defaults; no browser override environment inherited' } };
}

function main(args) {
  const [mode = 'inspect', asset, ...extra] = args;
  if (extra.length || (mode !== 'reproduce' && asset)) throw Error('No output overrides supported. Usage: node scripts/build_css.js [inspect|environment|reproduce <asset>|release]');
  const modules = path.resolve(process.env.CSS_NODE_MODULES || path.join(ROOT, 'node_modules'));
  if (mode === 'release') throw Error('Release generation is intentionally UNIMPLEMENTED in UI-2b; future interface: release --out-dir <staging directory>, from maintained entry points after reconciliation review');
  let report;
  if (mode === 'inspect') {
    let parser;
    let unavailable;
    try { parser = loadParser(modules); } catch (error) { unavailable = error.message; }
    report = { ...inspect(ROOT, parser), environment: environment(ROOT, modules) };
    if (unavailable) report.parserError = unavailable;
    process.exitCode = report.errors.length ? 1 : parser ? 0 : 2;
  } else if (mode === 'environment') {
    report = environment(ROOT, modules);
    process.exitCode = report.error ? 1 : 0;
  } else if (mode === 'reproduce') report = reproduce(ROOT, asset, modules);
  else throw Error('Unknown mode: ' + mode);
  process.stdout.write(JSON.stringify(report, null, 2) + '\n');
}

if (require.main === module) {
  try { main(process.argv.slice(2)); }
  catch (error) { process.stderr.write(JSON.stringify({ error: error.message, compilation: 'UNVERIFIED' }) + '\n'); process.exitCode = 1; }
}

module.exports = { assetHashes, loadParser, analyze, inspect, verifyDependencies, compareBuilds, assertOutside };
