'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const root = path.resolve(__dirname, '..');
const manifest = path.join(root, 'scripts/reviewed-css.sha256');
const assets = ['output.css', 'public-auth.css', 'public-landing.css', 'production-compat.css'];

function fixture(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'siem-frozen-css-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  fs.mkdirSync(path.join(directory, 'static/css'), { recursive: true });
  for (const name of assets) fs.copyFileSync(path.join(root, 'static/css', name), path.join(directory, 'static/css', name));
  return directory;
}

function check(directory) {
  return spawnSync('sha256sum', ['--check', manifest], {
    cwd: directory, encoding: 'utf8', env: { ...process.env, LC_ALL: 'C' },
  });
}

test('reviewed release bundles pass the build checksum guard', t => {
  const result = check(fixture(t));
  assert.equal(result.status, 0, result.stderr);
  for (const name of assets) assert.ok(result.stdout.includes('static/css/' + name + ': OK'));
});

test('changing any frozen bundle is rejected by its checksum', t => {
  for (const name of assets) {
    const directory = fixture(t);
    fs.appendFileSync(path.join(directory, 'static/css', name), '\n/* synthetic tamper */\n');
    const result = check(directory);
    assert.notEqual(result.status, 0);
    assert.ok(result.stdout.includes('static/css/' + name + ': FAILED'), result.stdout + result.stderr);
  }
});

test('a missing frozen bundle cannot produce a successful guarded build', t => {
  for (const name of assets) {
    const directory = fixture(t);
    fs.unlinkSync(path.join(directory, 'static/css', name));
    const result = check(directory);
    assert.notEqual(result.status, 0);
    assert.ok(result.stdout.includes('static/css/' + name + ': FAILED'), result.stdout + result.stderr);
  }
});
