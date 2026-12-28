// SPDX-License-Identifier: Apache-2.0
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const { name, version } = require(path.join(ROOT, 'package.json'));

test('unpacked npm tarball fails clearly instead of reporting a false green', () => {
  const r = spawnSync(
    process.execPath,
    ['scripts/verify-packed-tarball.cjs', '--dir', '.', '--expect', 'clear-fail'],
    { cwd: ROOT, encoding: 'utf8', timeout: 240000 }
  );
  assert.equal(
    r.status,
    0,
    'packed tarball smoke failed:\n' + (r.stdout || '') + (r.stderr || '')
  );
  assert.match(
    r.stdout || '',
    new RegExp('PACKED TARBALL OK: ' + name + '@' + version.replace(/\./g, '\\.') + ' clear-fail')
  );
});
