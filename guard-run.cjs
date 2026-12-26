#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
'use strict';

const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = __dirname;
const pkg = require(path.join(ROOT, 'package.json'));
const REPO_URL = 'https://github.com/Lennonhaha/fibemate-core';

const MODES = {
  test: {
    paths: ['test'],
    command: ['--test'],
    files: ['test'],
  },
  'test:mutation': {
    paths: ['scripts/mutation-check.cjs'],
    command: ['scripts/mutation-check.cjs'],
  },
  'test:coverage': {
    paths: ['test'],
    c8: [
      '--all',
      '--include=index.js',
      '--include=src/**/*.js',
      '--exclude=test/**',
      '--check-coverage',
      '--lines', '90',
      '--functions', '90',
      '--branches', '80',
      '--reporter=text',
      'node', '--test',
    ],
  },
  preflight: {
    paths: ['scripts/noble-differential.cjs'],
    command: ['scripts/noble-differential.cjs'],
  },
};

function missing(paths) {
  return paths.filter((rel) => !fs.existsSync(path.join(ROOT, rel)));
}

function collectTestFiles(dir) {
  const out = [];
  for (const entry of fs.readdirSync(path.join(ROOT, dir), { withFileTypes: true })) {
    const rel = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...collectTestFiles(rel));
    else if (entry.name.endsWith('.test.js')) out.push(rel);
  }
  return out.sort();
}

function failNotShipped(mode, absent) {
  console.error(`[${pkg.name}] Tests are not shipped in the npm package.`);
  console.error(`Requested script: ${mode}`);
  console.error(`Missing from this install: ${absent.join(', ')}`);
  console.error('');
  console.error('This npm package ships runtime files only. Run the test suite from the source repository:');
  console.error('  ' + REPO_URL);
  process.exit(1);
}

const mode = process.argv[2] || 'test';
const spec = MODES[mode];
if (!spec) {
  console.error(`[${pkg.name}] unknown guard-run mode: ${mode}`);
  process.exit(2);
}

const absent = missing(spec.paths);
if (absent.length > 0) failNotShipped(mode, absent);

let result;
if (spec.c8) {
  let c8Bin;
  try {
    c8Bin = require.resolve('c8/bin/c8.js', { paths: [ROOT] });
  } catch {
    console.error(`[${pkg.name}] c8 is not installed; run npm ci before npm run ${mode}`);
    process.exit(1);
  }
  result = spawnSync(process.execPath, [c8Bin, ...spec.c8], {
    cwd: ROOT,
    stdio: 'inherit',
  });
} else {
  const args = spec.command.slice();
  for (const dir of spec.files || []) args.push(...collectTestFiles(dir));
  result = spawnSync(process.execPath, args, {
    cwd: ROOT,
    stdio: 'inherit',
  });
}

if (result.error) {
  console.error(`[${pkg.name}] failed to start test runner: ${result.error.message}`);
  process.exit(1);
}
process.exit(result.status === null ? 1 : result.status);
