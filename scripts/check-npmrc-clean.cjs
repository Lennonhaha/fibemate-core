#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
'use strict';

// Fails when an npm config file carries an _authToken.
//
// Why this exists: with trusted publishing the workflow must authenticate through
// the id-token exchange, and an _authToken anywhere on disk makes npm take the
// token path instead -- silently, as whoever that token belongs to. The workflow
// used to check the workspace file only, which left the user-level config (the one
// npm actually reads by default) unexamined.
//
// A token line is `_authToken=` or `//host/:_authToken=`, after optional leading
// whitespace. Comment lines are not matched (they do not begin with the key), and
// neither is a lookalike key such as `always_authToken=`.

const fs = require('fs');
const os = require('os');
const path = require('path');

const TOKEN_LINE = /^[ \t]*(?:\/\/[^\s:]+:)?_authToken[ \t]*=[ \t]*(.*)$/;

function mask(value) {
  const v = value.trim().replace(/\s+#.*$/, '');
  if (v === '') return '<empty>';
  if (/^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$/.test(v)) return v; // placeholder, not a secret
  return v.slice(0, 4) + '… (' + v.length + ' chars)';
}

function inspect(file) {
  let text;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch (err) {
    if (err.code === 'ENOENT') return { file, state: 'absent' };
    return { file, state: 'unreadable', reason: err.code };
  }
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(TOKEN_LINE);
    if (m) return { file, state: 'credential', line: i + 1, value: mask(m[1]) };
  }
  return { file, state: 'clean' };
}

function candidates() {
  const out = [path.join(process.cwd(), '.npmrc')];
  if (process.env.NPM_CONFIG_USERCONFIG) out.push(process.env.NPM_CONFIG_USERCONFIG);
  const home = os.homedir();
  if (home) out.push(path.join(home, '.npmrc'));
  return [...new Set(out)];
}

function report() {
  const files = candidates();
  let bad = 0;
  for (const file of files) {
    const r = inspect(file);
    if (r.state === 'absent') {
      console.log('absent: ' + file);
    } else if (r.state === 'clean') {
      console.log('clean:  ' + file);
    } else if (r.state === 'credential') {
      console.log('TOKEN:  ' + file + ':' + r.line + '  value=' + r.value);
      bad++;
    } else {
      console.log('error:  ' + file + ' (' + r.reason + ')');
      bad++;
    }
  }
  if (bad > 0) {
    console.log('::error::an npm config file carries an _authToken; trusted publishing needs none');
    process.exit(1);
  }
  console.log('npmrc gate: no credential in ' + files.length + ' candidate file(s)');
}

function selfTest() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npmrc-gate-'));
  const write = (name, body) => {
    const p = path.join(dir, name);
    fs.writeFileSync(p, body, 'utf8');
    return p;
  };

  const cases = [
    ['clean registry line', write('clean.npmrc', 'registry=https://registry.npmjs.org/\n'), 'clean'],
    ['scoped placeholder', write('scope.npmrc', '//registry.npmjs.org/:_authToken=${NODE_AUTH_TOKEN}\n'), 'credential'],
    ['bare literal token', write('bare.npmrc', '_authToken=npm_deadbeef\n'), 'credential'],
    ['indented token', write('indent.npmrc', '   _authToken=npm_deadbeef\n'), 'credential'],
    ['commented token', write('comment.npmrc', '# _authToken=npm_deadbeef\n'), 'clean'],
    ['lookalike key', write('lookalike.npmrc', 'always_authToken=1\n'), 'clean'],
    ['crlf file', write('crlf.npmrc', 'registry=https://r/\r\n_authToken=npm_x\r\n'), 'credential'],
    ['missing file', path.join(dir, 'does-not-exist.npmrc'), 'absent'],
  ];

  let failed = 0;
  for (const [name, file, want] of cases) {
    const got = inspect(file).state;
    const ok = got === want;
    if (!ok) failed++;
    console.log((ok ? 'PASS ' : 'FAIL ') + name + ': want=' + want + ' got=' + got);
  }
  fs.rmSync(dir, { recursive: true, force: true });
  console.log('self-test: ' + (cases.length - failed) + '/' + cases.length + ' passed');
  if (failed > 0) process.exit(1);
}

if (process.argv.includes('--self-test')) selfTest();
else report();
