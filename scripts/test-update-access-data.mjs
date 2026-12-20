#!/usr/bin/env node
/**
 * Standalone end-to-end tests for scripts/update-access-data.mjs.
 *
 * Zero npm dependencies. Run with:
 *   node scripts/test-update-access-data.mjs
 *
 * Each test spawns the real CLI against a local http.createServer fixture on
 * an ephemeral 127.0.0.1 port and a temporary root under os.tmpdir(), which
 * is removed afterward. The live endpoint is never contacted.
 */

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { access, copyFile, mkdir, mkdtemp, readFile, readdir, rm, stat } from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.join(SCRIPT_DIR, 'update-access-data.mjs');
const CHILD_TIMEOUT_MS = 20_000;
const TEST_ENV_KEYS = ['ACCESS_DATA_URL', 'ACCESS_DATA_ROOT', 'ACCESS_SNAPSHOT_DATE', 'ACCESS_RETRY_BASE_MS'];
const BASE_ENV = { ...process.env };
for (const key of TEST_ENV_KEYS) delete BASE_ENV[key];

// ---------------------------------------------------------------------------
// Fixtures and helpers
// ---------------------------------------------------------------------------

function makePayload() {
  return {
    schema: 'apachenc-access-v1',
    generatedAt: '2026-12-20T02:17:05.000Z',
    timezone: 'UTC',
    note: 'Aggregated request telemetry only. No IP addresses or user agents.',
    classifications: [
      'anthropic-verified',
      'claude-ua-unverified',
      'github-camo',
      'other-automated',
      'browser-or-other',
    ],
    repos: [
      {
        repo: 'apachenc/apachenc',
        firstSeen: '2026-12-01T00:00:00.000Z',
        lastSeen: '2026-12-19T23:58:00.000Z',
        totals: {
          total: 42,
          'anthropic-verified': 5,
          'claude-ua-unverified': 10,
          'github-camo': 12,
          'other-automated': 3,
          'browser-or-other': 12,
          endpoints: { page: 30, verify: 8, pixel: 4 },
        },
        days: [
          {
            date: '2026-12-17',
            total: 8,
            'anthropic-verified': 1,
            'claude-ua-unverified': 2,
            'github-camo': 3,
            'other-automated': 0,
            'browser-or-other': 2,
            endpoints: { page: 6, verify: 1, pixel: 1 },
          },
          {
            date: '2026-12-18',
            total: 10,
            'anthropic-verified': 1,
            'claude-ua-unverified': 2,
            'github-camo': 4,
            'other-automated': 0,
            'browser-or-other': 3,
            endpoints: { page: 7, verify: 2, pixel: 1 },
          },
          {
            date: '2026-12-19',
            total: 24,
            'anthropic-verified': 3,
            'claude-ua-unverified': 6,
            'github-camo': 5,
            'other-automated': 3,
            'browser-or-other': 7,
            endpoints: { page: 17, verify: 5, pixel: 2 },
          },
        ],
      },
      {
        repo: 'apachenc/example-empty',
        firstSeen: '2026-12-02T09:25:00.000Z',
        lastSeen: '2026-12-02T09:30:00.000Z',
        totals: {
          total: 0,
          'anthropic-verified': 0,
          'claude-ua-unverified': 0,
          'github-camo': 0,
          'other-automated': 0,
          'browser-or-other': 0,
          endpoints: { page: 0, verify: 0, pixel: 0 },
        },
        days: [],
      },
    ],
  };
}

function fixedResponse(payload, status = 200, statusMessage = undefined) {
  const body = typeof payload === 'string' ? payload : JSON.stringify(payload);
  return (req, res) => {
    if (statusMessage) res.statusMessage = statusMessage;
    res.writeHead(status, {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'content-length': Buffer.byteLength(body),
    });
    res.end(body);
  };
}

function sequence(...handlers) {
  let index = 0;
  return (req, res, count) => {
    const handler = handlers[Math.min(index, handlers.length - 1)];
    index += 1;
    handler(req, res, count);
  };
}

async function startFixture(handler) {
  const state = { requests: 0, headers: [] };
  const server = http.createServer((req, res) => {
    state.requests += 1;
    state.headers.push(req.headers);
    req.resume();
    try {
      handler(req, res, state.requests);
    } catch (error) {
      res.writeHead(500, { 'content-type': 'text/plain' });
      res.end('fixture error: ' + String(error));
    }
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const address = server.address();
  return {
    url: 'http://127.0.0.1:' + address.port + '/api/access/daily.json',
    state,
    async close() {
      await new Promise((resolve) => {
        server.close(resolve);
        if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
      });
    },
  };
}

async function withFixture(handler, fn) {
  const fixture = await startFixture(handler);
  try {
    return await fn(fixture);
  } finally {
    await fixture.close();
  }
}

async function withTempRoot(fn) {
  const root = await mkdtemp(path.join(os.tmpdir(), 'apachenc-access-test-'));
  try {
    return await fn(root);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

async function withEnv(handler, fn) {
  return withTempRoot(async (root) => {
    return withFixture(handler, async (fixture) => fn({ root, fixture }));
  });
}

function runCli({ args = [], env = {}, cwd = os.tmpdir(), scriptPath = CLI_PATH }) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [scriptPath, ...args], {
      cwd,
      env: { ...BASE_ENV, ...env },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGKILL');
    }, CHILD_TIMEOUT_MS);
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (chunk) => {
      stdout += chunk;
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk;
    });
    child.on('error', (error) => {
      clearTimeout(timer);
      reject(error);
    });
    child.on('close', (code, signal) => {
      clearTimeout(timer);
      resolve({ code, signal, stdout, stderr, timedOut });
    });
  });
}

async function exists(target) {
  try {
    await access(target);
    return true;
  } catch {
    return false;
  }
}

async function assertNoOutput(root, label = '') {
  const prefix = label ? label + ': ' : '';
  assert.equal(await exists(path.join(root, 'data')), false, prefix + 'data directory must not be created');
}

async function readTree(dir) {
  const result = {};
  async function walk(current, relative) {
    const entries = await readdir(current, { withFileTypes: true });
    for (const entry of entries) {
      const absolute = path.join(current, entry.name);
      const relPath = relative ? relative + '/' + entry.name : entry.name;
      if (entry.isDirectory()) {
        await walk(absolute, relPath);
      } else {
        result[relPath] = await readFile(absolute, 'utf8');
      }
    }
  }
  await walk(dir, '');
  return result;
}

const ACCESS_DIR = path.join('data', 'access');
const LATEST_REL = path.join(ACCESS_DIR, 'latest.json');
const README_REL = path.join(ACCESS_DIR, 'README.md');
const HISTORY_REL = path.join(ACCESS_DIR, 'history');
// Retired hosted domain fragment; asserted absent so stale-origin links cannot regress.
const RETIRED_HOST = 'try.works';

// ---------------------------------------------------------------------------
// Test registry and mini harness
// ---------------------------------------------------------------------------

const tests = [];
function test(name, fn) {
  tests.push({ name, fn });
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test('valid payload writes latest.json, history and README', async () => {
  const payload = makePayload();
  await withEnv(fixedResponse(payload), async ({ root, fixture }) => {
    const result = await runCli({
      args: ['--url=' + fixture.url, '--root=' + root, '--date=2026-12-20'],
      env: { ACCESS_RETRY_BASE_MS: '10' },
    });
    assert.equal(result.timedOut, false, 'CLI timed out');
    assert.equal(result.code, 0, 'expected exit 0; stderr=' + result.stderr + ' stdout=' + result.stdout);
    assert.equal(fixture.state.requests, 1, 'success should fetch exactly once');
    assert.equal(fixture.state.headers.length, 1, 'success should record headers for exactly one request');
    assert.equal(
      fixture.state.headers[0]['user-agent'],
      'apachenc-access-snapshot/1.0 (+https://no-claude.com)',
      'request User-Agent must identify the snapshot client and the no-claude.com origin',
    );

    const accessDir = path.join(root, ACCESS_DIR);
    const rawLatest = await readFile(path.join(root, LATEST_REL), 'utf8');
    const rawHistory = await readFile(path.join(root, HISTORY_REL, '2026-12-20.json'), 'utf8');
    const readme = await readFile(path.join(root, README_REL), 'utf8');

    assert.ok(rawLatest.endsWith('\n'), 'latest.json must end with a newline');
    assert.ok(!rawLatest.endsWith('\n\n'), 'latest.json must end with a single newline');
    assert.equal(rawLatest, JSON.stringify(payload, null, 2) + '\n', 'latest.json must be 2-space pretty JSON of the payload');
    assert.deepEqual(JSON.parse(rawLatest), payload);
    assert.ok(rawLatest.includes('\n  "schema": "apachenc-access-v1",\n'), 'expected 2-space indentation');
    assert.equal(rawHistory, rawLatest, 'history file must contain the same snapshot payload');

    assert.ok(readme.startsWith('# Access data\n'), 'README must start with the H1 title');
    const expectedSubstrings = [
      'aggregated request telemetry',
      'https://no-claude.com',
      'https://no-claude.com/access',
      'https://no-claude.com/api/access/daily.json',
      'No IP addresses or user agents are published',
      'Verified Anthropic source-IP counts are reported separately from unverified Claude user-agent counts',
      'not proof of training use or of reading/copying the license',
      '[latest.json](latest.json)',
      '[history/2026-12-20.json](history/2026-12-20.json)',
      '**Snapshot timestamp (UTC):** 2026-12-20 02:17:05 UTC',
      '2026-12-20T02:17:05.000Z',
      '**Snapshot date (UTC):** 2026-12-20',
      'scripts/update-access-data.mjs',
      'refreshed by the GitHub Actions workflow daily at 00:17 UTC',
      'Manual edits will be overwritten',
      '| Repo | Total | Anthropic IP verified | Claude UA unverified | GitHub Camo | Other automated | Browser or other | Last seen UTC |',
      '| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |',
      '| Repo | Date UTC | Total | Anthropic IP verified | Claude UA unverified | GitHub Camo | Other automated | Browser or other |',
      '| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |',
      '| apachenc/apachenc | 42 | 5 | 10 | 12 | 3 | 12 | 2026-12-19 23:58 UTC |',
      '| apachenc/example-empty | 0 | 0 | 0 | 0 | 0 | 0 | 2026-12-02 09:30 UTC |',
      '| apachenc/apachenc | 2026-12-17 | 8 | 1 | 2 | 3 | 0 | 2 |',
      '| apachenc/apachenc | 2026-12-18 | 10 | 1 | 2 | 4 | 0 | 3 |',
      '| apachenc/apachenc | 2026-12-19 | 24 | 3 | 6 | 5 | 3 | 7 |',
    ];
    for (const expected of expectedSubstrings) {
      assert.ok(readme.includes(expected), 'README missing expected text: ' + expected + '\n--- README ---\n' + readme);
    }
    assert.ok(!readme.includes(RETIRED_HOST), 'README must not mention the retired domain ' + RETIRED_HOST);
    assert.ok(readme.endsWith('\n'), 'README must end with a newline');
    assert.ok(!readme.endsWith('\n\n'), 'README must end with a single newline');

    const totalsSection = readme.slice(readme.indexOf('## Totals by repository'), readme.indexOf('## Daily breakdown'));
    const dailySection = readme.slice(readme.indexOf('## Daily breakdown'));
    assert.ok(totalsSection.indexOf('| apachenc/apachenc | 42') < totalsSection.indexOf('| apachenc/example-empty | 0'), 'totals rows must follow API repo order');
    const totalsRows = totalsSection.split('\n').filter((line) => line.startsWith('| apachenc/'));
    assert.equal(totalsRows.length, 2, 'totals table should have one row per repo');
    assert.deepEqual(totalsRows, [
      '| apachenc/apachenc | 42 | 5 | 10 | 12 | 3 | 12 | 2026-12-19 23:58 UTC |',
      '| apachenc/example-empty | 0 | 0 | 0 | 0 | 0 | 0 | 2026-12-02 09:30 UTC |',
    ]);
    const dailyRows = dailySection.split('\n').filter((line) => line.startsWith('| apachenc/'));
    assert.deepEqual(dailyRows, [
      '| apachenc/apachenc | 2026-12-17 | 8 | 1 | 2 | 3 | 0 | 2 |',
      '| apachenc/apachenc | 2026-12-18 | 10 | 1 | 2 | 4 | 0 | 3 |',
      '| apachenc/apachenc | 2026-12-19 | 24 | 3 | 6 | 5 | 3 | 7 |',
    ]);
    assert.ok(!dailySection.includes('example-empty'), 'empty-days repo should not produce daily rows');

    assert.deepEqual((await readdir(accessDir)).sort(), ['README.md', 'history', 'latest.json']);
    assert.deepEqual(await readdir(path.join(accessDir, 'history')), ['2026-12-20.json']);
  });
});

test('defaults and --help target no-claude.com, not the retired origin', async () => {
  const source = await readFile(CLI_PATH, 'utf8');
  const expectedDefaults = [
    "const DEFAULT_URL = 'https://no-claude.com/api/access/daily.json';",
    "const PUBLIC_PAGE_URL = 'https://no-claude.com/access';",
    "const API_URL = 'https://no-claude.com/api/access/daily.json';",
    "const SITE_URL = 'https://no-claude.com';",
  ];
  for (const expected of expectedDefaults) {
    assert.ok(source.includes(expected), 'update-access-data.mjs missing expected default: ' + expected);
  }
  assert.ok(!source.includes(RETIRED_HOST), 'update-access-data.mjs must not reference the retired domain ' + RETIRED_HOST);

  const result = await runCli({ args: ['--help'] });
  assert.equal(result.timedOut, false, '--help timed out');
  assert.equal(result.code, 0, '--help must exit 0; stderr=' + result.stderr);
  assert.ok(
    result.stdout.includes('default: https://no-claude.com/api/access/daily.json'),
    '--help must advertise the new default URL; stdout=' + result.stdout,
  );
  assert.ok(!result.stdout.includes(RETIRED_HOST), '--help must not reference the retired domain; stdout=' + result.stdout);
});

test('re-running the same date is deterministic and overwrites that day\'s history', async () => {
  let current = makePayload();
  await withEnv((req, res) => fixedResponse(current)(req, res), async ({ root, fixture }) => {
    const args = ['--url=' + fixture.url, '--root=' + root, '--date=2026-12-20'];
    const env = { ACCESS_RETRY_BASE_MS: '10' };
    let result = await runCli({ args, env });
    assert.equal(result.code, 0, result.stderr);

    const readAll = async () => ({
      latest: await readFile(path.join(root, LATEST_REL), 'utf8'),
      history: await readFile(path.join(root, HISTORY_REL, '2026-12-20.json'), 'utf8'),
      readme: await readFile(path.join(root, README_REL), 'utf8'),
    });
    const first = await readAll();

    result = await runCli({ args, env });
    assert.equal(result.code, 0, result.stderr);
    assert.deepEqual(await readAll(), first, 'same payload and date must produce identical output');

    const updated = makePayload();
    updated.generatedAt = '2026-12-21T00:17:00.000Z';
    updated.repos[0].totals.total = 99;
    current = updated;
    result = await runCli({ args, env });
    assert.equal(result.code, 0, result.stderr);
    const after = await readAll();
    assert.equal(after.history, JSON.stringify(updated, null, 2) + '\n', 'same-day history must be overwritten');
    assert.equal(after.latest, after.history);
    assert.ok(after.readme.includes('2026-12-21 00:17:00 UTC'), 'README should reflect updated generatedAt');
    assert.ok(after.readme.includes('| apachenc/apachenc | 99 |'), 'README should reflect updated totals');
    assert.ok(!after.readme.includes('| apachenc/apachenc | 42 |'), 'old totals must be gone');

    const accessDir = path.join(root, ACCESS_DIR);
    assert.deepEqual((await readdir(accessDir)).sort(), ['README.md', 'history', 'latest.json'], 'no temp files should remain');
    assert.deepEqual(await readdir(path.join(accessDir, 'history')), ['2026-12-20.json']);
  });
});

test('wrong schema is rejected without writing', async () => {
  const payload = makePayload();
  payload.schema = 'apachenc-access-v0';
  await withEnv(fixedResponse(payload), async ({ root, fixture }) => {
    const result = await runCli({
      args: ['--url=' + fixture.url, '--root=' + root, '--date=2026-12-20'],
      env: { ACCESS_RETRY_BASE_MS: '10' },
    });
    assert.equal(result.timedOut, false);
    assert.notEqual(result.code, 0, 'wrong schema must fail');
    assert.match(result.stderr, /schema/);
    assert.match(result.stderr, /Invalid access data payload/);
    assert.equal(fixture.state.requests, 1, 'invalid payload must not be retried');
    await assertNoOutput(root);
  });
});

test('HTTP 500 is retried with backoff then fails without writing', async () => {
  await withEnv(fixedResponse({ error: 'boom' }, 500, 'Internal Server Error'), async ({ root, fixture }) => {
    const result = await runCli({
      args: ['--url=' + fixture.url, '--root=' + root, '--date=2026-12-20'],
      env: { ACCESS_RETRY_BASE_MS: '10' },
    });
    assert.equal(result.timedOut, false, 'CLI timed out');
    assert.notEqual(result.code, 0, 'HTTP 500 must fail after retries');
    assert.equal(fixture.state.requests, 4, 'should make 1 initial request + 3 retries');
    const combined = result.stdout + result.stderr;
    assert.match(combined, /HTTP 500/);
    assert.match(combined, /retrying in 10 ms/);
    assert.match(combined, /retrying in 20 ms/);
    assert.match(combined, /retrying in 40 ms/);
    assert.match(result.stderr, /Failed to fetch access data after 4 attempts/);
    await assertNoOutput(root);
  });
});

test('retry succeeds after one 503 then 200', async () => {
  const payload = makePayload();
  await withEnv(
    sequence(fixedResponse({ error: 'unavailable' }, 503, 'Service Unavailable'), fixedResponse(payload, 200)),
    async ({ root, fixture }) => {
      const result = await runCli({
        args: ['--url=' + fixture.url, '--root=' + root, '--date=2026-12-20'],
        env: { ACCESS_RETRY_BASE_MS: '10' },
      });
      assert.equal(result.code, 0, 'expected retry to succeed; stderr=' + result.stderr);
      assert.equal(fixture.state.requests, 2, 'expected one retry');
      assert.match(result.stdout, /HTTP 503/);
      assert.match(result.stdout, /retrying in 10 ms/);
      const rawLatest = await readFile(path.join(root, LATEST_REL), 'utf8');
      assert.equal(rawLatest, JSON.stringify(payload, null, 2) + '\n');
      assert.ok(await exists(path.join(root, HISTORY_REL, '2026-12-20.json')));
      assert.ok(await exists(path.join(root, README_REL)));
    },
  );
});

test('HTTP 429 is retried and can succeed', async () => {
  const payload = makePayload();
  await withEnv(
    sequence(fixedResponse({ error: 'slow down' }, 429, 'Too Many Requests'), fixedResponse(payload, 200)),
    async ({ root, fixture }) => {
      const result = await runCli({
        args: ['--url=' + fixture.url, '--root=' + root, '--date=2026-12-20'],
        env: { ACCESS_RETRY_BASE_MS: '10' },
      });
      assert.equal(result.code, 0, result.stderr);
      assert.equal(fixture.state.requests, 2);
      assert.match(result.stdout, /HTTP 429/);
      assert.ok(await exists(path.join(root, LATEST_REL)));
    },
  );
});

test('non-retryable 404 is not retried and writes nothing', async () => {
  await withEnv(fixedResponse({ error: 'not found' }, 404, 'Not Found'), async ({ root, fixture }) => {
    const result = await runCli({
      args: ['--url=' + fixture.url, '--root=' + root, '--date=2026-12-20'],
      env: { ACCESS_RETRY_BASE_MS: '10' },
    });
    assert.notEqual(result.code, 0);
    assert.equal(fixture.state.requests, 1, '404 must not be retried');
    assert.match(result.stderr, /HTTP 404/);
    assert.ok(!result.stdout.includes('retrying'), 'must not log a retry for 404');
    await assertNoOutput(root);
  });
});

test('malformed JSON with HTTP 200 is rejected without retry or writes', async () => {
  const truncated = '{"schema": "apachenc-access-v1", "repos": [';
  await withEnv(fixedResponse(truncated, 200), async ({ root, fixture }) => {
    const result = await runCli({
      args: ['--url=' + fixture.url, '--root=' + root, '--date=2026-12-20'],
      env: { ACCESS_RETRY_BASE_MS: '10' },
    });
    assert.notEqual(result.code, 0);
    assert.equal(fixture.state.requests, 1, 'malformed JSON must not be retried');
    assert.match(result.stderr, /not valid JSON/);
    assert.ok(!result.stdout.includes('retrying'), 'must not log a retry for malformed JSON');
    await assertNoOutput(root);
  });
});

test('invalid payload variants are rejected without writing', async () => {
  const variants = [];
  const add = (name, mutate, pattern) => {
    const payload = makePayload();
    mutate(payload);
    variants.push({ name, payload, pattern });
  };
  add('wrong timezone', (p) => { p.timezone = 'Europe/Berlin'; }, /timezone/);
  add('missing timezone', (p) => { delete p.timezone; }, /timezone/);
  add('bad generatedAt', (p) => { p.generatedAt = 'yesterday'; }, /generatedAt/);
  add('calendar-invalid generatedAt', (p) => { p.generatedAt = '2026-02-30T00:00:00.000Z'; }, /generatedAt/);
  add('non-string note', (p) => { p.note = 7; }, /note/);
  add('missing note', (p) => { delete p.note; }, /note/);
  add('missing classification', (p) => { p.classifications = ['anthropic-verified', 'claude-ua-unverified', 'github-camo', 'browser-or-other']; }, /classifications/);
  add('non-string classification entry', (p) => { p.classifications.push(5); }, /classifications/);
  add('repos not array', (p) => { p.repos = {}; }, /repos/);
  add('unsafe repo slug', (p) => { p.repos[0].repo = 'owner/name|evil'; }, /\.repo/);
  add('repo slug with whitespace', (p) => { p.repos[0].repo = 'owner/bad name'; }, /\.repo/);
  add('offset-less firstSeen', (p) => { p.repos[0].firstSeen = '2026-12-01T00:00:00'; }, /firstSeen/);
  add('invalid lastSeen calendar date', (p) => { p.repos[0].lastSeen = '2026-02-30T00:00:00.000Z'; }, /lastSeen/);
  add('totals not object', (p) => { p.repos[0].totals = null; }, /totals/);
  add('negative total', (p) => { p.repos[0].totals.total = -1; }, /totals\.total/);
  add('garbage numeric string', (p) => { p.repos[0].totals.total = '12abc'; }, /totals\.total/);
  add('fractional count', (p) => { p.repos[0].totals.total = 1.5; }, /totals\.total/);
  add('missing classification count', (p) => { delete p.repos[0].totals['github-camo']; }, /github-camo/);
  add('unsafe integer count', (p) => { p.repos[0].totals.total = Number.MAX_SAFE_INTEGER + 1; }, /totals\.total/);
  add('negative endpoint count', (p) => { p.repos[0].totals.endpoints.verify = -2; }, /endpoints\.verify/);
  add('garbage endpoint count', (p) => { p.repos[0].totals.endpoints.pixel = '1px'; }, /endpoints\.pixel/);
  add('missing endpoints', (p) => { delete p.repos[0].totals.endpoints; }, /\.totals\.endpoints/);
  add('missing day field', (p) => { delete p.repos[0].days[0]['other-automated']; }, /days\[0\]\.other-automated/);
  add('day date not a real date', (p) => { p.repos[0].days[0].date = '2026-02-30'; }, /days\[0\]\.date/);
  add('day date wrong format', (p) => { p.repos[0].days[0].date = '2026-2-3'; }, /days\[0\]\.date/);
  add('day negative classification', (p) => { p.repos[0].days[1]['claude-ua-unverified'] = -4; }, /days\[1\]\.claude-ua-unverified/);
  add('day garbage endpoint', (p) => { p.repos[0].days[1].endpoints.page = 'abc'; }, /days\[1\]\.endpoints\.page/);
  add('days not array', (p) => { p.repos[0].days = null; }, /days/);
  add('repo entry not object', (p) => { p.repos.push('nope'); }, /repos\[2\]/);

  for (const variant of variants) {
    await withEnv(fixedResponse(variant.payload), async ({ root, fixture }) => {
      const result = await runCli({
        args: ['--url=' + fixture.url, '--root=' + root, '--date=2026-12-20'],
        env: { ACCESS_RETRY_BASE_MS: '10' },
      });
      assert.equal(result.timedOut, false, variant.name + ': CLI timed out');
      assert.notEqual(result.code, 0, variant.name + ': expected non-zero exit');
      assert.match(result.stderr, /Invalid access data payload/, variant.name + ': stderr=' + result.stderr);
      assert.match(result.stderr, variant.pattern, variant.name + ': unexpected stderr=' + result.stderr);
      assert.equal(fixture.state.requests, 1, variant.name + ': invalid payload must not be retried');
      await assertNoOutput(root, variant.name);
    });
  }
});

test('numeric string counts are accepted and rendered without rewriting the payload', async () => {
  const payload = makePayload();
  const countKeys = ['total', 'anthropic-verified', 'claude-ua-unverified', 'github-camo', 'other-automated', 'browser-or-other'];
  const endpointKeys = ['page', 'verify', 'pixel'];
  const stringifyGroup = (group) => {
    for (const key of countKeys) group[key] = String(group[key]);
    for (const key of endpointKeys) group.endpoints[key] = String(group.endpoints[key]);
  };
  stringifyGroup(payload.repos[0].totals);
  for (const day of payload.repos[0].days) stringifyGroup(day);
  stringifyGroup(payload.repos[1].totals);

  await withEnv(fixedResponse(payload), async ({ root, fixture }) => {
    const result = await runCli({
      args: ['--url=' + fixture.url, '--root=' + root, '--date=2026-12-20'],
      env: { ACCESS_RETRY_BASE_MS: '10' },
    });
    assert.equal(result.code, 0, result.stderr);
    const rawLatest = await readFile(path.join(root, LATEST_REL), 'utf8');
    assert.equal(rawLatest, JSON.stringify(payload, null, 2) + '\n', 'payload should be written as delivered');
    const readme = await readFile(path.join(root, README_REL), 'utf8');
    assert.ok(readme.includes('| apachenc/apachenc | 42 | 5 | 10 | 12 | 3 | 12 | 2026-12-19 23:58 UTC |'));
    assert.ok(readme.includes('| apachenc/apachenc | 2026-12-19 | 24 | 3 | 6 | 5 | 3 | 7 |'));
  });
});

test('ISO date-only generatedAt, firstSeen and lastSeen values are accepted', async () => {
  const payload = makePayload();
  payload.generatedAt = '2026-12-20';
  payload.repos[0].firstSeen = '2026-12-01';
  payload.repos[0].lastSeen = '2026-12-19';
  payload.repos[1].lastSeen = '2026-12-02';
  await withEnv(fixedResponse(payload), async ({ root, fixture }) => {
    const result = await runCli({
      args: ['--url=' + fixture.url, '--root=' + root, '--date=2026-12-20'],
      env: { ACCESS_RETRY_BASE_MS: '10' },
    });
    assert.equal(result.code, 0, result.stderr);
    const readme = await readFile(path.join(root, README_REL), 'utf8');
    assert.ok(readme.includes('**Snapshot timestamp (UTC):** 2026-12-20 00:00:00 UTC'));
    assert.ok(readme.includes('| apachenc/apachenc | 42 | 5 | 10 | 12 | 3 | 12 | 2026-12-19 00:00 UTC |'));
    assert.ok(readme.includes('| apachenc/example-empty | 0 | 0 | 0 | 0 | 0 | 0 | 2026-12-02 00:00 UTC |'));
  });
});

test('a failed run leaves pre-existing latest.json, history and README untouched', async () => {
  let mode = { kind: 'payload', payload: makePayload() };
  const handler = (req, res) => {
    if (mode.kind === 'status') {
      fixedResponse({ error: 'boom' }, mode.status, 'Internal Server Error')(req, res);
    } else {
      fixedResponse(mode.payload)(req, res);
    }
  };

  await withEnv(handler, async ({ root, fixture }) => {
    const args = ['--url=' + fixture.url, '--root=' + root, '--date=2026-12-20'];
    const env = { ACCESS_RETRY_BASE_MS: '10' };
    let result = await runCli({ args, env });
    assert.equal(result.code, 0, result.stderr);

    const accessDir = path.join(root, ACCESS_DIR);
    const latestPath = path.join(root, LATEST_REL);
    const historyPath = path.join(root, HISTORY_REL, '2026-12-20.json');
    const readmePath = path.join(root, README_REL);
    const before = {
      tree: await readTree(accessDir),
      latestStat: await stat(latestPath),
      historyStat: await stat(historyPath),
      readmeStat: await stat(readmePath),
    };

    // Failure 1: invalid payload (HTTP 200).
    mode = { kind: 'payload', payload: { ...makePayload(), schema: 'wrong-schema' } };
    result = await runCli({ args, env });
    assert.notEqual(result.code, 0);
    assert.deepEqual(await readTree(accessDir), before.tree, 'invalid payload must not change existing files');
    assert.equal((await stat(latestPath)).mtimeMs, before.latestStat.mtimeMs, 'latest.json must not be rewritten');
    assert.equal((await stat(readmePath)).mtimeMs, before.readmeStat.mtimeMs, 'README.md must not be rewritten');

    // Failure 2: HTTP 500 (retries exhausted).
    mode = { kind: 'status', status: 500 };
    result = await runCli({ args, env });
    assert.notEqual(result.code, 0);
    assert.match(result.stderr, /HTTP 500/);
    assert.deepEqual(await readTree(accessDir), before.tree, 'HTTP 500 must not change existing files');
    assert.equal((await stat(latestPath)).mtimeMs, before.latestStat.mtimeMs, 'latest.json must not be rewritten after 500');
    assert.equal((await stat(historyPath)).mtimeMs, before.historyStat.mtimeMs, 'history must not be rewritten after 500');
    assert.equal((await stat(readmePath)).mtimeMs, before.readmeStat.mtimeMs, 'README.md must not be rewritten after 500');

    // Failure 3: malformed JSON.
    mode = { kind: 'payload', payload: '{"broken": ' };
    result = await runCli({ args, env });
    assert.notEqual(result.code, 0);
    assert.deepEqual(await readTree(accessDir), before.tree, 'malformed JSON must not change existing files');

    assert.deepEqual((await readdir(accessDir)).sort(), ['README.md', 'history', 'latest.json'], 'no temp files left behind');
    assert.deepEqual(await readdir(path.join(accessDir, 'history')), ['2026-12-20.json']);
  });
});

test('empty repos array produces empty-state README without tables', async () => {
  const payload = makePayload();
  payload.repos = [];
  await withEnv(fixedResponse(payload), async ({ root, fixture }) => {
    const result = await runCli({
      args: ['--url=' + fixture.url, '--root=' + root, '--date=2026-12-20'],
      env: { ACCESS_RETRY_BASE_MS: '10' },
    });
    assert.equal(result.code, 0, result.stderr);
    const rawLatest = await readFile(path.join(root, LATEST_REL), 'utf8');
    assert.deepEqual(JSON.parse(rawLatest), payload);
    const readme = await readFile(path.join(root, README_REL), 'utf8');
    assert.ok(readme.startsWith('# Access data\n'));
    assert.ok(readme.includes('No aggregated access data has been recorded yet.'));
    assert.ok(readme.includes('**Snapshot timestamp (UTC):** 2026-12-20 02:17:05 UTC'));
    assert.ok(readme.includes('**Snapshot date (UTC):** 2026-12-20'));
    assert.ok(readme.includes('[latest.json](latest.json)'));
    assert.ok(readme.includes('[history/2026-12-20.json](history/2026-12-20.json)'));
    assert.ok(readme.includes('https://no-claude.com/access'));
    assert.ok(readme.includes('https://no-claude.com/api/access/daily.json'));
    assert.ok(!readme.includes(RETIRED_HOST), 'empty-state README must not mention the retired domain ' + RETIRED_HOST);
    assert.ok(readme.includes('scripts/update-access-data.mjs'));
    assert.ok(!readme.includes('| Repo |'), 'empty state must not contain table headers');
    assert.ok(!readme.split('\n').some((line) => line.startsWith('|')), 'empty state must not contain table rows');
  });
});

test('repos without any days render a note instead of an empty daily table', async () => {
  const payload = makePayload();
  payload.repos = [payload.repos[1]];
  await withEnv(fixedResponse(payload), async ({ root, fixture }) => {
    const result = await runCli({
      args: ['--url=' + fixture.url, '--root=' + root, '--date=2026-12-20'],
      env: { ACCESS_RETRY_BASE_MS: '10' },
    });
    assert.equal(result.code, 0, result.stderr);
    const readme = await readFile(path.join(root, README_REL), 'utf8');
    assert.ok(readme.includes('| Repo | Total | Anthropic IP verified | Claude UA unverified | GitHub Camo | Other automated | Browser or other | Last seen UTC |'));
    assert.ok(readme.includes('| apachenc/example-empty | 0 | 0 | 0 | 0 | 0 | 0 | 2026-12-02 09:30 UTC |'));
    assert.ok(readme.includes('No daily breakdown has been recorded for these repositories yet.'));
    assert.ok(!readme.includes('| Repo | Date UTC |'));
  });
});

test('--date override, ACCESS_SNAPSHOT_DATE env and CLI precedence', async () => {
  const payload = makePayload();
  await withFixture(fixedResponse(payload), async (fixture) => {
    await withTempRoot(async (root) => {
      let result = await runCli({
        args: ['--url=' + fixture.url, '--root=' + root, '--date=2025-01-02'],
        env: { ACCESS_SNAPSHOT_DATE: '2024-02-29', ACCESS_RETRY_BASE_MS: '10' },
      });
      assert.equal(result.code, 0, result.stderr);
      assert.ok(await exists(path.join(root, HISTORY_REL, '2025-01-02.json')), '--date must write its history file');
      assert.equal(await exists(path.join(root, HISTORY_REL, '2024-02-29.json')), false, 'CLI --date must beat env');
      let readme = await readFile(path.join(root, README_REL), 'utf8');
      assert.ok(readme.includes('[history/2025-01-02.json](history/2025-01-02.json)'));
      assert.ok(readme.includes('**Snapshot date (UTC):** 2025-01-02'));
    });

    await withTempRoot(async (root) => {
      const result = await runCli({
        args: ['--url=' + fixture.url, '--root=' + root],
        env: { ACCESS_SNAPSHOT_DATE: '2024-02-29', ACCESS_RETRY_BASE_MS: '10' },
      });
      assert.equal(result.code, 0, result.stderr);
      assert.ok(await exists(path.join(root, HISTORY_REL, '2024-02-29.json')), 'env date must write its history file');
      const readme = await readFile(path.join(root, README_REL), 'utf8');
      assert.ok(readme.includes('[history/2024-02-29.json](history/2024-02-29.json)'));
      assert.ok(readme.includes('**Snapshot date (UTC):** 2024-02-29'));
    });
  });
});

test('ACCESS_DATA_URL and ACCESS_DATA_ROOT work, and CLI flags take precedence', async () => {
  const goodPayload = makePayload();
  const badPayload = { ...makePayload(), schema: 'wrong-schema' };
  await withFixture(fixedResponse(goodPayload), async (good) => {
    await withFixture(fixedResponse(badPayload), async (bad) => {
      await withTempRoot(async (base) => {
        const envRoot = path.join(base, 'env-root');
        let result = await runCli({
          args: [],
          env: {
            ACCESS_DATA_URL: good.url,
            ACCESS_DATA_ROOT: envRoot,
            ACCESS_SNAPSHOT_DATE: '2026-12-20',
            ACCESS_RETRY_BASE_MS: '10',
          },
        });
        assert.equal(result.code, 0, result.stderr);
        assert.ok(await exists(path.join(envRoot, LATEST_REL)), 'env root should receive output');
        const envReadme = await readFile(path.join(envRoot, README_REL), 'utf8');
        assert.ok(envReadme.includes('2026-12-20 02:17:05 UTC'));
        assert.equal(good.state.requests, 1);

        // CLI flags override env values; space-separated form is supported.
        const cliRoot = path.join(base, 'cli-root');
        result = await runCli({
          args: ['--url', good.url, '--root', cliRoot, '--date', '2026-12-21'],
          env: {
            ACCESS_DATA_URL: bad.url,
            ACCESS_DATA_ROOT: envRoot,
            ACCESS_SNAPSHOT_DATE: '1999-01-01',
            ACCESS_RETRY_BASE_MS: '10',
          },
        });
        assert.equal(result.code, 0, result.stderr);
        assert.ok(await exists(path.join(cliRoot, HISTORY_REL, '2026-12-21.json')), 'CLI root and date must win');
        assert.equal(await exists(path.join(envRoot, HISTORY_REL, '2026-12-21.json')), false);
        assert.equal(await exists(path.join(envRoot, HISTORY_REL, '1999-01-01.json')), false);
        assert.equal(bad.state.requests, 0, 'CLI --url must override ACCESS_DATA_URL');
        assert.equal(good.state.requests, 2);
      });
    });
  });
});

test('default root resolves from the script location, not the current cwd', async () => {
  const payload = makePayload();
  await withFixture(fixedResponse(payload), async (fixture) => {
    await withTempRoot(async (base) => {
      const projectDir = path.join(base, 'project');
      const scriptsDir = path.join(projectDir, 'scripts');
      const otherCwd = path.join(base, 'elsewhere');
      await mkdir(scriptsDir, { recursive: true });
      await mkdir(otherCwd, { recursive: true });
      const copiedScript = path.join(scriptsDir, 'update-access-data.mjs');
      await copyFile(CLI_PATH, copiedScript);

      const result = await runCli({
        scriptPath: copiedScript,
        args: [],
        cwd: otherCwd,
        env: { ACCESS_DATA_URL: fixture.url, ACCESS_SNAPSHOT_DATE: '2026-03-04', ACCESS_RETRY_BASE_MS: '10' },
      });
      assert.equal(result.code, 0, result.stderr);
      assert.ok(await exists(path.join(projectDir, LATEST_REL)), 'output should go under the parent of the script directory');
      assert.ok(await exists(path.join(projectDir, HISTORY_REL, '2026-03-04.json')));
      assert.ok(await exists(path.join(projectDir, README_REL)));
      assert.equal(await exists(path.join(otherCwd, 'data')), false, 'must not write relative to the cwd');
    });
  });
});

test('unknown flags and invalid configuration fail clearly before fetching or writing', async () => {
  await withFixture(fixedResponse(makePayload()), async (fixture) => {
    const cases = [
      { name: 'unknown flag', args: ['--bogus'], pattern: /Unknown option: --bogus/ },
      { name: 'unknown short flag', args: ['-x'], pattern: /Unknown option: -x/ },
      { name: 'positional argument', args: ['extra'], pattern: /Unexpected positional argument/ },
      { name: 'invalid calendar date', args: ['--date=2026-02-30'], pattern: /Invalid snapshot date/ },
      { name: 'non-leap Feb 29', args: ['--date=2025-02-29'], pattern: /Invalid snapshot date/ },
      { name: 'bad date format', args: ['--date=2026-2-3'], pattern: /Invalid snapshot date/ },
      { name: 'garbage date', args: ['--date', 'not-a-date'], pattern: /Invalid snapshot date/ },
      { name: 'missing date value', args: ['--date'], pattern: /requires a value/ },
      { name: 'missing url value', args: ['--url'], pattern: /requires a value/ },
      { name: 'empty root value', args: ['--root='], pattern: /must not be empty/ },
      { name: 'empty date value', args: ['--date='], pattern: /must not be empty/ },
      { name: 'unsupported url protocol', args: ['--url=ftp://example.test/x'], pattern: /Unsupported URL protocol/ },
      { name: 'malformed url', args: ['--url=not a url'], pattern: /Invalid URL/ },
    ];

    for (const testCase of cases) {
      await withTempRoot(async (root) => {
        const result = await runCli({
          args: testCase.args,
          env: { ACCESS_DATA_URL: fixture.url, ACCESS_DATA_ROOT: root, ACCESS_RETRY_BASE_MS: '10' },
        });
        assert.equal(result.timedOut, false, testCase.name + ': CLI timed out');
        assert.notEqual(result.code, 0, testCase.name + ': expected non-zero exit');
        assert.match(result.stderr, testCase.pattern, testCase.name + ': unexpected stderr=' + result.stderr);
        await assertNoOutput(root, testCase.name);
      });
    }

    // Invalid ACCESS_SNAPSHOT_DATE from the environment.
    await withTempRoot(async (root) => {
      const result = await runCli({
        args: [],
        env: {
          ACCESS_DATA_URL: fixture.url,
          ACCESS_DATA_ROOT: root,
          ACCESS_SNAPSHOT_DATE: '2026-02-30',
          ACCESS_RETRY_BASE_MS: '10',
        },
      });
      assert.notEqual(result.code, 0);
      assert.match(result.stderr, /Invalid snapshot date/);
      await assertNoOutput(root, 'invalid env date');
    });

    // Invalid retry base knob.
    await withTempRoot(async (root) => {
      const result = await runCli({
        args: [],
        env: {
          ACCESS_DATA_URL: fixture.url,
          ACCESS_DATA_ROOT: root,
          ACCESS_SNAPSHOT_DATE: '2026-12-20',
          ACCESS_RETRY_BASE_MS: 'abc',
        },
      });
      assert.notEqual(result.code, 0);
      assert.match(result.stderr, /Invalid ACCESS_RETRY_BASE_MS/);
      await assertNoOutput(root, 'invalid retry base');
    });

    assert.equal(fixture.state.requests, 0, 'configuration errors must not perform any request');
  });
});

test('daily breakdown is capped at 200 rows with a note pointing to latest.json', async () => {
  const payload = makePayload();
  payload.repos = [];
  for (let repoIndex = 0; repoIndex < 3; repoIndex += 1) {
    const days = [];
    for (let dayIndex = 0; dayIndex < 100; dayIndex += 1) {
      const date = new Date(Date.UTC(2026, 0, 1 + dayIndex)).toISOString().slice(0, 10);
      days.push({
        date,
        total: dayIndex + 1,
        'anthropic-verified': 0,
        'claude-ua-unverified': 0,
        'github-camo': 0,
        'other-automated': 0,
        'browser-or-other': dayIndex + 1,
        endpoints: { page: dayIndex, verify: 1, pixel: 0 },
      });
    }
    payload.repos.push({
      repo: 'apachenc/repo-' + repoIndex,
      firstSeen: '2026-01-01T00:00:00.000Z',
      lastSeen: '2026-04-10T00:00:00.000Z',
      totals: {
        total: 5050,
        'anthropic-verified': 0,
        'claude-ua-unverified': 0,
        'github-camo': 0,
        'other-automated': 0,
        'browser-or-other': 5050,
        endpoints: { page: 4950, verify: 100, pixel: 0 },
      },
      days,
    });
  }

  await withEnv(fixedResponse(payload), async ({ root, fixture }) => {
    const result = await runCli({
      args: ['--url=' + fixture.url, '--root=' + root, '--date=2026-12-20'],
      env: { ACCESS_RETRY_BASE_MS: '10' },
    });
    assert.equal(result.code, 0, result.stderr);
    const readme = await readFile(path.join(root, README_REL), 'utf8');
    const rawLatest = await readFile(path.join(root, LATEST_REL), 'utf8');

    assert.equal(JSON.parse(rawLatest).repos.reduce((sum, repo) => sum + repo.days.length, 0), 300, 'latest.json keeps all days');
    assert.equal(payload.repos.length, 3);
    for (const repo of payload.repos) {
      assert.equal(repo.days.length, 100);
      assert.ok(readme.includes('| ' + repo.repo + ' | 5050 |'), 'totals table still lists every repo');
    }

    const dailySection = readme.slice(readme.indexOf('## Daily breakdown'));
    const dataRows = dailySection.split('\n').filter((line) => /^\| apachenc\/repo-\d+ \|/.test(line));
    assert.equal(dataRows.length, 198, '3 repos x 66 rows = 198 rows');
    assert.equal(dataRows[0], '| apachenc/repo-0 | 2026-01-01 | 1 | 0 | 0 | 0 | 0 | 1 |');
    assert.equal(dataRows[65], '| apachenc/repo-0 | 2026-03-07 | 66 | 0 | 0 | 0 | 0 | 66 |');
    assert.equal(dataRows[66], '| apachenc/repo-1 | 2026-01-01 | 1 | 0 | 0 | 0 | 0 | 1 |');
    assert.ok(dailySection.includes('_Showing 198 of 300 daily rows (up to 66 per repository, first days in API order). The complete breakdown is available in [latest.json](latest.json)._'));
    assert.ok(!dailySection.includes('| apachenc/repo-0 | 2026-03-08 |'), '67th day of repo-0 should be omitted');
  });
});

// ---------------------------------------------------------------------------
// Runner
// ---------------------------------------------------------------------------

let passed = 0;
const failures = [];

console.log('Running update-access-data tests...');
for (const entry of tests) {
  const startedAt = Date.now();
  try {
    await entry.fn();
    passed += 1;
    console.log('PASS  ' + entry.name + ' (' + (Date.now() - startedAt) + ' ms)');
  } catch (error) {
    failures.push({ name: entry.name, error });
    console.log('FAIL  ' + entry.name + ' (' + (Date.now() - startedAt) + ' ms)');
    const detail = error instanceof Error ? error.stack || error.message : String(error);
    console.error(detail.split('\n').map((line) => '      ' + line).join('\n'));
  }
}

console.log('');
console.log(passed + ' passed, ' + failures.length + ' failed, ' + tests.length + ' total.');
if (failures.length > 0) {
  console.log('Failed: ' + failures.map((failure) => failure.name).join(', '));
  process.exitCode = 1;
}
