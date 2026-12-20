#!/usr/bin/env node
/**
 * update-access-data.mjs
 *
 * Downloads the ApacheNC aggregated access telemetry snapshot, validates it
 * strictly in memory, and only then writes the published static files under
 * <root>/data/access/:
 *
 *   data/access/latest.json             latest validated payload (pretty JSON)
 *   data/access/history/YYYY-MM-DD.json same payload for the snapshot date
 *   data/access/README.md               generated human-readable summary
 *
 * Requirements: Node.js 24+, ESM, zero npm dependencies.
 *
 * Usage (from the repository root, or any other working directory):
 *   node scripts/update-access-data.mjs [options]
 *
 * Options:
 *   --url=<url> | --url <url>
 *       Source URL. Default: https://apachenc.try.works/api/access/daily.json
 *   --root=<dir> | --root <dir>
 *       Repository root to write under. Default: the parent directory of this
 *       script (resolved from import.meta.url, not from the current cwd).
 *       Relative paths are resolved against the current working directory.
 *   --date=YYYY-MM-DD | --date YYYY-MM-DD
 *       Snapshot date used for history/<date>.json and the README. Must be a
 *       real calendar date. Default: the current UTC date.
 *   -h, --help
 *       Print usage and exit 0.
 *
 * Environment variables (CLI flags take precedence over environment variables,
 * which take precedence over defaults; empty environment variables are
 * treated as unset):
 *   ACCESS_DATA_URL          Same as --url
 *   ACCESS_DATA_ROOT         Same as --root
 *   ACCESS_SNAPSHOT_DATE     Same as --date
 *   ACCESS_RETRY_BASE_MS     Local/test knob for retry backoff; default 500.
 *                            Delays are base, 2*base, 4*base (500, 1000, 2000 ms
 *                            by default). Accepts an integer from 0 to 10000.
 *                            Production behavior is unchanged when unset.
 *
 * Unknown flags, positional arguments, missing/empty option values and invalid
 * dates fail with a non-zero exit code before any network request or write.
 *
 * Fetch / retry policy:
 *   - GET with a 10 s timeout per attempt (AbortSignal.timeout) and up to
 *     3 retries (4 attempts total). Worst case is roughly 43.5 s including the
 *     default backoff of 500 + 1000 + 2000 ms, well under a minute.
 *   - Retries network errors, timeouts, HTTP 429 and HTTP 5xx responses.
 *   - Does not retry other HTTP statuses (anything other than 200 is an
 *     error) and does not retry malformed JSON or invalid payloads.
 *   - Logs only concise status lines. No tokens, credentials, headers or
 *     response bodies are logged. No credentials are sent.
 *
 * Validation (all completed before any directory or file is created):
 *   - Top level is a JSON object with schema === "apachenc-access-v1",
 *     generatedAt as a valid ISO 8601 date (YYYY-MM-DD) or date-time with an
 *     explicit Z or +/-HH:MM offset, timezone === "UTC" (required), note as
 *     a string (required), classifications as an array of strings containing
 *     all five known ids (order-independent; extras are tolerated), and
 *     repos as an array.
 *   - Each repo has repo matching /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/,
 *     firstSeen/lastSeen as valid ISO 8601 dates or date-times with an
 *     explicit Z or +/-HH:MM offset, totals as an object, and days as an
 *     array.
 *   - totals and each day require total, the five classification counts and
 *     endpoints.{page,verify,pixel}. Counts must be non-negative safe
 *     integers: JSON numbers that are integer, finite and >= 0, or numeric
 *     strings matching /^\d+$/ that coerce to a safe integer. Negative
 *     numbers, fractions, garbage strings, NaN/Infinity-like values and
 *     missing fields are rejected. (JSON cannot encode NaN/Infinity, so such
 *     bodies fail earlier as malformed JSON.)
 *   - Each day.date matches /^\d{4}-\d{2}-\d{2}$/ and is a real calendar
 *     date.
 *   - Unknown extra fields are tolerated and preserved in the written JSON.
 *     The payload is written as delivered: key order, repo order and day
 *     order are preserved and numeric strings are not rewritten.
 *   - Any validation error prints a clear message to stderr and exits
 *     non-zero without creating or modifying any file.
 *
 * Writing:
 *   - All output content (including README.md) is built in memory first.
 *   - Each file is written to a temp file in its target directory and then
 *     renamed into place, so existing files are never truncated or partially
 *     written. Same-date re-runs overwrite history/<date>.json atomically.
 *
 * README.md:
 *   - Deterministic output; all dates are formatted manually in UTC.
 *   - Totals table lists every repo in API order.
 *   - Daily breakdown lists all days for all repos in API order when there
 *     are at most 200 daily rows. Above that, each repo contributes at most
 *     floor(200 / repositoriesWithDays) of its first days in API order (at
 *     least 1, and at most 200 rows overall), with a note pointing to
 *     latest.json for the complete breakdown.
 *
 * Exit code: 0 on success, 1 on any failure.
 */

import { randomUUID } from 'node:crypto';
import { mkdir, rename, unlink, writeFile } from 'node:fs/promises';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const SCHEMA_ID = 'apachenc-access-v1';
const DEFAULT_URL = 'https://apachenc.try.works/api/access/daily.json';
const PUBLIC_PAGE_URL = 'https://apachenc.try.works/access';
const API_URL = 'https://apachenc.try.works/api/access/daily.json';
const SITE_URL = 'https://apachenc.try.works';
const CLASSIFICATIONS = Object.freeze([
  'anthropic-verified',
  'claude-ua-unverified',
  'github-camo',
  'other-automated',
  'browser-or-other',
]);
const COUNT_KEYS = Object.freeze(['total', ...CLASSIFICATIONS]);
const ENDPOINT_KEYS = Object.freeze(['page', 'verify', 'pixel']);
const REPO_SLUG_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const DAY_DATE_RE = /^(\d{4})-(\d{2})-(\d{2})$/;
// ISO 8601 date-time with seconds and an explicit UTC designator or offset.
const ISO_TIMESTAMP_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(Z|([+-])(\d{2}):(\d{2}))$/;

const MAX_ATTEMPTS = 4; // initial request + up to 3 retries
const FETCH_TIMEOUT_MS = 10_000;
const DEFAULT_RETRY_BASE_MS = 500;
const MAX_RETRY_BASE_MS = 10_000;
const MAX_DAILY_ROWS = 200;
const MAX_VALIDATION_ERRORS = 25;

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_ROOT = path.resolve(SCRIPT_DIR, '..');

const USAGE = [
  'Usage: node scripts/update-access-data.mjs [options]',
  '',
  'Options:',
  '  --url=<url> | --url <url>       Source URL (default: ' + DEFAULT_URL + ')',
  '  --root=<dir> | --root <dir>     Repository root (default: parent of this script)',
  '  --date=YYYY-MM-DD | --date YYYY-MM-DD',
  '                                  Snapshot date (default: current UTC date)',
  '  -h, --help                      Show this usage',
  '',
  'Environment: ACCESS_DATA_URL, ACCESS_DATA_ROOT, ACCESS_SNAPSHOT_DATE, ACCESS_RETRY_BASE_MS',
  'CLI flags take precedence over environment variables, which take precedence over defaults.',
].join('\n');

class CliError extends Error {}
class PayloadError extends Error {}

// ---------------------------------------------------------------------------
// CLI / environment parsing
// ---------------------------------------------------------------------------

function nonEmpty(value) {
  return typeof value === 'string' && value !== '' ? value : undefined;
}

function parseArgs(argv) {
  const options = {};
  const flagToKey = new Map([
    ['--url', 'url'],
    ['--root', 'root'],
    ['--date', 'date'],
  ]);

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--help' || arg === '-h') {
      options.help = true;
      continue;
    }
    if (!arg.startsWith('-')) {
      throw new CliError(`Unexpected positional argument: ${arg}`);
    }

    const eq = arg.indexOf('=');
    const name = eq === -1 ? arg : arg.slice(0, eq);
    let value = eq === -1 ? undefined : arg.slice(eq + 1);
    const key = flagToKey.get(name);
    if (key === undefined) {
      throw new CliError(`Unknown option: ${name}`);
    }
    if (value === undefined) {
      const next = argv[index + 1];
      if (next === undefined || next.startsWith('--')) {
        throw new CliError(`Option ${name} requires a value`);
      }
      value = next;
      index += 1;
    }
    if (value === '') {
      throw new CliError(`Option ${name} must not be empty`);
    }
    options[key] = value;
  }
  return options;
}

function parseUrl(rawUrl) {
  let url;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new CliError(`Invalid URL: ${rawUrl}`);
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new CliError(`Unsupported URL protocol "${url.protocol}": only http: and https: are supported`);
  }
  return url;
}

/** Log-safe URL: origin + path only, so credentials and query strings never appear in logs. */
function formatUrlForLog(url) {
  return `${url.origin}${url.pathname}`;
}

function parseRetryBaseMs(raw) {
  if (raw === undefined || raw === '') {
    return DEFAULT_RETRY_BASE_MS;
  }
  if (!/^\d+$/.test(raw)) {
    throw new CliError(`Invalid ACCESS_RETRY_BASE_MS "${raw}": expected an integer between 0 and ${MAX_RETRY_BASE_MS}`);
  }
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value > MAX_RETRY_BASE_MS) {
    throw new CliError(`Invalid ACCESS_RETRY_BASE_MS "${raw}": expected an integer between 0 and ${MAX_RETRY_BASE_MS}`);
  }
  return value;
}

// ---------------------------------------------------------------------------
// Calendar helpers (manual UTC formatting, no locale dependence)
// ---------------------------------------------------------------------------

function isLeapYear(year) {
  return year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
}

function daysInMonth(year, month) {
  switch (month) {
    case 2:
      return isLeapYear(year) ? 29 : 28;
    case 4:
    case 6:
    case 9:
    case 11:
      return 30;
    default:
      return 31;
  }
}

function isValidCalendarDate(year, month, day) {
  if (!Number.isInteger(year) || !Number.isInteger(month) || !Number.isInteger(day)) return false;
  if (month < 1 || month > 12) return false;
  if (day < 1 || day > daysInMonth(year, month)) return false;
  return true;
}

function isValidSnapshotDate(value) {
  if (typeof value !== 'string') return false;
  const match = DAY_DATE_RE.exec(value);
  if (!match) return false;
  return isValidCalendarDate(Number(match[1]), Number(match[2]), Number(match[3]));
}

/**
 * Accepts an ISO 8601 calendar date (YYYY-MM-DD) or a date-time with seconds
 * and an explicit UTC designator / offset. Offset-less or free-form dates are
 * rejected so interpretation never depends on the host timezone or locale.
 */
function isValidIsoDateOrDateTime(value) {
  if (typeof value !== 'string') return false;
  if (DAY_DATE_RE.test(value)) return isValidSnapshotDate(value);
  const match = ISO_TIMESTAMP_RE.exec(value);
  if (!match) return false;
  const [, year, month, day, hour, minute, second, zone, , offsetHour, offsetMinute] = match;
  if (!isValidCalendarDate(Number(year), Number(month), Number(day))) return false;
  if (Number(hour) > 23 || Number(minute) > 59 || Number(second) > 59) return false;
  if (zone !== 'Z' && (Number(offsetHour) > 23 || Number(offsetMinute) > 59)) return false;
  return Number.isFinite(Date.parse(value));
}

const pad2 = (value) => String(value).padStart(2, '0');
const pad4 = (value) => String(value).padStart(4, '0');

function formatUtcDate(date) {
  return `${pad4(date.getUTCFullYear())}-${pad2(date.getUTCMonth() + 1)}-${pad2(date.getUTCDate())}`;
}

function formatUtcDateTime(date) {
  return `${formatUtcDate(date)} ${pad2(date.getUTCHours())}:${pad2(date.getUTCMinutes())}:${pad2(date.getUTCSeconds())} UTC`;
}

function formatUtcMinute(date) {
  return `${formatUtcDate(date)} ${pad2(date.getUTCHours())}:${pad2(date.getUTCMinutes())} UTC`;
}

function currentUtcDate() {
  return formatUtcDate(new Date());
}

// ---------------------------------------------------------------------------
// Fetching with bounded retries
// ---------------------------------------------------------------------------

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function isRetryableStatus(status) {
  return status === 429 || (status >= 500 && status <= 599);
}

function describeFetchError(error) {
  if (error && (error.name === 'TimeoutError' || error.name === 'AbortError')) {
    return `request timed out after ${FETCH_TIMEOUT_MS} ms`;
  }
  const code = error?.cause?.code ?? error?.code;
  if (typeof code === 'string' && code !== '') return `network error (${code})`;
  if (error instanceof Error && error.message) return error.message;
  return 'network error';
}

async function discardBody(response) {
  try {
    await response.body?.cancel();
  } catch {
    // The body may already be closed or empty; nothing else to clean up.
  }
}

/**
 * Fetches the payload body as text. Retries network errors, timeouts, 429 and
 * 5xx. Any other non-200 status fails immediately. Malformed JSON is handled
 * by the caller after this function returns, so it is never retried.
 */
async function fetchWithRetry(url, retryBaseMs) {
  const displayUrl = formatUrlForLog(url);
  let lastFailure = 'unknown error';

  for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt += 1) {
    console.log(`Fetching ${displayUrl} (attempt ${attempt}/${MAX_ATTEMPTS})`);

    const scheduleRetry = async () => {
      if (attempt >= MAX_ATTEMPTS) return false;
      const delay = retryBaseMs * 2 ** (attempt - 1);
      console.log(`Attempt ${attempt}/${MAX_ATTEMPTS} failed: ${lastFailure}; retrying in ${delay} ms`);
      await sleep(delay);
      return true;
    };

    let response;
    try {
      response = await fetch(url, {
        method: 'GET',
        redirect: 'follow',
        headers: {
          accept: 'application/json',
          'user-agent': 'apachenc-access-snapshot/1.0 (+https://apachenc.try.works)',
        },
        signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      });
    } catch (error) {
      lastFailure = describeFetchError(error);
      if (await scheduleRetry()) continue;
      break;
    }

    if (response.status !== 200) {
      const statusText = String(response.statusText ?? '').replace(/[\s\p{Cc}]+/gu, ' ').trim().slice(0, 80);
      lastFailure = statusText ? `HTTP ${response.status} ${statusText}` : `HTTP ${response.status}`;
      await discardBody(response);
      if (!isRetryableStatus(response.status)) {
        throw new Error(`Request failed with ${lastFailure}`);
      }
      if (await scheduleRetry()) continue;
      break;
    }

    try {
      return await response.text();
    } catch (error) {
      lastFailure = describeFetchError(error);
      if (await scheduleRetry()) continue;
      break;
    }
  }

  throw new Error(`Failed to fetch access data after ${MAX_ATTEMPTS} attempts (${lastFailure})`);
}

// ---------------------------------------------------------------------------
// Payload validation (pure, in-memory)
// ---------------------------------------------------------------------------

const hasOwn = (object, key) => Object.prototype.hasOwnProperty.call(object, key);
const isPlainObject = (value) => typeof value === 'object' && value !== null && !Array.isArray(value);

function describeValue(value) {
  if (typeof value === 'string') {
    const preview = value.length > 40 ? `${value.slice(0, 37)}...` : value;
    return `string ${JSON.stringify(preview)}`;
  }
  if (typeof value === 'number') return `number ${value}`;
  if (value === null) return 'null';
  if (Array.isArray(value)) return 'array';
  if (typeof value === 'object') return 'object';
  return typeof value;
}

/**
 * Returns a non-negative safe integer for a valid count, otherwise null.
 * Accepts JSON numbers that are safe integers >= 0 and strings matching
 * /^\d+$/ that coerce to a safe integer. Does not parse garbage or floats.
 */
function parseCount(value) {
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value) || value < 0) return null;
    return value === 0 ? 0 : value; // normalize -0
  }
  if (typeof value === 'string' && /^\d+$/.test(value)) {
    const parsed = Number(value);
    if (Number.isSafeInteger(parsed) && parsed >= 0) return parsed === 0 ? 0 : parsed;
  }
  return null;
}

function recordError(errors, message) {
  if (errors.length < MAX_VALIDATION_ERRORS) errors.push(message);
}

function validateCountGroup(object, objectPath, errors) {
  for (const key of COUNT_KEYS) {
    if (errors.length >= MAX_VALIDATION_ERRORS) return;
    const fieldPath = `${objectPath}.${key}`;
    if (!hasOwn(object, key)) {
      recordError(errors, `${fieldPath} is required`);
      continue;
    }
    if (parseCount(object[key]) === null) {
      recordError(
        errors,
        `${fieldPath} must be a non-negative safe integer (got ${describeValue(object[key])})`,
      );
    }
  }

  const endpointsPath = `${objectPath}.endpoints`;
  if (!hasOwn(object, 'endpoints')) {
    recordError(errors, `${endpointsPath} is required`);
    return;
  }
  if (!isPlainObject(object.endpoints)) {
    recordError(errors, `${endpointsPath} must be an object (got ${describeValue(object.endpoints)})`);
    return;
  }
  for (const key of ENDPOINT_KEYS) {
    if (errors.length >= MAX_VALIDATION_ERRORS) return;
    const fieldPath = `${endpointsPath}.${key}`;
    if (!hasOwn(object.endpoints, key)) {
      recordError(errors, `${fieldPath} is required`);
      continue;
    }
    if (parseCount(object.endpoints[key]) === null) {
      recordError(
        errors,
        `${fieldPath} must be a non-negative safe integer (got ${describeValue(object.endpoints[key])})`,
      );
    }
  }
}

/** Validates a parsed JSON value. Returns an array of error messages (empty when valid). */
function validatePayload(payload) {
  const errors = [];

  if (!isPlainObject(payload)) {
    return [`Response JSON must be an object (got ${describeValue(payload)})`];
  }

  if (payload.schema !== SCHEMA_ID) {
    recordError(errors, `schema must be exactly "${SCHEMA_ID}" (got ${describeValue(payload.schema)})`);
  }
  if (!hasOwn(payload, 'generatedAt')) {
    recordError(errors, 'generatedAt is required');
  } else if (!isValidIsoDateOrDateTime(payload.generatedAt)) {
    recordError(
      errors,
      `generatedAt must be a valid ISO 8601 date or date-time string with a UTC offset (got ${describeValue(payload.generatedAt)})`,
    );
  }
  if (payload.timezone !== 'UTC') {
    recordError(errors, `timezone must be "UTC" (got ${describeValue(payload.timezone)})`);
  }
  if (typeof payload.note !== 'string') {
    recordError(errors, `note must be a string (got ${describeValue(payload.note)})`);
  }

  if (!Array.isArray(payload.classifications)) {
    recordError(errors, `classifications must be an array of strings (got ${describeValue(payload.classifications)})`);
  } else {
    const entries = payload.classifications;
    if (!entries.every((entry) => typeof entry === 'string')) {
      recordError(errors, 'classifications must contain only strings');
    } else {
      const missing = CLASSIFICATIONS.filter((id) => !entries.includes(id));
      if (missing.length > 0) {
        recordError(errors, `classifications is missing required ids: ${missing.join(', ')}`);
      }
    }
  }

  if (!Array.isArray(payload.repos)) {
    recordError(errors, `repos must be an array (got ${describeValue(payload.repos)})`);
    return errors;
  }

  for (let repoIndex = 0; repoIndex < payload.repos.length; repoIndex += 1) {
    if (errors.length >= MAX_VALIDATION_ERRORS) break;
    const repo = payload.repos[repoIndex];
    const repoPath = `repos[${repoIndex}]`;
    if (!isPlainObject(repo)) {
      recordError(errors, `${repoPath} must be an object (got ${describeValue(repo)})`);
      continue;
    }

    if (typeof repo.repo !== 'string' || !REPO_SLUG_RE.test(repo.repo)) {
      recordError(errors, `${repoPath}.repo must be a safe "owner/name" slug matching /^[A-Za-z0-9_.-]+\\/[A-Za-z0-9_.-]+$/ (got ${describeValue(repo.repo)})`);
    }
    for (const key of ['firstSeen', 'lastSeen']) {
      if (!hasOwn(repo, key)) {
        recordError(errors, `${repoPath}.${key} is required`);
      } else if (!isValidIsoDateOrDateTime(repo[key])) {
        recordError(
          errors,
          `${repoPath}.${key} must be a valid ISO 8601 date or date-time string with a UTC offset (got ${describeValue(repo[key])})`,
        );
      }
    }

    if (!hasOwn(repo, 'totals')) {
      recordError(errors, `${repoPath}.totals is required`);
    } else if (!isPlainObject(repo.totals)) {
      recordError(errors, `${repoPath}.totals must be an object (got ${describeValue(repo.totals)})`);
    } else {
      validateCountGroup(repo.totals, `${repoPath}.totals`, errors);
    }

    if (!Array.isArray(repo.days)) {
      recordError(errors, `${repoPath}.days must be an array (got ${describeValue(repo.days)})`);
      continue;
    }
    for (let dayIndex = 0; dayIndex < repo.days.length; dayIndex += 1) {
      if (errors.length >= MAX_VALIDATION_ERRORS) break;
      const day = repo.days[dayIndex];
      const dayPath = `${repoPath}.days[${dayIndex}]`;
      if (!isPlainObject(day)) {
        recordError(errors, `${dayPath} must be an object (got ${describeValue(day)})`);
        continue;
      }
      if (typeof day.date !== 'string' || !isValidSnapshotDate(day.date)) {
        recordError(
          errors,
          `${dayPath}.date must be a real calendar date in YYYY-MM-DD form (got ${describeValue(day.date)})`,
        );
      }
      validateCountGroup(day, dayPath, errors);
    }
  }

  return errors;
}

function parseAndValidatePayload(body) {
  let payload;
  try {
    payload = JSON.parse(body);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new PayloadError(`Response body is not valid JSON: ${detail}`);
  }
  const errors = validatePayload(payload);
  if (errors.length > 0) {
    const suffix = errors.length >= MAX_VALIDATION_ERRORS ? ` (showing first ${MAX_VALIDATION_ERRORS} errors)` : '';
    const detail = errors.map((message) => `  - ${message}`).join('\n');
    throw new PayloadError(`Invalid access data payload${suffix}:\n${detail}`);
  }
  return payload;
}

// ---------------------------------------------------------------------------
// README generation (deterministic, UTC only)
// ---------------------------------------------------------------------------

/** Escapes a value for safe use inside a markdown table cell. */
function escapeMarkdownCell(value) {
  return String(value)
    .replace(/\\/g, '\\\\')
    .replace(/`/g, '\\`')
    .replace(/\|/g, '\\|')
    .replace(/[\r\n]+/g, ' ');
}

/** Returns the numeric value of a validated count (JSON number or numeric string). */
function countValue(value) {
  return typeof value === 'number' ? value : Number(value);
}

function totalsRow(repo) {
  const totals = repo.totals;
  const cells = [
    escapeMarkdownCell(repo.repo),
    countValue(totals.total),
    countValue(totals[CLASSIFICATIONS[0]]),
    countValue(totals[CLASSIFICATIONS[1]]),
    countValue(totals[CLASSIFICATIONS[2]]),
    countValue(totals[CLASSIFICATIONS[3]]),
    countValue(totals[CLASSIFICATIONS[4]]),
    formatUtcMinute(new Date(Date.parse(repo.lastSeen))),
  ];
  return `| ${cells.join(' | ')} |`;
}

function dailyRow(repoName, day) {
  const cells = [
    escapeMarkdownCell(repoName),
    escapeMarkdownCell(day.date),
    countValue(day.total),
    countValue(day[CLASSIFICATIONS[0]]),
    countValue(day[CLASSIFICATIONS[1]]),
    countValue(day[CLASSIFICATIONS[2]]),
    countValue(day[CLASSIFICATIONS[3]]),
    countValue(day[CLASSIFICATIONS[4]]),
  ];
  return `| ${cells.join(' | ')} |`;
}

/**
 * Chooses which daily rows to show. Every day is shown when the total number
 * of daily rows is at most MAX_DAILY_ROWS. Otherwise each repo contributes up
 * to floor(MAX_DAILY_ROWS / repositoriesWithDays) of its first days in API
 * order (at least one), and the overall row count stays within MAX_DAILY_ROWS.
 */
function selectDailyRows(repos) {
  const totalRows = repos.reduce((sum, repo) => sum + repo.days.length, 0);
  const truncated = totalRows > MAX_DAILY_ROWS;
  const rows = [];
  let perRepoLimit = null;

  if (truncated) {
    const reposWithDays = repos.filter((repo) => repo.days.length > 0).length;
    perRepoLimit = Math.max(1, Math.floor(MAX_DAILY_ROWS / reposWithDays));
  }

  for (const repo of repos) {
    const take = truncated ? Math.min(repo.days.length, perRepoLimit) : repo.days.length;
    for (let index = 0; index < take && rows.length < MAX_DAILY_ROWS; index += 1) {
      rows.push({ repo: repo.repo, day: repo.days[index] });
    }
    if (rows.length >= MAX_DAILY_ROWS) break;
  }

  return { rows, totalRows, truncated, perRepoLimit };
}

function generateReadme(payload, snapshotDate) {
  const generatedDate = new Date(Date.parse(payload.generatedAt));
  const lines = [];

  lines.push('# Access data', '');
  lines.push(
    `This directory holds a daily snapshot of aggregated request telemetry from [${SITE_URL}](${SITE_URL}). The same data is available on the public [access page](${PUBLIC_PAGE_URL}) and from the JSON API at [${API_URL}](${API_URL}).`,
    '',
  );
  lines.push(
    'No IP addresses or user agents are published in this snapshot. Verified Anthropic source-IP counts are reported separately from unverified Claude user-agent counts: an "Anthropic IP verified" request comes from a source IP address confirmed to belong to Anthropic, while a "Claude UA unverified" request only presents a Claude user agent and has not been verified. These numbers are aggregate request telemetry only; they are not proof of training use or of reading/copying the license.',
    '',
  );

  lines.push('## Snapshot', '');
  lines.push(`- **Snapshot timestamp (UTC):** ${formatUtcDateTime(generatedDate)} (\`${payload.generatedAt}\`)`);
  lines.push(`- **Snapshot date (UTC):** ${snapshotDate}`);
  lines.push(
    `- **Snapshot files:** [latest.json](latest.json) · [history/${snapshotDate}.json](history/${snapshotDate}.json)`,
  );
  lines.push(`- **Public page:** [${PUBLIC_PAGE_URL}](${PUBLIC_PAGE_URL})`);
  lines.push(`- **JSON API:** [${API_URL}](${API_URL})`, '');

  const repos = payload.repos;
  if (repos.length === 0) {
    lines.push('No aggregated access data has been recorded yet.', '');
  } else {
    lines.push('## Totals by repository', '');
    lines.push(
      '| Repo | Total | Anthropic IP verified | Claude UA unverified | GitHub Camo | Other automated | Browser or other | Last seen UTC |',
    );
    lines.push('| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |');
    for (const repo of repos) {
      lines.push(totalsRow(repo));
    }
    lines.push('');

    lines.push('## Daily breakdown', '');
    const { rows, totalRows, truncated, perRepoLimit } = selectDailyRows(repos);
    if (totalRows === 0) {
      lines.push('No daily breakdown has been recorded for these repositories yet.', '');
    } else {
      lines.push(
        '| Repo | Date UTC | Total | Anthropic IP verified | Claude UA unverified | GitHub Camo | Other automated | Browser or other |',
      );
      lines.push('| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |');
      for (const { repo, day } of rows) {
        lines.push(dailyRow(repo, day));
      }
      lines.push('');
      if (truncated) {
        lines.push(
          `_Showing ${rows.length} of ${totalRows} daily rows (up to ${perRepoLimit} per repository, first days in API order). The complete breakdown is available in [latest.json](latest.json)._`,
          '',
        );
      }
    }
  }

  lines.push('---', '');
  lines.push(
    'This file is generated by `scripts/update-access-data.mjs` and refreshed by the GitHub Actions workflow daily at 00:17 UTC. Manual edits will be overwritten. Workflow definition: `.github/workflows/update-access-data.yml`.',
    '',
  );
  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// Atomic output writing
// ---------------------------------------------------------------------------

/**
 * Stages every file as a temp file in its target directory, then renames each
 * into place. Nothing is created until this function is called, which happens
 * only after the payload has been fetched and fully validated.
 */
async function writeOutputs(root, snapshotDate, payload) {
  const accessDir = path.join(root, 'data', 'access');
  const historyDir = path.join(accessDir, 'history');
  const outputs = [
    { targetPath: path.join(historyDir, `${snapshotDate}.json`), label: `data/access/history/${snapshotDate}.json` },
    { targetPath: path.join(accessDir, 'latest.json'), label: 'data/access/latest.json' },
    { targetPath: path.join(accessDir, 'README.md'), label: 'data/access/README.md' },
  ];

  // Build all content in memory before touching the filesystem.
  const payloadJson = `${JSON.stringify(payload, null, 2)}\n`;
  const readme = generateReadme(payload, snapshotDate);
  outputs[0].content = payloadJson;
  outputs[1].content = payloadJson;
  outputs[2].content = readme;

  const staged = [];
  try {
    for (const output of outputs) {
      const directory = path.dirname(output.targetPath);
      await mkdir(directory, { recursive: true });
      const tempPath = path.join(
        directory,
        `.${path.basename(output.targetPath)}.${process.pid}.${randomUUID()}.tmp`,
      );
      await writeFile(tempPath, output.content, { encoding: 'utf8', flag: 'wx' });
      staged.push({ tempPath, targetPath: output.targetPath, label: output.label });
    }
    for (const item of staged) {
      await rename(item.tempPath, item.targetPath);
    }
  } catch (error) {
    await Promise.allSettled(staged.map((item) => unlink(item.tempPath)));
    throw error;
  }

  return outputs.map((output) => output.label);
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

async function main() {
  const options = parseArgs(process.argv.slice(2));
  if (options.help) {
    console.log(USAGE);
    return;
  }

  const env = process.env;
  const url = parseUrl(nonEmpty(options.url) ?? nonEmpty(env.ACCESS_DATA_URL) ?? DEFAULT_URL);
  const root = path.resolve(nonEmpty(options.root) ?? nonEmpty(env.ACCESS_DATA_ROOT) ?? DEFAULT_ROOT);
  const snapshotDate = options.date ?? nonEmpty(env.ACCESS_SNAPSHOT_DATE) ?? currentUtcDate();
  if (!isValidSnapshotDate(snapshotDate)) {
    throw new CliError(`Invalid snapshot date "${snapshotDate}": expected a real calendar date in YYYY-MM-DD form`);
  }
  const retryBaseMs = parseRetryBaseMs(env.ACCESS_RETRY_BASE_MS);

  // Everything above this line is pure configuration validation: no request
  // and no write has happened. Fetch, validate and format fully in memory.
  const body = await fetchWithRetry(url, retryBaseMs);
  const payload = parseAndValidatePayload(body);

  const written = await writeOutputs(root, snapshotDate, payload);
  const totalDays = payload.repos.reduce((sum, repo) => sum + repo.days.length, 0);
  console.log(`Validated snapshot: ${payload.repos.length} repositories, ${totalDays} daily rows`);
  for (const label of written) {
    console.log(`Wrote ${label}`);
  }
}

main().catch((error) => {
  const message = error instanceof Error ? error.message : String(error);
  console.error(`Error: ${message}`);
  process.exitCode = 1;
});
