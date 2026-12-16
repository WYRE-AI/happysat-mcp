import { AsyncLocalStorage } from 'node:async_hooks';
import { logger } from './utils/logger.js';
import { API_KEY_ENV, PARTNERHUB_BASE_URL, type HappySatCredentials } from './types.js';

/**
 * Request-scoped credential store. In gateway mode the HTTP layer runs each
 * request inside runWithCredentials({apiKey}); getCredentials() reads from
 * it. Falls back to process.env for stdio/single-tenant mode.
 */
const credStore = new AsyncLocalStorage<HappySatCredentials>();

/**
 * Runs a callback with request-scoped PartnerHub credentials. Gateway mode
 * supplies a per-request key; stdio and single-tenant mode fall back to the
 * environment.
 */
export function runWithCredentials<T>(creds: HappySatCredentials, fn: () => T): T {
  return credStore.run(creds, fn);
}

/**
 * Returns the current PartnerHub credentials, preferring the request-scoped
 * gateway key and falling back to the environment for local stdio use.
 */
export function getCredentials(): HappySatCredentials | null {
  const scoped = credStore.getStore();
  if (scoped?.apiKey) return scoped;
  const apiKey = process.env[API_KEY_ENV];
  if (!apiKey) {
    logger.warn('Missing credentials', { hasApiKey: false });
    return null;
  }
  return { apiKey };
}

/** Thrown for any non-2xx / unexpected PartnerHub response. Never includes secrets. */
export class PartnerHubApiError extends Error {
  constructor(message: string, readonly status?: number) {
    super(message);
  }
}

/** Conservative page_size cap until a live tenant confirms the upstream max. */
export const MAX_PAGE_SIZE = 100;

/**
 * Path IDs must not contain `.`, `..`, or path separators (WYREAI-2073 design).
 * Rejects empty / whitespace-only values.
 */
export function assertSafePathId(name: string, value: unknown): string {
  if (typeof value !== 'string' && typeof value !== 'number') {
    throw new PartnerHubApiError(`${name} is required`);
  }
  const raw = String(value).trim();
  if (!raw) throw new PartnerHubApiError(`${name} is required`);
  if (raw.includes('/') || raw.includes('\\') || raw.includes('.')) {
    throw new PartnerHubApiError(`Invalid ${name}: path separators and '.' are not allowed`);
  }
  return raw;
}

/**
 * Validates a positive integer page number.
 */
export function assertPage(value: unknown, name = 'page'): number {
  const n = typeof value === 'number' ? value : Number(value);
  if (!Number.isInteger(n) || n < 1) {
    throw new PartnerHubApiError(`${name} must be an integer >= 1`);
  }
  return n;
}

/**
 * Validates a positive integer page size and applies the conservative cap.
 */
export function assertPageSize(value: unknown, name = 'page_size'): number {
  const n = assertPage(value, name);
  if (n > MAX_PAGE_SIZE) {
    throw new PartnerHubApiError(`${name} must be <= ${MAX_PAGE_SIZE} until the live PartnerHub max is confirmed`);
  }
  return n;
}

/** Strip API keys / bearer tokens from vendor error text before surfacing. */
export function redactSecrets(text: string, secrets: string[] = []): string {
  let out = text;
  for (const secret of secrets) {
    if (!secret) continue;
    if (out.includes(secret)) out = out.split(secret).join('[REDACTED]');
  }
  out = out.replace(/([?&]apiKey=)[^&\s"']+/gi, '$1[REDACTED]');
  out = out.replace(/\bBearer\s+[A-Za-z0-9._\-+=/]+/gi, 'Bearer [REDACTED]');
  return out;
}

/**
 * Parses and redacts an Authenticate response. The optional API key redacts
 * provider errors that echo credential material.
 */
export function parseAccessToken(body: string, secret?: string): string {
  const trimmed = body.trim();
  if (!trimmed) throw new PartnerHubApiError('Authenticate returned an empty body');

  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (typeof parsed === 'string' && parsed.trim()) return parsed.trim();
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      const obj = parsed as Record<string, unknown>;
      for (const key of ['accessToken', 'access_token', 'token', 'Token', 'bearer', 'Bearer']) {
        const value = obj[key];
        if (typeof value === 'string' && value.trim()) return value.trim();
      }
    }
  } catch {
    // plain-text token body
  }

  if (/apiKey field is required|Invalid or inactive API key/i.test(trimmed)) {
    throw new PartnerHubApiError(redactSecrets(trimmed, secret ? [secret] : []));
  }

  return trimmed;
}

async function authenticate(creds: HappySatCredentials): Promise<string> {
  const url = new URL('/Authenticate', PARTNERHUB_BASE_URL);
  url.searchParams.set('apiKey', creds.apiKey);

  let res: Response;
  try {
    res = await fetch(url, {
      method: 'GET',
      signal: AbortSignal.timeout(15_000),
      redirect: 'manual',
    });
  } catch (err) {
    throw new PartnerHubApiError(`PartnerHub Authenticate request failed: ${(err as Error).message}`);
  }

  const text = await res.text();
  const safe = redactSecrets(text, [creds.apiKey]);

  if (res.status === 401 || res.status === 403) {
    throw new PartnerHubApiError(`PartnerHub rejected the API key (HTTP ${res.status})`, res.status);
  }
  if (!res.ok) {
    throw new PartnerHubApiError(
      `PartnerHub Authenticate failed: HTTP ${res.status}${safe ? `: ${safe.slice(0, 200)}` : ''}`,
      res.status,
    );
  }

  try {
    return parseAccessToken(text, creds.apiKey);
  } catch (err) {
    if (err instanceof PartnerHubApiError) throw err;
    throw new PartnerHubApiError(`PartnerHub Authenticate returned an unusable token body`);
  }
}

async function partnerGet(
  creds: HappySatCredentials,
  path: string,
  query?: Record<string, string | undefined>,
): Promise<unknown> {
  const token = await authenticate(creds);
  const url = new URL(path, PARTNERHUB_BASE_URL);
  if (query) {
    for (const [key, value] of Object.entries(query)) {
      if (value === undefined || value === '') continue;
      url.searchParams.set(key, value);
    }
  }

  let res: Response;
  try {
    res = await fetch(url, {
      method: 'GET',
      headers: { Authorization: `Bearer ${token}` },
      signal: AbortSignal.timeout(30_000),
      redirect: 'manual',
    });
  } catch (err) {
    throw new PartnerHubApiError(`PartnerHub request failed: ${(err as Error).message}`);
  }

  const text = await res.text();
  const safe = redactSecrets(text, [creds.apiKey, token]);

  if (res.status === 401 || res.status === 403) {
    throw new PartnerHubApiError(`PartnerHub access token rejected (HTTP ${res.status})`, res.status);
  }
  if (!res.ok) {
    throw new PartnerHubApiError(
      `PartnerHub ${path} failed: HTTP ${res.status}${safe ? `: ${safe.slice(0, 200)}` : ''}`,
      res.status,
    );
  }

  if (!text.trim()) return null;
  try {
    return JSON.parse(text) as unknown;
  } catch {
    // OpenAPI has almost no response schemas; pass plain text through when not JSON.
    return text;
  }
}

/**
 * Optional filters accepted by HappySat CSAT read tools. Empty values are
 * omitted from upstream queries.
 */
export interface SurveyFilters {
  client_id?: string;
  start_date?: string;
  end_date?: string;
}

function filterQuery(filters: SurveyFilters = {}): Record<string, string | undefined> {
  return {
    client_id: filters.client_id,
    start_date: filters.start_date,
    end_date: filters.end_date,
  };
}

/** GET /CSAT/{page}/{page_size} — list surveys. */
export async function listSurveys(
  creds: HappySatCredentials,
  page: number,
  pageSize: number,
): Promise<unknown> {
  return partnerGet(creds, `/CSAT/${page}/${pageSize}`);
}

/** GET /CSAT/{survey_id} — survey / score summary. */
export async function getSurvey(
  creds: HappySatCredentials,
  surveyId: string,
  filters: SurveyFilters = {},
): Promise<unknown> {
  return partnerGet(creds, `/CSAT/${encodeURIComponent(surveyId)}`, filterQuery(filters));
}

/** GET /CSAT/{survey_id}/response/{page}/{page_size} — list responses. */
export async function listResponses(
  creds: HappySatCredentials,
  surveyId: string,
  page: number,
  pageSize: number,
  filters: SurveyFilters = {},
): Promise<unknown> {
  return partnerGet(
    creds,
    `/CSAT/${encodeURIComponent(surveyId)}/response/${page}/${pageSize}`,
    filterQuery(filters),
  );
}

/** GET /CSAT/{survey_id}/response/{response_id}/details — response detail. */
export async function getResponseDetails(
  creds: HappySatCredentials,
  surveyId: string,
  responseId: string,
): Promise<unknown> {
  return partnerGet(
    creds,
    `/CSAT/${encodeURIComponent(surveyId)}/response/${encodeURIComponent(responseId)}/details`,
  );
}

/** GET /Client/{page}/{page_size} — clients (for client_id filters). */
export async function listClients(
  creds: HappySatCredentials,
  page: number,
  pageSize: number,
): Promise<unknown> {
  return partnerGet(creds, `/Client/${page}/${pageSize}`);
}
