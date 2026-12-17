import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  assertPage,
  assertPageSize,
  assertSafePathId,
  getResponseDetails,
  getSurvey,
  listClients,
  listResponses,
  listSurveys,
  parseAccessToken,
  PartnerHubApiError,
  redactSecrets,
  runWithCredentials,
} from '../client.js';
import { jsonResponse, textResponse } from './test-helpers.js';

describe('path and pagination guards', () => {
  it('rejects path ids with separators or dots', () => {
    expect(() => assertSafePathId('survey_id', '../x')).toThrow(/Invalid survey_id/);
    expect(() => assertSafePathId('survey_id', 'a/b')).toThrow(/Invalid survey_id/);
    expect(() => assertSafePathId('survey_id', 'a.b')).toThrow(/Invalid survey_id/);
    expect(() => assertSafePathId('survey_id', '')).toThrow(/required/);
    expect(assertSafePathId('survey_id', 'survey-1')).toBe('survey-1');
  });

  it('caps page_size and requires page >= 1', () => {
    expect(assertPage(1)).toBe(1);
    expect(() => assertPage(0)).toThrow(/page/);
    expect(assertPageSize(100)).toBe(100);
    expect(() => assertPageSize(101)).toThrow(/<= 100/);
  });
});

describe('parseAccessToken / redactSecrets', () => {
  it('accepts plain text, JSON string, and common JSON token fields', () => {
    expect(parseAccessToken('tok-plain')).toBe('tok-plain');
    expect(parseAccessToken('"tok-json-string"')).toBe('tok-json-string');
    expect(parseAccessToken(JSON.stringify({ accessToken: 'tok-at' }))).toBe('tok-at');
    expect(parseAccessToken(JSON.stringify({ access_token: 'tok-snake' }))).toBe('tok-snake');
    expect(parseAccessToken(JSON.stringify({ token: 'tok-short' }))).toBe('tok-short');
  });

  it('redacts apiKey query values and Bearer tokens', () => {
    expect(redactSecrets('https://x/?apiKey=super-secret', ['super-secret'])).toContain('[REDACTED]');
    expect(redactSecrets('Bearer abc.def.ghi')).toBe('Bearer [REDACTED]');
  });

  it('redacts an API key echoed in an Authenticate failure body', () => {
    const apiKey = 'test-api-key-do-not-log';
    const body = `Invalid or inactive API key: ${apiKey}`;

    expect(() => parseAccessToken(body, apiKey)).toThrow('[REDACTED]');
  });
});

describe('PartnerHub client (mocked upstream)', () => {
  const fetchMock = vi.fn();
  const creds = { apiKey: 'test-api-key-do-not-log' };

  beforeEach(() => {
    vi.stubGlobal('fetch', fetchMock);
    fetchMock.mockReset();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  function mockAuthThen(data: unknown): void {
    fetchMock.mockResolvedValueOnce(textResponse('bearer-token-do-not-log'));
    fetchMock.mockResolvedValueOnce(jsonResponse(data));
  }

  it('exchanges the API key then calls list surveys with Bearer auth only', async () => {
    mockAuthThen([{ id: 's1' }]);

    const result = await runWithCredentials(creds, () => listSurveys(creds, 1, 25));
    expect(result).toEqual([{ id: 's1' }]);

    expect(fetchMock).toHaveBeenCalledTimes(2);
    const authUrl = new URL(fetchMock.mock.calls[0][0] as string);
    expect(authUrl.pathname).toBe('/Authenticate');
    expect(authUrl.searchParams.get('apiKey')).toBe(creds.apiKey);
    expect((fetchMock.mock.calls[0][1] as RequestInit).redirect).toBe('manual');

    const csatUrl = new URL(fetchMock.mock.calls[1][0] as string);
    const csatInit = fetchMock.mock.calls[1][1] as RequestInit;
    expect(csatUrl.pathname).toBe('/CSAT/1/25');
    expect(csatUrl.searchParams.get('apiKey')).toBeNull();
    expect(csatInit.headers).toMatchObject({ Authorization: 'Bearer bearer-token-do-not-log' });
    expect(csatInit.redirect).toBe('manual');
  });

  it('preserves the upstream status when a redirect is rejected', async () => {
    fetchMock.mockReset();
    fetchMock
      .mockResolvedValueOnce(textResponse('bearer-token-do-not-log'))
      .mockResolvedValueOnce(
        new Response(null, { status: 302, headers: { Location: 'https://vendor.example/redirect' } }),
      );

    await expect(listSurveys(creds, 1, 10)).rejects.toSatisfy((err: unknown) => {
      expect(err).toBeInstanceOf(PartnerHubApiError);
      expect((err as PartnerHubApiError).status).toBe(302);
      expect((err as Error).message).toContain('HTTP 302');
      return true;
    });
  });

  it('forwards survey filters on getSurvey and listResponses', async () => {
    mockAuthThen({ score: 9 });
    await getSurvey(creds, 'survey-1', {
      client_id: 'client-9',
      start_date: '2026-01-01',
      end_date: '2026-01-31',
    });
    const surveyUrl = new URL(fetchMock.mock.calls[1][0] as string);
    expect(surveyUrl.pathname).toBe('/CSAT/survey-1');
    expect(surveyUrl.searchParams.get('client_id')).toBe('client-9');
    expect(surveyUrl.searchParams.get('start_date')).toBe('2026-01-01');
    expect(surveyUrl.searchParams.get('end_date')).toBe('2026-01-31');

    fetchMock.mockReset();
    mockAuthThen([{ response_id: 'r1' }]);
    await listResponses(creds, 'survey-1', 2, 10, { client_id: 'c2' });
    const responsesUrl = new URL(fetchMock.mock.calls[1][0] as string);
    expect(responsesUrl.pathname).toBe('/CSAT/survey-1/response/2/10');
    expect(responsesUrl.searchParams.get('client_id')).toBe('c2');
  });

  it('calls response details and clients endpoints', async () => {
    mockAuthThen({ detail: true });
    await getResponseDetails(creds, 'survey-1', 'resp-9');
    expect(new URL(fetchMock.mock.calls[1][0] as string).pathname).toBe(
      '/CSAT/survey-1/response/resp-9/details',
    );

    fetchMock.mockReset();
    mockAuthThen([{ id: 'c1' }]);
    await listClients(creds, 1, 50);
    expect(new URL(fetchMock.mock.calls[1][0] as string).pathname).toBe('/Client/1/50');
  });

  it('maps invalid API key on Authenticate to a safe error', async () => {
    fetchMock.mockResolvedValueOnce(textResponse('Invalid or inactive API key.', 401));
    await expect(listSurveys(creds, 1, 10)).rejects.toSatisfy((err: unknown) => {
      expect(err).toBeInstanceOf(PartnerHubApiError);
      expect((err as Error).message).toMatch(/rejected the API key/);
      expect((err as Error).message).not.toContain(creds.apiKey);
      return true;
    });
  });

  it('never puts the long-lived API key on CSAT URLs when Authenticate succeeds', async () => {
    mockAuthThen({});
    await listSurveys(creds, 1, 10);
    const csatUrl = String(fetchMock.mock.calls[1][0]);
    expect(csatUrl).not.toContain(creds.apiKey);
    expect(csatUrl).not.toContain('apiKey=');
  });
});
