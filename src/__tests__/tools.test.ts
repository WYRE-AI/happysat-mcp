import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { runWithCredentials } from '../client.js';
import { ALL_TOOLS, dispatchToolCall } from '../tools/index.js';
import { jsonResponse, textOf, textResponse } from './test-helpers.js';

describe('tool surface', () => {
  it('exposes exactly the five HappySat v1 read tools with readOnlyHint', () => {
    expect(ALL_TOOLS.map((t) => t.name)).toEqual([
      'happysat_list_surveys',
      'happysat_get_survey',
      'happysat_list_responses',
      'happysat_get_response_details',
      'happysat_list_clients',
    ]);
    for (const tool of ALL_TOOLS) {
      expect(tool.annotations, tool.name).toMatchObject({
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
      });
      expect(tool.inputSchema.additionalProperties, tool.name).toBe(false);
    }
  });
});

describe('dispatchToolCall (mocked upstream)', () => {
  const fetchMock = vi.fn();
  const creds = { apiKey: 'tool-api-key-do-not-log' };

  beforeEach(() => {
    vi.stubGlobal('fetch', fetchMock);
    fetchMock.mockReset();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  function mockAuthThen(data: unknown): void {
    fetchMock.mockResolvedValueOnce(textResponse('tool-bearer-do-not-log'));
    fetchMock.mockResolvedValueOnce(jsonResponse(data));
  }

  it('happysat_list_surveys returns upstream JSON', async () => {
    mockAuthThen([{ id: 's1', name: 'CSAT Q1' }]);
    const result = await runWithCredentials(creds, () =>
      dispatchToolCall('happysat_list_surveys', { page: 1, page_size: 25 }),
    );
    expect(result.isError).toBeUndefined();
    expect(textOf(result)).toContain('CSAT Q1');
  });

  it('rejects path traversal in survey_id without calling upstream CSAT', async () => {
    const result = await runWithCredentials(creds, () =>
      dispatchToolCall('happysat_get_survey', { survey_id: '../etc/passwd' }),
    );
    expect(result.isError).toBe(true);
    expect(textOf(result)).toMatch(/Invalid survey_id/);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('rejects oversized page_size', async () => {
    const result = await runWithCredentials(creds, () =>
      dispatchToolCall('happysat_list_clients', { page: 1, page_size: 500 }),
    );
    expect(result.isError).toBe(true);
    expect(textOf(result)).toMatch(/page_size/);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('returns a clear error when credentials are missing', async () => {
    const result = await dispatchToolCall('happysat_list_surveys', { page: 1, page_size: 10 });
    expect(result.isError).toBe(true);
    expect(textOf(result)).toMatch(/credentials/i);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('unknown tools are errors', async () => {
    const result = await dispatchToolCall('happysat_delete_everything', {});
    expect(result.isError).toBe(true);
    expect(textOf(result)).toContain('Unknown tool');
  });
});
