import type { Tool } from '@modelcontextprotocol/sdk/types.js';
import {
  assertPage,
  assertPageSize,
  assertSafePathId,
  getCredentials,
  getResponseDetails,
  getSurvey,
  listClients,
  listResponses,
  listSurveys,
  type SurveyFilters,
} from '../client.js';
import type { CallToolResult } from './types.js';
import { errorResult, READ_ONLY_ANNOTATIONS, requireCredentials, textResult } from './shared.js';

const PAGE_PROPERTIES = {
  page: {
    type: 'number',
    description: '1-based page index. One page per call.',
  },
  page_size: {
    type: 'number',
    description: 'Page size. Capped at 100 until the live PartnerHub maximum is confirmed.',
  },
} as const;

const FILTER_PROPERTIES = {
  client_id: {
    type: 'string',
    description: 'Optional PartnerHub client id filter.',
  },
  start_date: {
    type: 'string',
    description: 'Optional start date filter (format as accepted by PartnerHub).',
  },
  end_date: {
    type: 'string',
    description: 'Optional end date filter (format as accepted by PartnerHub).',
  },
} as const;

/**
 * The read-only HappySat CSAT tool catalog exposed by the MCP server.
 */
export const CSAT_TOOLS: Tool[] = [
  {
    name: 'happysat_list_surveys',
    description:
      'List CSAT surveys from Invarosoft PartnerHub (HappySat surface). GET /CSAT/{page}/{page_size}.',
    inputSchema: {
      type: 'object',
      properties: { ...PAGE_PROPERTIES },
      required: ['page', 'page_size'],
      additionalProperties: false,
    },
    annotations: READ_ONLY_ANNOTATIONS,
  },
  {
    name: 'happysat_get_survey',
    description:
      'Get a CSAT survey / score summary. GET /CSAT/{survey_id} with optional client_id and date filters.',
    inputSchema: {
      type: 'object',
      properties: {
        survey_id: { type: 'string', description: 'Survey id (no path separators or ".").' },
        ...FILTER_PROPERTIES,
      },
      required: ['survey_id'],
      additionalProperties: false,
    },
    annotations: READ_ONLY_ANNOTATIONS,
  },
  {
    name: 'happysat_list_responses',
    description:
      'List CSAT responses for a survey. GET /CSAT/{survey_id}/response/{page}/{page_size}.',
    inputSchema: {
      type: 'object',
      properties: {
        survey_id: { type: 'string', description: 'Survey id (no path separators or ".").' },
        ...PAGE_PROPERTIES,
        ...FILTER_PROPERTIES,
      },
      required: ['survey_id', 'page', 'page_size'],
      additionalProperties: false,
    },
    annotations: READ_ONLY_ANNOTATIONS,
  },
  {
    name: 'happysat_get_response_details',
    description:
      'Get CSAT response detail. GET /CSAT/{survey_id}/response/{response_id}/details.',
    inputSchema: {
      type: 'object',
      properties: {
        survey_id: { type: 'string', description: 'Survey id (no path separators or ".").' },
        response_id: { type: 'string', description: 'Response id (no path separators or ".").' },
      },
      required: ['survey_id', 'response_id'],
      additionalProperties: false,
    },
    annotations: READ_ONLY_ANNOTATIONS,
  },
  {
    name: 'happysat_list_clients',
    description:
      'List PartnerHub clients for use with client_id filters. GET /Client/{page}/{page_size}.',
    inputSchema: {
      type: 'object',
      properties: { ...PAGE_PROPERTIES },
      required: ['page', 'page_size'],
      additionalProperties: false,
    },
    annotations: READ_ONLY_ANNOTATIONS,
  },
];

/**
 * Converts an optional string argument to a trimmed string or undefined.
 */
function optionalString(value: unknown): string | undefined {
  if (value === undefined || value === null) return undefined;
  const s = String(value).trim();
  return s.length > 0 ? s : undefined;
}

/**
 * Extracts optional HappySat survey filters from tool arguments.
 */
function filtersFromArgs(args: Record<string, unknown>): SurveyFilters {
  return {
    client_id: optionalString(args.client_id),
    start_date: optionalString(args.start_date),
    end_date: optionalString(args.end_date),
  };
}

/**
 * Dispatches a HappySat CSAT tool and returns a normalized tool result.
 */
export async function handleCsatTool(name: string, args: Record<string, unknown>): Promise<CallToolResult> {
  const creds = getCredentials();
  const missing = requireCredentials(creds);
  if (missing) return missing;

  try {
    switch (name) {
      case 'happysat_list_surveys': {
        const page = assertPage(args.page);
        const pageSize = assertPageSize(args.page_size);
        return textResult(await listSurveys(creds!, page, pageSize));
      }
      case 'happysat_get_survey': {
        const surveyId = assertSafePathId('survey_id', args.survey_id);
        return textResult(await getSurvey(creds!, surveyId, filtersFromArgs(args)));
      }
      case 'happysat_list_responses': {
        const surveyId = assertSafePathId('survey_id', args.survey_id);
        const page = assertPage(args.page);
        const pageSize = assertPageSize(args.page_size);
        return textResult(await listResponses(creds!, surveyId, page, pageSize, filtersFromArgs(args)));
      }
      case 'happysat_get_response_details': {
        const surveyId = assertSafePathId('survey_id', args.survey_id);
        const responseId = assertSafePathId('response_id', args.response_id);
        return textResult(await getResponseDetails(creds!, surveyId, responseId));
      }
      case 'happysat_list_clients': {
        const page = assertPage(args.page);
        const pageSize = assertPageSize(args.page_size);
        return textResult(await listClients(creds!, page, pageSize));
      }
      default:
        return errorResult(`Unknown CSAT tool: ${name}`);
    }
  } catch (err) {
    return errorResult((err as Error).message);
  }
}
