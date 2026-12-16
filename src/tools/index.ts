import type { Tool } from '@modelcontextprotocol/sdk/types.js';
import { CSAT_TOOLS, handleCsatTool } from './csat.js';
import type { CallToolResult } from './types.js';

export const ALL_TOOLS: Tool[] = [...CSAT_TOOLS];

const CSAT_NAMES = new Set(CSAT_TOOLS.map((t) => t.name));

export async function dispatchToolCall(name: string, args: Record<string, unknown>): Promise<CallToolResult> {
  if (CSAT_NAMES.has(name)) return handleCsatTool(name, args);
  return { content: [{ type: 'text', text: `Unknown tool: ${name}` }], isError: true };
}
