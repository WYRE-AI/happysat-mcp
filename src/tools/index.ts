import type { Tool } from '@modelcontextprotocol/sdk/types.js';
import { CSAT_TOOLS, handleCsatTool } from './csat.js';
import type { CallToolResult } from './types.js';

/**
 * The complete read-only tool catalog exposed by this MCP server.
 */
export const ALL_TOOLS: Tool[] = [...CSAT_TOOLS];

/** Names of the tools owned by the HappySat CSAT catalog. */
const CSAT_NAMES = new Set(CSAT_TOOLS.map((t) => t.name));

/**
 * Dispatches a tool name to its implementation and normalizes the result.
 */
export async function dispatchToolCall(name: string, args: Record<string, unknown>): Promise<CallToolResult> {
  if (CSAT_NAMES.has(name)) return handleCsatTool(name, args);
  return { content: [{ type: 'text', text: `Unknown tool: ${name}` }], isError: true };
}
