import { API_KEY_ENV, type HappySatCredentials } from '../types.js';
import type { CallToolResult } from './types.js';

/**
 * Converts a tool value or JSON result into a text content block.
 */
export function textResult(value: unknown): CallToolResult {
  const text = typeof value === 'string' ? value : JSON.stringify(value, null, 2);
  return { content: [{ type: 'text', text }] };
}

/**
 * Converts a tool error message into an error content block.
 */
export function errorResult(message: string): CallToolResult {
  return { content: [{ type: 'text', text: `Error: ${message}` }], isError: true };
}

/** Returns an error CallToolResult if credentials are missing, else null. */
export function requireCredentials(creds: HappySatCredentials | null): CallToolResult | null {
  if (!creds) {
    return errorResult(
      `No HappySat / PartnerHub credentials configured. Set ${API_KEY_ENV} or send X-HappySat-Api-Key in gateway mode.`,
    );
  }
  return null;
}

/**
 * Annotations for the read-only HappySat tool catalog.
 */
export const READ_ONLY_ANNOTATIONS = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: true,
} as const;
