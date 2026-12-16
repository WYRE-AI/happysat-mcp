/**
 * Verifies the Conduit gateway's service-to-service auth header
 * (gateway#377 parity - closes the confused-deputy gap where a compromised
 * sibling sidecar in the shared ACA environment could otherwise impersonate
 * the gateway to this container).
 *
 * Near-verbatim port of Conduit's `verifyS2sHeader` (src/proxy/s2s.ts) -
 * intentionally unchanged logic, ported once and kept in sync. `secret` is
 * treated as an opaque value: the gateway derives a per-vendor subkey from
 * its master secret and this container is provisioned (via
 * CONDUIT_S2S_SECRET) with only its own derived value, never the raw
 * master - a sibling sidecar holds a DIFFERENT derived value and cannot
 * forge a header that verifies here. This function doesn't need to know
 * that; it just checks whatever secret it's handed.
 *
 * Empty secret => always returns false. That is not a production bypass:
 * the HTTP transport refuses to start when CONDUIT_S2S_SECRET is empty or a
 * known placeholder, unless MCP_ALLOW_INSECURE_DEV=1 (empty only). That
 * bypass is local development only and listens on 127.0.0.1. See http.ts.
 */
import { createHmac, timingSafeEqual } from 'node:crypto';

/** Request header carrying the S2S proof. Node lowercases incoming header names. */
export const S2S_HEADER = 'x-gateway-s2s';

const HEADER_VALUE_RE = /^t=(\d{1,15}),v1=([0-9a-f]{64}),m=([A-Z]+),p=([^,]+),b=([0-9a-f]{64})$/;

export function verifyS2sHeader(
  headerValue: string | undefined,
  secret: string,
  proof: { method: string; path: string; bodyHash: string },
  maxSkewSeconds = 300
): boolean {
  if (!secret || !headerValue) return false;
  const match = HEADER_VALUE_RE.exec(headerValue);
  if (!match) return false;
  const t = Number(match[1]);
  if (!Number.isSafeInteger(t)) return false;
  if (Math.abs(Math.floor(Date.now() / 1000) - t) > maxSkewSeconds) return false;
  const method = match[3];
  const path = match[4];
  const bodyHash = match[5];
  const methodMatches = method.length === proof.method.length &&
    timingSafeEqual(Buffer.from(method, 'utf8'), Buffer.from(proof.method, 'utf8'));
  const pathMatches = path.length === proof.path.length &&
    timingSafeEqual(Buffer.from(path, 'utf8'), Buffer.from(proof.path, 'utf8'));
  const bodyHashMatches = bodyHash.length === proof.bodyHash.length &&
    timingSafeEqual(Buffer.from(bodyHash, 'utf8'), Buffer.from(proof.bodyHash, 'utf8'));
  if (!methodMatches || !pathMatches || !bodyHashMatches) return false;

  const signedPayload = `t=${t}\nm=${proof.method}\np=${proof.path}\nb=${proof.bodyHash}`;
  const expected = createHmac('sha256', secret).update(signedPayload).digest();
  const provided = Buffer.from(match[2], 'hex');
  return provided.length === expected.length && timingSafeEqual(provided, expected);
}
