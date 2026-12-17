import { createHash } from 'node:crypto';
import { createServer as createHttpServer, type IncomingMessage, type Server as HttpServer } from 'node:http';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { runWithCredentials } from './client.js';
import { MAX_REQUEST_BODY_BYTES } from './input-limits.js';
import { verifyS2sHeader, S2S_HEADER } from './s2s-verify.js';
import { createServer } from './server.js';
import { API_KEY_HEADER } from './types.js';
import { logger } from './utils/logger.js';

/**
 * Public example values. A copied placeholder must not verify as a real
 * X-Gateway-S2S secret: anyone who can read the example could mint a valid
 * header. Matched after trim + lowercase. Rejected even when
 * MCP_ALLOW_INSECURE_DEV=1, because that flag only bypasses an empty secret.
 */
const KNOWN_PLACEHOLDER_SECRETS = new Set([
  'replace-with-a-real-secret',
  'replace-with-openssl-rand-hex-32',
  'your-s2s-secret',
  'your-secret',
  'changeme',
  'change-me',
  'placeholder',
  'secret',
  'example',
  'replace-me',
  's2s-secret',
  'conduit-s2s-secret',
]);

const LOOPBACK_HOST = '127.0.0.1';

const MISSING_S2S_SECRET_ERROR =
  'Refusing to start HTTP transport: CONDUIT_S2S_SECRET is empty. ' +
  'An empty secret would accept unauthenticated /mcp requests (CWE-306). ' +
  'Set CONDUIT_S2S_SECRET to the gateway-provisioned secret (openssl rand -hex 32), ' +
  'or set MCP_ALLOW_INSECURE_DEV=1 for local development only.';

const PLACEHOLDER_S2S_SECRET_ERROR =
  'Refusing to start HTTP transport: CONDUIT_S2S_SECRET is a known placeholder. ' +
  'Generate a secret with `openssl rand -hex 32` and set CONDUIT_S2S_SECRET to that value.';

const INSECURE_DEV_WARNING =
  'SECURITY WARNING: CONDUIT_S2S_SECRET is empty and MCP_ALLOW_INSECURE_DEV=1. ' +
  'HTTP /mcp is starting with service-to-service authentication DISABLED and listens on 127.0.0.1 only. ' +
  'Do not use MCP_ALLOW_INSECURE_DEV outside local development.';

export class RequestBodyTooLargeError extends Error {
  constructor() {
    super(`Request body exceeds ${MAX_REQUEST_BODY_BYTES} bytes`);
    this.name = 'RequestBodyTooLargeError';
  }
}

function isLoopbackHost(host: string): boolean {
  const normalized = host.trim().toLowerCase().replace(/^\[(.+)\]$/, '$1');
  if (normalized === 'localhost' || normalized === '::1') return true;
  const bare = normalized.startsWith('::ffff:') ? normalized.slice('::ffff:'.length) : normalized;
  const parts = bare.split('.');
  if (parts.length !== 4) return false;
  if (parts.some((part) => !/^\d{1,3}$/.test(part) || Number(part) > 255)) return false;
  return parts[0] === '127';
}

function singleHeader(value: string | string[] | undefined): string | undefined {
  const header = Array.isArray(value) ? value[0] : value;
  return typeof header === 'string' && header.trim().length > 0 ? header.trim() : undefined;
}

function credentialHeader(value: string | string[] | undefined): string | undefined {
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

/**
 * Secret for X-Gateway-S2S on /mcp. Read when HTTP starts, not at module load,
 * so stdio never consults it. Empty is fail-closed unless
 * MCP_ALLOW_INSECURE_DEV=1. A known placeholder always refuses to start.
 * The secret value is never written to logs. Reference CONDUIT_S2S_SECRET by name only.
 */
function resolveHttpS2sSecret(): string {
  const raw = (process.env.CONDUIT_S2S_SECRET ?? '').trim();
  if (KNOWN_PLACEHOLDER_SECRETS.has(raw.toLowerCase())) {
    logger.error(PLACEHOLDER_S2S_SECRET_ERROR);
    process.exit(1);
  }
  if (raw) return raw;

  if (process.env.MCP_ALLOW_INSECURE_DEV === '1') {
    // error level so LOG_LEVEL=warn|error cannot hide the bypass.
    logger.error(INSECURE_DEV_WARNING);
    return '';
  }

  logger.error(MISSING_S2S_SECRET_ERROR);
  process.exit(1);
}

/**
 * No secret (the insecure-dev bypass) always binds 127.0.0.1, including when
 * MCP_HTTP_HOST is a wider address such as the image default 0.0.0.0.
 * A configured secret honors MCP_HTTP_HOST and otherwise defaults to loopback.
 */
function resolveBindHost(s2sSecret: string): string {
  const configured = (process.env.MCP_HTTP_HOST ?? '').trim();
  if (s2sSecret) return configured || LOOPBACK_HOST;

  if (configured && !isLoopbackHost(configured)) {
    logger.error(
      `WARNING: MCP_HTTP_HOST=${configured} is not a loopback address. ` +
        'MCP_ALLOW_INSECURE_DEV=1 without CONDUIT_S2S_SECRET cannot listen there. ' +
        `Binding ${LOOPBACK_HOST} only.`,
    );
  }
  return LOOPBACK_HOST;
}

function isLoopbackHostname(hostname: string): boolean {
  const normalized = hostname.trim().toLowerCase().replace(/^\[(.+)\]$/, '$1');
  if (normalized === 'localhost' || normalized === '::1') return true;
  const bare = normalized.startsWith('::ffff:') ? normalized.slice('::ffff:'.length) : normalized;
  const parts = bare.split('.');
  if (parts.length !== 4) return false;
  if (parts.some((part) => !/^\d{1,3}$/.test(part) || Number(part) > 255)) return false;
  return parts[0] === '127';
}

function isAllowedLoopbackHost(host: string, port: number): boolean {
  let parsed: URL;
  try {
    parsed = new URL(`http://${host}`);
  } catch {
    return false;
  }
  if (!isLoopbackHostname(parsed.hostname)) return false;
  const effectivePort = parsed.port ? Number(parsed.port) : 80;
  return effectivePort === port;
}

function isAllowedLoopbackOrigin(origin: string, port: number): boolean {
  let parsed: URL;
  try {
    parsed = new URL(origin);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
  if (!isLoopbackHostname(parsed.hostname)) return false;
  const effectivePort = parsed.port ? Number(parsed.port) : 80;
  return effectivePort === port;
}

async function readRequestBody(
  req: IncomingMessage,
): Promise<{ tooLarge: boolean; text: string; body: Buffer }> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    const onData = (chunk: Buffer) => {
      size += chunk.length;
      if (size > MAX_REQUEST_BODY_BYTES) {
        settle(() => reject(new RequestBodyTooLargeError()));
        return;
      }
      chunks.push(chunk);
    };
    const onEnd = () => {
      const body = Buffer.concat(chunks);
      settle(() => resolve({ tooLarge: false, text: body.toString('utf8'), body }));
    };
    const onError = (error: Error) => settle(() => reject(error));
    const cleanup = () => {
      req.off('data', onData);
      req.off('end', onEnd);
      req.off('error', onError);
      req.unpipe();
    };
    let settled = false;
    const settle = (callback: () => void) => {
      if (settled) return;
      settled = true;
      cleanup();
      callback();
    };
    req.on('data', onData);
    req.on('end', onEnd);
    req.on('error', onError);
  });
}

export async function startHttpServer(): Promise<HttpServer> {
  const s2sSecret = resolveHttpS2sSecret();
  const port = parseInt(process.env.MCP_HTTP_PORT || '8080', 10);
  const host = resolveBindHost(s2sSecret);
  const isGatewayMode = process.env.AUTH_MODE === 'gateway';
  const isInsecureDevBypass = s2sSecret === '' && process.env.MCP_ALLOW_INSECURE_DEV === '1';
  const getBoundPort = (): number => {
    const address = httpServer.address();
    if (address && typeof address !== 'string') {
      const addressPort = address.port;
      if (typeof addressPort === 'number') return addressPort;
    }
    return port;
  };

  const httpServer = createHttpServer(async (req, res) => {
    // Only the path is used, so parse against a fixed base rather than the
    // client-supplied Host header. A target that still cannot be parsed (e.g. "//")
    // must answer 400, never throw out of the listener.
    let url: URL;
    try {
      url = new URL(req.url || '/', 'http://localhost');
    } catch {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Bad request' }));
      return;
    }

    // /health is container LIVENESS, not credential-readiness. In gateway
    // mode, credentials arrive per-request via X-HappySat-Api-Key,
    // not at startup. This route is unauthenticated and must not read vendor
    // credentials.
    if (url.pathname === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          status: 'ok',
          transport: 'http',
          mode: isGatewayMode ? 'gateway' : 'standalone',
          timestamp: new Date().toISOString(),
        }),
      );
      return;
    }

    if (url.pathname !== '/mcp') {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Not found', endpoints: ['/mcp', '/health'] }));
      return;
    }

    if (isInsecureDevBypass) {
      const boundPort = getBoundPort();
      const hostHeader = singleHeader(req.headers.host);
      const originHeader = singleHeader(req.headers.origin);
      if (!hostHeader || !isAllowedLoopbackHost(hostHeader, boundPort)) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Forbidden', reason: 'Invalid Host header' }));
        return;
      }
      if (originHeader && !isAllowedLoopbackOrigin(originHeader, boundPort)) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Forbidden', reason: 'Invalid Origin header' }));
        return;
      }
    }

    const declaredLength = Number(req.headers['content-length']);
    if (Number.isFinite(declaredLength) && declaredLength > MAX_REQUEST_BODY_BYTES) {
      res.writeHead(413, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          jsonrpc: '2.0',
          error: { code: -32600, message: `Request body exceeds ${MAX_REQUEST_BODY_BYTES} bytes` },
          id: null,
        }),
      );
      return;
    }

    // A configured secret is always enforced, before any credential extraction.
    let parsedBody: unknown;
    const handle = async (body?: unknown) => {
      // SECURITY-CRITICAL invariant: this transport MUST stay stateless
      // (sessionIdGenerator: undefined + enableJsonResponse: true).
      // Per-request tenant credentials are carried in an AsyncLocalStorage
      // context opened by runWithCredentials() below. A stateless
      // request->single-response flow keeps the tool call inside that
      // context - switching to a stateful/SSE transport would let a
      // long-lived connection serve later messages under a stale/foreign
      // credential context.
      const server = createServer();
      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: undefined,
        enableJsonResponse: true,
        maxRequestBodySize: MAX_REQUEST_BODY_BYTES,
      });
      res.on('close', () => {
        transport.close();
        server.close();
      });
      await server.connect(transport);
      await transport.handleRequest(req, res, body);
    };

    if (s2sSecret) {
      let bodyResult: Awaited<ReturnType<typeof readRequestBody>>;
      try {
        bodyResult = await readRequestBody(req);
      } catch (error) {
        const status = error instanceof RequestBodyTooLargeError ? 413 : 400;
        const reason = error instanceof RequestBodyTooLargeError
          ? `Request body exceeds ${MAX_REQUEST_BODY_BYTES} bytes`
          : 'Request body could not be read';
        res.writeHead(status, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            error: { code: -32600, message: reason },
            id: null,
          }),
        );
        return;
      }
      if (bodyResult.tooLarge) {
        res.writeHead(413, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            jsonrpc: '2.0',
            error: { code: -32600, message: `Request body exceeds ${MAX_REQUEST_BODY_BYTES} bytes` },
            id: null,
          }),
        );
        return;
      }

      const bodyHash = createHash('sha256').update(bodyResult.body).digest('hex');
      const proof = {
        method: req.method ?? 'GET',
        path: `${url.pathname}${url.search}`,
        bodyHash,
      };
      if (!verifyS2sHeader(singleHeader(req.headers[S2S_HEADER]), s2sSecret, proof)) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            error:
              'Missing or invalid X-Gateway-S2S header: this endpoint only accepts requests signed by the gateway.',
          }),
        );
        return;
      }

      if (req.method === 'POST') {
        try {
          parsedBody = bodyResult.text ? JSON.parse(bodyResult.text) : null;
        } catch {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Bad request', reason: 'Invalid JSON' }));
          return;
        }
      }
    }

    if (isGatewayMode) {
      const apiKey = credentialHeader(req.headers[API_KEY_HEADER]);
      if (!apiKey) {
        // Do not fall through to process.env. In gateway mode that would let
        // any caller who reached this process use the container's static
        // HAPPYSAT_API_KEY (CWE-306).
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            error: 'Missing credentials',
            message: 'Gateway mode requires the X-HappySat-Api-Key header',
            required: ['X-HappySat-Api-Key'],
          }),
        );
        return;
      }
      await runWithCredentials({ apiKey }, () => handle(parsedBody));
      return;
    }

    await handle(parsedBody);
  });

  await new Promise<void>((resolve, reject) => {
    const onError = (err: Error) => reject(err);
    httpServer.once('error', onError);
    httpServer.listen(port, host, () => {
      httpServer.off('error', onError);
      logger.info(`HTTP streaming server listening on ${host}:${port}`);
      resolve();
    });
  });

  return httpServer;
}

// Vitest imports this module to call startHttpServer. Skip the CLI
// entrypoint there. `node dist/http.js` still starts HTTP or falls through
// to stdio. stdio does not use CONDUIT_S2S_SECRET.
if (process.env.VITEST !== 'true') {
  if (process.env.MCP_TRANSPORT === 'http') {
    startHttpServer().catch((error) => {
      logger.error('Fatal startup error', {
        error: error instanceof Error ? error.message : String(error),
      });
      process.exit(1);
    });
  } else {
    import('./index.js');
  }
}
