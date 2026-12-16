/**
 * PartnerHub authenticates with a static API key exchanged at GET /Authenticate
 * for a short-lived Bearer token. The gateway sends the API key on
 * X-HappySat-Api-Key; the sidecar never puts that key on CSAT/Client URLs.
 */
export interface HappySatCredentials {
  apiKey: string;
}

/** Fixed upstream origin — no user-supplied base URL. */
export const PARTNERHUB_BASE_URL = 'https://api.myitportal.net';

/** Env var for stdio / AUTH_MODE=env. Never used as a fallback in gateway mode. */
export const API_KEY_ENV = 'HAPPYSAT_API_KEY';

/** Request header carrying the PartnerHub API key in gateway mode. */
export const API_KEY_HEADER = 'x-happysat-api-key';
