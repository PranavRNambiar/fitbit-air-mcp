// Stateless OAuth 2.1 helpers for a single-owner MCP server.
// Every client id, authorization code and token is an HMAC-signed blob, so no
// database is needed. Changing OAUTH_SIGNING_SECRET (or FITBIT_MCP_KEY when that
// is unset) revokes every client and token at once.
import { createHash, createHmac, timingSafeEqual } from 'node:crypto';

export const SCOPE = 'fitbit.read';
export const ACCESS_TTL = 60 * 60;            // 1 hour
export const REFRESH_TTL = 90 * 24 * 60 * 60; // 90 days, renewed on every refresh
export const CODE_TTL = 5 * 60;               // 5 minutes
export const CLIENT_TTL = 10 * 365 * 24 * 60 * 60;

const sha256 = v => createHash('sha256').update(String(v)).digest();
export const safeEqual = (a, b) => timingSafeEqual(sha256(a), sha256(b));

export const hasSigningSecret = () =>
  Boolean(process.env.OAUTH_SIGNING_SECRET || process.env.FITBIT_MCP_KEY);

function signingKey() {
  const k = process.env.OAUTH_SIGNING_SECRET || process.env.FITBIT_MCP_KEY;
  if (!k) throw new Error('OAUTH_SIGNING_SECRET or FITBIT_MCP_KEY must be set');
  return createHmac('sha256', 'fitbit-mcp-oauth-v1').update(k).digest();
}
const mac = data => createHmac('sha256', signingKey()).update(data).digest('base64url');

export function sign(payload, ttl) {
  const body = Buffer.from(JSON.stringify({ ...payload, exp: Math.floor(Date.now() / 1000) + ttl }))
    .toString('base64url');
  return `${body}.${mac(body)}`;
}

export function verify(token, typ) {
  if (typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2 || !safeEqual(parts[1], mac(parts[0]))) return null;
  let p;
  try { p = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8')); } catch { return null; }
  if (!p || p.typ !== typ || !(p.exp > Date.now() / 1000)) return null;
  return p;
}

export const clientSecretFor = clientId => mac(`client-secret:${clientId}`);

export function baseUrl(req) {
  if (process.env.PUBLIC_BASE_URL) return process.env.PUBLIC_BASE_URL.replace(/\/+$/, '');
  const host = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
  const proto = String(req.headers['x-forwarded-proto'] || 'https').split(',')[0].trim();
  return `${proto}://${host}`;
}
export const resourceUrl = req => `${baseUrl(req)}/api/mcp`;
export const resourceMetadataUrl = req => `${baseUrl(req)}/.well-known/oauth-protected-resource/api/mcp`;

// Returns true for a valid OAuth access token issued for this server.
export function validAccessToken(req) {
  const m = /^Bearer\s+(\S+)$/i.exec(req.headers.authorization || '');
  const p = m && verify(m[1], 'at');
  return Boolean(p && p.aud === resourceUrl(req));
}
