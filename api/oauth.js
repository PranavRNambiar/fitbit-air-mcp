// OAuth 2.1 authorization server for the Fitbit MCP endpoint (MCP Authorization spec).
// Routes (see vercel.json): /.well-known/oauth-protected-resource[/api/mcp],
// /.well-known/oauth-authorization-server, /register, /authorize, /token.
import { createHash } from 'node:crypto';
import {
  SCOPE, ACCESS_TTL, REFRESH_TTL, CODE_TTL, CLIENT_TTL,
  sign, verify, safeEqual, clientSecretFor, baseUrl, resourceUrl, hasSigningSecret
} from '../lib/oauth.js';

const AUTH_METHODS = ['none', 'client_secret_post', 'client_secret_basic'];
const DEFAULT_REDIRECT_HOSTS = 'chatgpt.com,chat.openai.com,platform.openai.com,localhost,127.0.0.1,[::1]';

const json = (res, status, body) => {
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');
  res.status(status).send(JSON.stringify(body));
};
const oauthError = (res, status, error, error_description) =>
  json(res, status, error_description ? { error, error_description } : { error });

const esc = s => String(s ?? '').replace(/[&<>"']/g, c =>
  ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

function redirectAllowed(uri) {
  let u;
  try { u = new URL(uri); } catch { return { ok: false, why: 'is not a valid URL' }; }
  if (u.hash) return { ok: false, why: 'must not contain a fragment' };
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname);
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && loopback)) {
    return { ok: false, why: 'must use https (http is allowed only for localhost)' };
  }
  const hosts = (process.env.OAUTH_REDIRECT_HOSTS || DEFAULT_REDIRECT_HOSTS)
    .split(',').map(h => h.trim().toLowerCase()).filter(Boolean);
  if (hosts.includes('*') || hosts.includes(u.hostname.toLowerCase())) return { ok: true };
  return { ok: false, why: `uses host "${u.hostname}", which is not in OAUTH_REDIRECT_HOSTS` };
}

// Client ID Metadata Documents: the client_id is an https URL serving its own metadata.
async function fetchClientMetadata(clientId) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 5000);
  try {
    const r = await fetch(clientId, { signal: ctrl.signal, redirect: 'error', headers: { Accept: 'application/json' } });
    if (!r.ok) return reject(`metadata document fetch returned HTTP ${r.status}`, clientId);
    const text = await r.text();
    if (text.length > 20000) return reject('metadata document too large', clientId);
    const doc = JSON.parse(text);
    if (doc.client_id !== clientId) return reject('metadata document client_id does not match its URL', clientId);
    if (!Array.isArray(doc.redirect_uris)) return reject('metadata document has no redirect_uris', clientId);
    const method = doc.token_endpoint_auth_method || 'none';
    if (method !== 'none') return reject(`metadata document uses unsupported auth method ${method}`, clientId);
    return { id: clientId, redirect_uris: doc.redirect_uris, name: doc.client_name || new URL(clientId).host, method };
  } catch (e) {
    return reject(`metadata document fetch failed: ${e?.name || 'Error'} ${e?.message || ''}`, clientId);
  } finally {
    clearTimeout(timer);
  }
}

// Logs why a client was refused. Only a short prefix of the client id is logged.
function reject(reason, clientId) {
  console.warn(`[oauth] client rejected: ${reason} (client_id ${String(clientId ?? '').slice(0, 80)})`);
  return null;
}

async function resolveClient(clientId) {
  if (typeof clientId !== 'string' || !clientId) return reject('missing client_id', clientId);
  if (clientId.startsWith('https://')) return fetchClientMetadata(clientId);
  const p = verify(clientId, 'client');
  if (!p) return reject('client_id is not a valid registration from this server', clientId);
  return { id: clientId, redirect_uris: p.ru, name: p.n || 'MCP client', method: p.m };
}

function protectedResourceMetadata(req, res) {
  json(res, 200, {
    resource: resourceUrl(req),
    authorization_servers: [baseUrl(req)],
    bearer_methods_supported: ['header'],
    scopes_supported: [SCOPE],
    resource_name: 'Fitbit Health (private)'
  });
}

function authorizationServerMetadata(req, res) {
  const base = baseUrl(req);
  json(res, 200, {
    issuer: base,
    authorization_endpoint: `${base}/authorize`,
    token_endpoint: `${base}/token`,
    registration_endpoint: `${base}/register`,
    response_types_supported: ['code'],
    response_modes_supported: ['query'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    code_challenge_methods_supported: ['S256'],
    token_endpoint_auth_methods_supported: AUTH_METHODS,
    scopes_supported: [SCOPE],
    // Not advertised: clients then use dynamic client registration (/register).
    // URL client ids are still accepted if a client sends one anyway.
    client_id_metadata_document_supported: false,
    authorization_response_iss_parameter_supported: true
  });
}

function register(req, res) {
  if (req.method !== 'POST') return oauthError(res, 405, 'invalid_request', 'Use POST');
  const body = req.body && typeof req.body === 'object' ? req.body : {};
  const uris = body.redirect_uris;
  if (!Array.isArray(uris) || uris.length === 0 || uris.length > 10 || !uris.every(u => typeof u === 'string')) {
    return oauthError(res, 400, 'invalid_redirect_uri', 'redirect_uris must be a non-empty array of strings');
  }
  for (const u of uris) {
    const check = redirectAllowed(u);
    if (!check.ok) return oauthError(res, 400, 'invalid_redirect_uri', `${u} ${check.why}`);
  }
  const method = body.token_endpoint_auth_method || 'none';
  if (!AUTH_METHODS.includes(method)) {
    return oauthError(res, 400, 'invalid_client_metadata', `token_endpoint_auth_method must be one of ${AUTH_METHODS.join(', ')}`);
  }
  const name = typeof body.client_name === 'string' ? body.client_name.slice(0, 100) : undefined;
  const clientId = sign({ typ: 'client', ru: uris, n: name, m: method }, CLIENT_TTL);
  const out = {
    client_id: clientId,
    client_id_issued_at: Math.floor(Date.now() / 1000),
    redirect_uris: uris,
    token_endpoint_auth_method: method,
    grant_types: ['authorization_code', 'refresh_token'],
    response_types: ['code'],
    scope: SCOPE
  };
  if (name) out.client_name = name;
  if (method !== 'none') {
    out.client_secret = clientSecretFor(clientId);
    out.client_secret_expires_at = 0;
  }
  json(res, 201, out);
}

// formOrigin: where the approved login redirects to. Browsers apply form-action to
// redirects that follow a form submission, so it must be allowed explicitly.
function page(res, status, title, inner, formOrigin) {
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Content-Security-Policy', `default-src 'none'; style-src 'unsafe-inline'; form-action 'self'${formOrigin ? ' ' + formOrigin : ''}; frame-ancestors 'none'`);
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.status(status).send(`<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:26rem;margin:10vh auto;padding:0 1.25rem;color:#1a1a1a}
h1{font-size:1.3rem}input[type=password]{width:100%;box-sizing:border-box;padding:.65rem;font-size:1rem;border:1px solid #bbb;border-radius:8px}
button{margin-top:1rem;width:100%;padding:.7rem;font-size:1rem;border:0;border-radius:8px;background:#1a1a1a;color:#fff}
.err{color:#b00020}.muted{color:#666;font-size:.9rem}code{word-break:break-all}</style></head><body>${inner}</body></html>`);
}

function redirectWith(res, redirectUri, params) {
  const u = new URL(redirectUri);
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null) u.searchParams.set(k, v);
  res.setHeader('Cache-Control', 'no-store');
  res.redirect(302, u.toString());
}

async function authorize(req, res) {
  if (req.method !== 'GET' && req.method !== 'POST') return page(res, 405, 'Error', '<p>Method not allowed.</p>');
  const q = req.method === 'POST' ? (req.body || {}) : (req.query || {});
  const one = v => (Array.isArray(v) ? v[0] : v);
  const p = {
    response_type: one(q.response_type), client_id: one(q.client_id), redirect_uri: one(q.redirect_uri),
    code_challenge: one(q.code_challenge), code_challenge_method: one(q.code_challenge_method),
    state: one(q.state), scope: one(q.scope), resource: one(q.resource)
  };

  const client = await resolveClient(p.client_id);
  if (!client) return page(res, 400, 'Unknown app', '<h1>Unknown app</h1><p>The app that sent you here is not registered with this server. Try connecting again.</p>');
  const redirectUri = p.redirect_uri || (client.redirect_uris.length === 1 ? client.redirect_uris[0] : undefined);
  const check = redirectUri ? redirectAllowed(redirectUri) : { ok: false, why: 'is missing' };
  if (!redirectUri || !client.redirect_uris.includes(redirectUri) || !check.ok) {
    return page(res, 400, 'Invalid redirect', `<h1>Invalid redirect</h1><p>The return address <code>${esc(redirectUri || '(none)')}</code> ${esc(check.ok ? 'was not registered by this app' : check.why)}.</p>`);
  }
  const iss = baseUrl(req);
  const fail = (error, desc) => redirectWith(res, redirectUri, { error, error_description: desc, state: p.state, iss });
  if (p.response_type !== 'code') return fail('unsupported_response_type', 'Only response_type=code is supported');
  if (!p.code_challenge || p.code_challenge_method !== 'S256') return fail('invalid_request', 'PKCE with S256 is required');
  if (p.resource && p.resource.replace(/\/+$/, '') !== resourceUrl(req)) return fail('invalid_target', `resource must be ${resourceUrl(req)}`);

  const password = process.env.OWNER_PASSWORD || process.env.FITBIT_MCP_KEY;
  if (!password) return page(res, 503, 'Not configured', '<p>The server has no OWNER_PASSWORD or FITBIT_MCP_KEY set.</p>');

  let error = '';
  if (req.method === 'POST') {
    if (q.decision === 'deny') return fail('access_denied', 'The owner denied access');
    if (typeof q.password === 'string' && safeEqual(q.password, password)) {
      const code = sign({ typ: 'code', cid: client.id, ru: redirectUri, cc: p.code_challenge, aud: resourceUrl(req) }, CODE_TTL);
      return redirectWith(res, redirectUri, { code, state: p.state, iss });
    }
    await new Promise(r => setTimeout(r, 1000)); // slow down guessing
    error = '<p class="err">That key is not correct.</p>';
  }

  const hidden = Object.entries(p).filter(([, v]) => typeof v === 'string')
    .map(([k, v]) => `<input type="hidden" name="${esc(k)}" value="${esc(v)}">`).join('');
  const host = new URL(redirectUri).host;
  page(res, error ? 401 : 200, 'Connect Fitbit Health', `<h1>Connect Fitbit Health</h1>
<p><strong>${esc(client.name)}</strong> wants read access to your Fitbit data.</p>
<p class="muted">After you approve, you will be sent to <strong>${esc(host)}</strong>. Only continue if you started this connection yourself.</p>
${error}<form method="post" action="/authorize">${hidden}
<label for="pw">Owner key</label><input id="pw" type="password" name="password" autocomplete="current-password" required autofocus>
<button type="submit" name="decision" value="allow">Allow access</button></form>
<form method="post" action="/authorize">${hidden}<button type="submit" name="decision" value="deny" style="background:#eee;color:#1a1a1a">Deny</button></form>`,
    new URL(redirectUri).origin);
}

function clientCredentials(req) {
  const body = req.body || {};
  const m = /^Basic\s+(\S+)$/i.exec(req.headers.authorization || '');
  if (m) {
    const raw = Buffer.from(m[1], 'base64').toString('utf8');
    const i = raw.indexOf(':');
    if (i < 0) return { bad: true };
    return { id: decodeURIComponent(raw.slice(0, i)), secret: decodeURIComponent(raw.slice(i + 1)), via: 'client_secret_basic' };
  }
  if (typeof body.client_secret === 'string') return { id: body.client_id, secret: body.client_secret, via: 'client_secret_post' };
  return { id: body.client_id, via: 'none' };
}

async function token(req, res) {
  if (req.method !== 'POST') return oauthError(res, 405, 'invalid_request', 'Use POST');
  const body = req.body && typeof req.body === 'object' ? req.body : {};
  const cred = clientCredentials(req);
  if (cred.bad) return oauthError(res, 401, 'invalid_client');
  const client = await resolveClient(cred.id);
  if (!client) return oauthError(res, 401, 'invalid_client');
  if (client.method !== 'none') {
    if (cred.via === 'none' || !safeEqual(cred.secret, clientSecretFor(client.id))) return oauthError(res, 401, 'invalid_client');
  }

  let aud;
  if (body.grant_type === 'authorization_code') {
    const code = verify(body.code, 'code');
    if (!code || code.cid !== client.id || code.ru !== body.redirect_uri) return oauthError(res, 400, 'invalid_grant');
    if (typeof body.code_verifier !== 'string' || !/^[A-Za-z0-9._~-]{43,128}$/.test(body.code_verifier)) {
      return oauthError(res, 400, 'invalid_grant', 'Missing or malformed code_verifier');
    }
    const challenge = createHash('sha256').update(body.code_verifier).digest('base64url');
    if (!safeEqual(challenge, code.cc)) return oauthError(res, 400, 'invalid_grant', 'PKCE verification failed');
    aud = code.aud;
  } else if (body.grant_type === 'refresh_token') {
    const rt = verify(body.refresh_token, 'rt');
    if (!rt || rt.cid !== client.id) return oauthError(res, 400, 'invalid_grant');
    aud = rt.aud;
  } else {
    return oauthError(res, 400, 'unsupported_grant_type');
  }

  json(res, 200, {
    access_token: sign({ typ: 'at', cid: client.id, aud, scope: SCOPE }, ACCESS_TTL),
    token_type: 'Bearer',
    expires_in: ACCESS_TTL,
    refresh_token: sign({ typ: 'rt', cid: client.id, aud }, REFRESH_TTL),
    scope: SCOPE
  });
}

const ROUTES = {
  prm: protectedResourceMetadata,
  asm: authorizationServerMetadata,
  register,
  authorize,
  token
};

export default async function handler(req, res) {
  const op = Array.isArray(req.query?.op) ? req.query.op[0] : req.query?.op;
  const route = ROUTES[op];
  if (!route) return res.status(404).end();
  if (op !== 'authorize') {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type, MCP-Protocol-Version');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    if (req.method === 'OPTIONS') return res.status(204).end();
  }
  if (!hasSigningSecret()) return oauthError(res, 503, 'server_error', 'Server is not configured');
  return route(req, res);
}
