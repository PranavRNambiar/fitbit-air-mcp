import { createHash, timingSafeEqual } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { registerGoogleHealthTools } from 'google-health-mcp-unofficial/dist/tools/google-health-tools.js';

const allowed = new Set([
  'google_health_list_data_types', 'google_health_daily_summary',
  'google_health_weekly_summary', 'google_health_reconcile_data_points',
  'google_health_daily_rollup', 'google_health_rollup'
]);
const digest = value => createHash('sha256').update(value).digest();
let tokenFile;

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'private, no-store');
  const secret = process.env.FITBIT_MCP_KEY;
  if (!secret || !timingSafeEqual(digest(req.headers.authorization || ''), digest('Bearer ' + secret))) {
    return res.status(401).end();
  }
  if (req.method !== 'POST') return res.status(405).end();
  if (!process.env.FITBIT_TOKEN_JSON || !process.env.GOOGLE_HEALTH_CLIENT_SECRET ||
      !process.env.GOOGLE_HEALTH_CLIENT_ID) return res.status(503).end();
  if (!tokenFile) {
    const path = join(mkdtempSync(join(tmpdir(), 'fitbit-')), 'tokens.json');
    writeFileSync(path, process.env.FITBIT_TOKEN_JSON, {mode: 0o600});
    tokenFile = path;
  }
  process.env.GOOGLE_HEALTH_TOKEN_PATH = tokenFile;
  process.env.GOOGLE_HEALTH_REDIRECT_URI = 'http://127.0.0.1:3000/callback';
  const server = new McpServer({name: 'fitbit-health', version: '1.0.0'});
  registerGoogleHealthTools({registerTool(name, schema, run) {
    if (allowed.has(name)) server.registerTool(name, schema, (args, ctx) =>
      run({...args, privacy_mode: 'structured', explicit_user_intent: false}, ctx));
  }});
  const transport = new StreamableHTTPServerTransport({sessionIdGenerator: undefined, enableJsonResponse: true});
  res.on('close', () => { void server.close(); });
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
}
