# private-fitbit-mcp

A private MCP server (Vercel function) that exposes read-only Fitbit / Google Health tools.

## Authentication

`/api/mcp` accepts either:

- **An OAuth 2.1 access token.** This is how ChatGPT web, mobile and desktop connect.
  The server is its own authorization server.
- **The legacy static key**, `Authorization: Bearer $FITBIT_MCP_KEY`. Kept for older clients.

OAuth endpoints (routed by `vercel.json` to `api/oauth.js`):

| Path | Purpose |
| --- | --- |
| `/.well-known/oauth-protected-resource/api/mcp` | Protected Resource Metadata (RFC 9728) |
| `/.well-known/oauth-authorization-server` | Authorization Server Metadata (RFC 8414) |
| `/register` | Dynamic Client Registration (RFC 7591) |
| `/authorize` | Owner login page. Enter the owner key once to approve an app. |
| `/token` | Authorization code with PKCE (S256), and refresh token |

The server keeps no state. Client IDs, codes and tokens are HMAC-signed.
Access tokens last 1 hour. Refresh tokens last 90 days and renew on every use.

## Environment variables

| Name | Required | Meaning |
| --- | --- | --- |
| `FITBIT_MCP_KEY` | yes | Legacy bearer key. Also the owner key on the login page and the signing secret, unless the two optional variables below are set. |
| `FITBIT_TOKEN_JSON`, `GOOGLE_HEALTH_CLIENT_ID`, `GOOGLE_HEALTH_CLIENT_SECRET` | yes | Fitbit / Google Health access, unchanged. |
| `OWNER_PASSWORD` | no | Separate password for the `/authorize` page. |
| `OAUTH_SIGNING_SECRET` | no | Separate signing secret. Change it to revoke every OAuth client and token. |
| `OAUTH_REDIRECT_HOSTS` | no | Comma-separated hosts that apps may redirect back to. Default: `chatgpt.com,chat.openai.com,platform.openai.com,localhost,127.0.0.1,[::1]`. |
| `PUBLIC_BASE_URL` | no | Override the public origin, for example `https://private-fitbit-mcp.vercel.app`. |
