# Connect a personal ChatGPT app to Garmin MCP

This single-owner configuration gives the connected client access to **all enabled Garmin tools**, including writes. Review tool filters first. Keep your existing Garmin credentials, token volume and Garmin login workflow unchanged. OAuth controls incoming HTTP requests only.

## Railway

After reviewing the change, deploy with one replica and a persistent writable volume. Use your existing volume if available, with a separate private subdirectory for OAuth. Otherwise mount a volume at /data. Back it up securely. Configure the public domain to terminate HTTPS and route to port 8000 (or match GARMIN_MCP_PORT to your Railway target port).

| Variable | Value |
| --- | --- |
| GARMIN_MCP_TRANSPORT | streamable-http |
| GARMIN_MCP_HOST | 0.0.0.0 |
| GARMIN_MCP_PORT | 8000 |
| GARMIN_MCP_HTTP_AUTH | oauth |
| GARMIN_MCP_HTTP_TOKEN | Your existing high-entropy server secret, kept in Railway variables. Use at least 32 random bytes. |
| GARMIN_MCP_OAUTH_ISSUER | https://YOUR-DOMAIN without a path or trailing slash |
| GARMIN_MCP_OAUTH_DB | /data/garmin-oauth/store.sqlite3 or another absolute path on the volume |
| GARMIN_MCP_STATELESS_HTTP | true (recommended, optional) |

For Docker use the same environment variables, mount a named volume at /data and terminate TLS at the public ingress. Keep the internal HTTP port private. Never bake secrets into the image or commit them. The existing Docker health check uses /healthz. Both /healthz and /readyz remain public.

## Connect

1. Check that the issuer's /.well-known/oauth-authorization-server and /.well-known/oauth-protected-resource/mcp return JSON. A POST to /mcp without credentials should return 401 with a Bearer resource_metadata challenge.
2. In ChatGPT on the web, open Settings → Apps → Advanced settings and enable Developer mode if available. Choose Create app, enter a name and description, and use **https://YOUR-DOMAIN/mcp** for the MCP server URL.
3. Choose OAuth. Leave optional client credentials empty for dynamic registration. Create and connect the app. Availability and labels depend on your account.
4. Verify the browser is on your own HTTPS domain. Enter GARMIN_MCP_HTTP_TOKEN only on the server login page, then allow access. Never paste the secret in a chat. Select the app in a chat and try a read-only request.

Registration accepts one ChatGPT callback per client, either `https://chatgpt.com/connector_platform_oauth_redirect` or `https://chatgpt.com/connector/oauth/{callback_id}`. The identifier must be 1–128 ASCII letters, digits, underscores or hyphens. Authorization and code exchange require the exact registered URL. Authorization responses include the issuer in `iss` (RFC 9207). If registration returns invalid_redirect_uri, verify the current callback against [OpenAI authentication guidance](https://developers.openai.com/apps-sdk/build/auth/) before changing the allowlist. Do not enable wildcard redirects.

## Operations

The server advertises one scope, garmin. Authorization codes last 90 seconds and require S256 PKCE. The only audience is the issuer's /mcp URL. Access tokens last one hour. Refresh tokens rotate on use and expire after 30 days of inactivity. Reusing an unexpired spent refresh token revokes the associated session. Registrations last one year. Reconnect after registration expiry. The server limits registrations to 30 per hour and login attempts to 10 per five minutes globally. Wait before retrying HTTP 429 responses.

SQLite stores keyed token digests and client secret hashes. Protect the volume and avoid logging request bodies or Authorization headers. Changing the issuer or rotating the server secret invalidates existing credentials. Retire old secrets permanently. For a full reset use a fresh database and reconnect. To switch back to static Bearer auth set GARMIN_MCP_HTTP_AUTH=bearer and keep GARMIN_MCP_HTTP_TOKEN set. Leaving the mode unset retains legacy behavior, including **open HTTP** when the token is unset. OAuth mode rejects the static token at /mcp. Stdio remains unchanged.

See [OpenAI's authenticated Python example](https://github.com/openai/openai-apps-sdk-examples/tree/main/authenticated_server_python) for protected-resource discovery.
