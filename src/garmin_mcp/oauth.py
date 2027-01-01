"""Single-owner OAuth server for the streamable HTTP transport."""

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import parse_qsl, urlencode

from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse

logger = logging.getLogger(__name__)
CLIENT_TTL = 365 * 86400
SCOPE = "garmin"
CALLBACK = "https://chatgpt.com/connector_platform_oauth_redirect"
CONNECTOR_CALLBACK = re.compile(
    r"https://chatgpt\.com/connector/oauth/[A-Za-z0-9_-]{1,128}"
)
COOKIE = "__Host-garmin"
HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'none'; form-action 'self' https://chatgpt.com; frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
}
ACCESS = 3600
MONTH = 30 * 86400


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def error(name="invalid_request", status=400):
    return JSONResponse({"error": name}, status, headers=HEADERS)


async def payload(request, media="application/x-www-form-urlencoded"):
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != media:
        return {}
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > 16384:
            return {}
        body.extend(chunk)
    try:
        if media == "application/json":
            obj = json.loads(body)
            return obj if isinstance(obj, dict) else {}
        pairs = parse_qsl(body.decode(), keep_blank_values=True, max_num_fields=32)
        if len(pairs) == len(dict(pairs)):
            return dict(pairs)
    except (ValueError, RecursionError):
        pass
    return {}


class OAuth:
    def __init__(self, origin, secret, path):
        if (
            not re.fullmatch(r"https://[a-z0-9][a-z0-9.-]*(?::[0-9]+)?", origin)
            or not secret
            or not Path(path).is_absolute()
        ):
            raise ValueError(
                "OAuth requires GARMIN_MCP_OAUTH_ISSUER (HTTPS origin), GARMIN_MCP_HTTP_TOKEN and absolute GARMIN_MCP_OAUTH_DB"
            )
        self.origin = origin
        self.resource = origin + "/mcp"
        # FastMCP serializes a root issuer with a trailing slash. Discovery
        # must use that exact identifier, while browser Origin has no slash.
        self.settings = AuthSettings(
            issuer_url=self.origin,
            resource_server_url=self.resource,
            validate_token_resource=True,
            required_scopes=[SCOPE],
        )
        self.secret = secret.encode()
        self.path = Path(path)
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path.touch(mode=0o600, exist_ok=True)
        self.path.chmod(0o600)
        with self.transaction() as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS grants(kind TEXT, hash TEXT PRIMARY KEY, expires INTEGER, data TEXT)"
            )
            db.execute("CREATE INDEX IF NOT EXISTS expiry ON grants(expires)")

    @contextmanager
    def transaction(self):
        db = sqlite3.connect(self.path)
        try:
            with db:
                db.execute("BEGIN IMMEDIATE")
                yield db
        finally:
            db.close()

    def key(self, value):
        # Rotating the owner secret also invalidates existing credentials.
        return hmac.digest(
            self.secret, (self.origin + "\0" + value).encode(), "sha256"
        ).hex()

    def issue(self, db, kind, data, ttl, *, issued_at=None):
        if issued_at is None:
            issued_at = int(time.time())
        token = secrets.token_urlsafe(32)
        db.execute(
            "INSERT INTO grants VALUES(?,?,?,?)",
            (kind, self.key(token), issued_at + ttl, json.dumps(data)),
        )
        return token

    def lookup(self, db, kind, token):
        row = db.execute(
            "SELECT data FROM grants WHERE kind=? AND hash=? AND expires>?",
            (kind, self.key(token), int(time.time())),
        ).fetchone()
        return json.loads(row[0]) if row else None

    def limit(self, db, kind, count, seconds):
        db.execute("DELETE FROM grants WHERE expires<=?", (int(time.time()),))
        if (
            db.execute("SELECT count(*) FROM grants WHERE kind=?", (kind,)).fetchone()[
                0
            ]
            >= count
        ):
            return True
        self.issue(db, kind, {}, seconds)
        return False

    async def verify_token(self, token):
        if not re.fullmatch("[A-Za-z0-9_-]{43}", token):
            return None
        with self.transaction() as db:
            grant = self.lookup(db, "access", token)
            if grant:
                return AccessToken(
                    token=token,
                    client_id=grant["client_id"],
                    scopes=[SCOPE],
                    resource=self.resource,
                    subject="owner",
                )

    def options(self):
        return dict(auth=self.settings, token_verifier=self)

    def install(self, app):
        for path, method, handler in [
            ("/.well-known/oauth-authorization-server", "GET", self.discovery),
            ("/.well-known/oauth-protected-resource", "GET", self.metadata),
            ("/register", "POST", self.register),
            ("/authorize", "GET", self.authorize),
            ("/login", "POST", self.login),
            ("/token", "POST", self.token),
        ]:
            app.custom_route(path, methods=[method])(handler)

    async def metadata(self, request):
        return JSONResponse(
            dict(
                resource=self.resource,
                authorization_servers=[str(self.settings.issuer_url)],
                scopes_supported=[SCOPE],
                bearer_methods_supported=["header"],
            )
        )

    async def discovery(self, request):
        return JSONResponse(
            dict(
                issuer=str(self.settings.issuer_url),
                authorization_endpoint=self.origin + "/authorize",
                registration_endpoint=self.origin + "/register",
                token_endpoint=self.origin + "/token",
                authorization_response_iss_parameter_supported=True,
                response_types_supported=["code"],
                grant_types_supported=["authorization_code", "refresh_token"],
                code_challenge_methods_supported=["S256"],
                scopes_supported=[SCOPE],
                token_endpoint_auth_methods_supported=[
                    "none",
                    "client_secret_post",
                    "client_secret_basic",
                ],
            )
        )

    async def register(self, request):
        data = await payload(request, "application/json")
        redirects = data.get("redirect_uris")
        if (
            not isinstance(redirects, list)
            or len(redirects) != 1
            or not isinstance(redirects[0], str)
            or (
                redirects[0] != CALLBACK
                and not CONNECTOR_CALLBACK.fullmatch(redirects[0])
            )
        ):
            logger.warning("OAuth registration rejected: redirect_uris")
            return error("invalid_redirect_uri")
        method = data.get("token_endpoint_auth_method", "client_secret_basic")
        if data.get("response_types", ["code"]) != ["code"] or data.get(
            "grant_types", ["authorization_code"]
        ) not in (
            ["authorization_code"],
            ["authorization_code", "refresh_token"],
            ["refresh_token", "authorization_code"],
        ):
            logger.warning("OAuth registration rejected: response_types or grant_types")
            return error("invalid_client_metadata")
        if (
            method not in ("none", "client_secret_post", "client_secret_basic")
            or data.get("scope", SCOPE) != SCOPE
        ):
            logger.warning(
                "OAuth registration rejected: token_endpoint_auth_method or scope"
            )
            return error("invalid_client_metadata")
        client = {"method": method, "redirect_uri": redirects[0]}
        result = dict(
            redirect_uris=redirects,
            token_endpoint_auth_method=method,
            scope=SCOPE,
            grant_types=["authorization_code", "refresh_token"],
            response_types=["code"],
        )
        if method != "none":
            result["client_secret"] = secrets.token_urlsafe(32)
            client["hash"] = digest(result["client_secret"])
        with self.transaction() as db:
            if self.limit(db, "registration", 30, 3600):
                return error("temporarily_unavailable", 429)
            issued_at = int(time.time())
            result["client_id"] = self.issue(
                db, "client", client, CLIENT_TTL, issued_at=issued_at
            )
            result["client_id_issued_at"] = issued_at
            if method != "none":
                result["client_secret_expires_at"] = issued_at + CLIENT_TTL
        return JSONResponse(result, 201, headers=HEADERS)

    async def authorize(self, request):
        q = request.query_params
        if (
            len(q.multi_items()) != len(q)
            or q.get("response_type") != "code"
            or q.get("resource", self.resource) != self.resource
            or q.get("scope", SCOPE) != SCOPE
            or q.get("code_challenge_method") != "S256"
            or not re.fullmatch("[A-Za-z0-9_-]{43}", q.get("code_challenge", ""))
            or len(q.get("state", "")) > 2048
        ):
            return error()
        with self.transaction() as db:
            client = self.lookup(db, "client", q.get("client_id", ""))
            if not client:
                return error("invalid_client")
            # Registrations made before per-connector callbacks used only CALLBACK.
            redirect_uri = client.get("redirect_uri", CALLBACK)
            if q.get("redirect_uri") != redirect_uri:
                return error()
            if self.limit(db, "authorization", 100, 300):
                return error("temporarily_unavailable", 429)
            csrf = secrets.token_urlsafe(32)
            ticket = self.issue(
                db,
                "pending",
                dict(
                    client_id=q["client_id"],
                    redirect_uri=redirect_uri,
                    challenge=q["code_challenge"],
                    state=q.get("state"),
                    csrf=csrf,
                ),
                300,
            )
        page = HTMLResponse(
            f"""<!doctype html><meta name="viewport" content="width=device-width">
        <title>Connect Garmin to ChatGPT</title><h1>Connect Garmin to ChatGPT</h1>
        <p>Allow ChatGPT to read and modify your Garmin data using all enabled tools.</p>
        <form action="/login" method="post"><input type="hidden" name="csrf" value="{csrf}">
        <label>Server secret (not your Garmin password) <input required type="password" name="secret"></label>
        <button>Allow access</button></form>""",
            # no-referrer makes browsers send Origin: null on a form POST.
            # Send only the origin, never the authorization URL or query.
            headers={**HEADERS, "Referrer-Policy": "strict-origin"},
        )
        page.set_cookie(
            COOKIE, ticket, max_age=300, secure=True, httponly=True, samesite="lax"
        )
        return page

    async def login(self, request):
        data = await payload(request)
        ticket = request.cookies.get(COOKIE, "")
        with self.transaction() as db:
            grant = self.lookup(db, "pending", ticket)
            if (
                not grant
                or request.headers.get("origin") != self.origin
                or grant.pop("csrf") != data.get("csrf")
            ):
                return error("access_denied", 403)
            if self.limit(db, "attempt", 10, 300):
                return error("temporarily_unavailable", 429)
            if not hmac.compare_digest(self.secret, data.get("secret", "").encode()):
                return error("access_denied", 403)
            db.execute("DELETE FROM grants WHERE hash=?", (self.key(ticket),))
            state = grant.pop("state")
            params = {
                "code": self.issue(db, "code", grant, 90),
                "iss": str(self.settings.issuer_url),
            }
            if state is not None:
                params["state"] = state
        response = RedirectResponse(
            grant.get("redirect_uri", CALLBACK) + "?" + urlencode(params),
            303,
            headers=HEADERS,
        )
        response.delete_cookie(COOKIE, secure=True, httponly=True)
        return response

    async def token(self, request):
        data = await payload(request)
        if data.get("resource", self.resource) != self.resource:
            return error("invalid_target")
        if data.get("scope", SCOPE) != SCOPE:
            return error("invalid_scope")
        cid = data.get("client_id", "")
        secret = data.get("client_secret", "")
        method = "client_secret_post" if "client_secret" in data else "none"
        if "authorization" in request.headers:
            scheme, _, value = request.headers["authorization"].partition(" ")
            if scheme.lower() != "basic" or "client_secret" in data:
                return error("invalid_client", 401)
            try:
                cid, secret = (
                    base64.b64decode(value, validate=True).decode("ascii").split(":", 1)
                )
            except ValueError:
                return error("invalid_client", 401)
            if data.get("client_id", cid) != cid:
                return error("invalid_client", 401)
            method = "client_secret_basic"
        with self.transaction() as db:
            client = self.lookup(db, "client", cid)
            if (
                not client
                or method != client["method"]
                or (
                    "hash" in client
                    and not hmac.compare_digest(digest(secret), client["hash"])
                )
            ):
                return error("invalid_client", 401)
            kind = {"authorization_code": "code", "refresh_token": "refresh_token"}.get(
                data.get("grant_type")
            )
            if not kind:
                return error("unsupported_grant_type")
            value = data.get(kind, "")
            grant = self.lookup(db, kind, value)
            if not grant and kind == "refresh_token":
                # A spent refresh token means someone may have stolen its successor.
                spent = self.lookup(db, "spent", value)
                if spent and spent["client_id"] == cid:
                    db.execute(
                        "DELETE FROM grants WHERE json_extract(data, '$.family')=?",
                        (spent["family"],),
                    )
            if not grant or grant["client_id"] != cid:
                return error("invalid_grant")
            if kind == "code":
                verifier = data.get("code_verifier", "")
                redirect_uri = grant.get("redirect_uri", CALLBACK)
                if data.get("redirect_uri") != redirect_uri or not re.fullmatch(
                    r"[a-zA-Z0-9._~-]{43,128}", verifier
                ):
                    return error("invalid_grant")
                challenge = (
                    base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
                    .decode()
                    .rstrip("=")
                )
                if not hmac.compare_digest(grant["challenge"], challenge):
                    return error("invalid_grant")
                db.execute("DELETE FROM grants WHERE hash=?", (self.key(value),))
                owner = {"client_id": cid, "family": secrets.token_urlsafe(24)}
            else:
                db.execute(
                    "UPDATE grants SET kind='spent' WHERE hash=?", (self.key(value),)
                )
                owner = grant
            return JSONResponse(
                dict(
                    access_token=self.issue(db, "access", owner, ACCESS),
                    refresh_token=self.issue(db, "refresh_token", owner, MONTH),
                    expires_in=ACCESS,
                    token_type="Bearer",  # noqa: S106 - OAuth token type, public constant
                    scope=SCOPE,
                ),
                headers=HEADERS,
            )


def configure(transport, secret):
    mode = os.getenv("GARMIN_MCP_HTTP_AUTH", "").strip().lower()
    if transport == "stdio" or not mode:
        return None
    if mode == "bearer" and secret:
        return None
    if mode != "oauth" or transport != "streamable-http":
        raise ValueError(
            "Use bearer with GARMIN_MCP_HTTP_TOKEN or oauth with streamable-http"
        )
    return OAuth(
        os.getenv("GARMIN_MCP_OAUTH_ISSUER", "").rstrip("/"),
        secret,
        os.getenv("GARMIN_MCP_OAUTH_DB", ""),
    )
