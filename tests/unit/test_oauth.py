import base64
import hashlib
import re
from urllib.parse import parse_qs, urlsplit

import pytest
from mcp.server.fastmcp import FastMCP
from starlette.testclient import TestClient

from garmin_mcp.oauth import OAuth, configure, CALLBACK

URL = "https://garmin.example"
SECRET = "server-test-only"
VERIFIER = "X" * 50


def server(path):
    auth = OAuth(URL, SECRET, path)
    app = FastMCP("test", host="0.0.0.0", stateless_http=True, **auth.options())
    auth.install(app)
    return TestClient(app.streamable_http_app(), base_url=URL, follow_redirects=False)


@pytest.mark.parametrize(
    "method", ["none", "client_secret_post", "client_secret_basic"]
)
@pytest.mark.parametrize(
    "callback", [CALLBACK, "https://chatgpt.com/connector/oauth/ab_C-d42"]
)
def test_flow(tmp_path, method, callback):
    other = "https://chatgpt.com/connector/oauth/another-id"
    path = tmp_path / "oauth.db"
    with server(path) as c:
        unauthorized = c.post("/mcp", headers={"Authorization": "Bearer " + SECRET})
        assert unauthorized.status_code == 401
        assert (
            URL + "/.well-known/oauth-protected-resource/mcp"
            in unauthorized.headers["www-authenticate"]
        )
        discovery = c.get("/.well-known/oauth-authorization-server").json()
        assert discovery["code_challenge_methods_supported"] == ["S256"]
        assert discovery["registration_endpoint"] == URL + "/register"
        for suffix in ["", "/mcp"]:
            metadata = c.get("/.well-known/oauth-protected-resource" + suffix).json()
            assert metadata["resource"] == URL + "/mcp"
            assert metadata["authorization_servers"] == [discovery["issuer"]]
        assert (
            c.post(
                "/register", json={"redirect_uris": [CALLBACK + ".evil"]}
            ).status_code
            == 400
        )
        registration = c.post(
            "/register",
            json={"redirect_uris": [callback], "token_endpoint_auth_method": method},
        ).json()
        assert registration.get("redirect_uris") == [callback], registration.get(
            "error"
        )
        assert discovery["authorization_response_iss_parameter_supported"] is True
        if method == "none":
            assert "client_secret_expires_at" not in registration
        else:
            assert registration["client_secret_expires_at"] == (
                registration["client_id_issued_at"] + 365 * 86400
            )
        cid = registration["client_id"]
        options = {"client_id": cid}
        headers = {}
        if method == "client_secret_post":
            options["client_secret"] = registration["client_secret"]
        if method == "client_secret_basic":
            headers["Authorization"] = (
                "Basic "
                + base64.b64encode(
                    (cid + ":" + registration["client_secret"]).encode()
                ).decode()
            )
        params = dict(
            response_type="code",
            client_id=cid,
            state="a+b",
            redirect_uri=callback,
            code_challenge_method="S256",
            code_challenge=base64.urlsafe_b64encode(
                hashlib.sha256(VERIFIER.encode()).digest()
            )
            .decode()
            .rstrip("="),
            resource=URL + "/mcp",
        )
        for bad in [
            dict(redirect_uri=other),
            dict(redirect_uri=callback + "/"),
            dict(resource=URL),
            dict(code_challenge_method="plain"),
            dict(scope="admin"),
        ]:
            assert c.get("/authorize", params=params | bad).status_code == 400
        page = c.get("/authorize", params=params)
        assert page.headers["referrer-policy"] == "strict-origin"
        csrf = re.search('name="csrf" value="([^"]+)"', page.text)[1]
        login = dict(secret=SECRET, csrf=csrf)

        def submit(data):
            return c.post("/login", data=data, headers={"Origin": URL})

        assert c.post("/login", data=login).status_code == 403
        for origin in ("null", "https://other.example"):
            rejected = c.post("/login", data=login, headers={"Origin": origin})
            assert rejected.status_code == 403
        assert submit(login | dict(secret="incorrect")).status_code == 403
        assert submit(login | dict(csrf="wrong")).status_code == 403
        result = submit(login)
        assert result.status_code == 303
        assert result.headers["referrer-policy"] == "no-referrer"
        assert result.headers["location"].startswith(callback + "?")
        query = parse_qs(urlsplit(result.headers["location"]).query)
        assert query["iss"] == [discovery["issuer"]]
        assert query["state"] == ["a+b"]
        exchange = options | dict(
            grant_type="authorization_code",
            code=query["code"][0],
            redirect_uri=callback,
            code_verifier=VERIFIER,
        )

        def token(data):
            return c.post("/token", data=data, headers=headers)

        assert token(exchange | dict(code_verifier="Y" * 50)).status_code == 400
        assert token(exchange | dict(redirect_uri=other)).status_code == 400
        assert token(exchange | dict(resource=URL)).status_code == 400
        tokens = token(exchange).json()
        assert token(exchange).status_code == 400
    with server(path) as c:
        auth = {
            "Authorization": "Bearer " + tokens["access_token"],
            "Accept": "application/json, text/event-stream",
        }
        assert (
            c.post(
                "/mcp",
                headers=auth,
                json=dict(
                    jsonrpc="2.0",
                    id=1,
                    method="initialize",
                    params=dict(
                        protocolVersion="2025-03-26",
                        capabilities={},
                        clientInfo=dict(name="test", version="1"),
                    ),
                ),
            ).status_code
            == 200
        )
        refresh = options | dict(
            grant_type="refresh_token", refresh_token=tokens["refresh_token"]
        )
        rotated = token(refresh).json()
        assert rotated["refresh_token"] != tokens["refresh_token"]
        assert token(refresh).status_code == 400
        assert (
            token(refresh | dict(refresh_token=rotated["refresh_token"])).status_code
            == 400
        )
        assert c.post("/mcp", headers=auth).status_code == 401
        for raw in [
            SECRET,
            tokens["access_token"],
            tokens["refresh_token"],
            rotated["refresh_token"],
            query["code"][0],
        ]:
            assert raw.encode() not in path.read_bytes()
        assert path.stat().st_mode & 0o777 == 0o600


def test_fail_closed(monkeypatch):
    for mode in ["oauth", "typo", "bearer"]:
        monkeypatch.setenv("GARMIN_MCP_HTTP_AUTH", mode)
        with pytest.raises(ValueError):
            configure("streamable-http", None)
        assert configure("stdio", None) is None


async def test_expiry_and_binding(tmp_path, monkeypatch):
    from garmin_mcp import oauth

    path = tmp_path / "store.db"
    auth = OAuth(URL, SECRET, path)
    with auth.transaction() as db:
        access = auth.issue(db, "access", {"client_id": "test"}, 60)
    assert await auth.verify_token(access)
    assert not await OAuth(URL, "rotated", path).verify_token(access)
    assert not await OAuth("https://other.example", SECRET, path).verify_token(access)
    later = oauth.time.time() + 61
    monkeypatch.setattr(oauth.time, "time", lambda: later)
    assert not await auth.verify_token(access)


def test_registration_limit(tmp_path):
    with server(tmp_path / "store.db") as client:
        for index in range(31):
            response = client.post("/register", json={"redirect_uris": [CALLBACK]})
            assert response.status_code == (201 if index < 30 else 429)


def test_registration_logs_field_without_values(tmp_path, caplog):
    with server(tmp_path / "store.db") as client:
        for field, value in [
            ("redirect_uris", ["https://example.org/private-value"]),
            ("grant_types", ["private-value"]),
            ("scope", "private-value"),
        ]:
            caplog.clear()
            data = {"redirect_uris": [CALLBACK], field: value}
            assert client.post("/register", json=data).status_code == 400
            assert field in caplog.text
            assert "private-value" not in caplog.text


def test_reject_unsafe_callbacks(tmp_path):
    base = "https://chatgpt.com/connector/oauth/"
    with server(tmp_path / "store.db") as client:
        for redirects in [
            [base + part]
            for part in ("", "..", "abc/def", "abc?x=1", "abc#frag", "a%2Fb", "a" * 129)
        ] + [
            ["https://chatgpt.com.example.org/connector/oauth/id"],
            ["https://chatgpt.com@example.org/connector/oauth/id"],
            ["http://chatgpt.com/connector/oauth/id"],
            [CALLBACK, base + "id"],
            [None],
        ]:
            result = client.post("/register", json={"redirect_uris": redirects})
            assert result.status_code == 400
            assert result.json()["error"] == "invalid_redirect_uri"
