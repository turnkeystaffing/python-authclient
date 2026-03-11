"""Mock OAuth2 development server for local testing.

Provides /token and /introspect endpoints with in-memory token storage.
Run standalone: python -m authclient.devserver.server
"""

from __future__ import annotations

import logging
import secrets
import time
from dataclasses import dataclass, field

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse

logger = logging.getLogger(__name__)


@dataclass
class User:
    """Pre-configured user identity."""

    name: str
    email: str
    scope: str


@dataclass
class DevServerConfig:
    """Configuration for the development OAuth server."""

    client_id: str = "dev"
    client_secret: str = "dev"
    users: list[User] = field(default_factory=list)
    token_ttl: int = 3600  # seconds


@dataclass
class _StoredToken:
    token: str
    sub: str
    scope: str
    email: str
    username: str
    client_id: str
    expires_at: float


def parse_users_env(raw: str) -> list[User]:
    """Parse users from env var format: 'name|email|scopes;name2|email2|scopes2'."""
    users = []
    for entry in raw.split(";"):
        entry = entry.strip()
        if not entry:
            continue
        parts = entry.split("|")
        if len(parts) != 3:
            logger.warning("skipping malformed user entry: %s", entry)
            continue
        users.append(User(name=parts[0], email=parts[1], scope=parts[2]))
    return users


def create_dev_server(config: DevServerConfig | None = None) -> FastAPI:
    """Create a FastAPI dev server app."""
    cfg = config or DevServerConfig()
    app = FastAPI(title="AuthClient Dev Server")
    tokens: dict[str, _StoredToken] = {}

    def _check_basic_auth(request: Request) -> None:
        import base64

        auth = request.headers.get("authorization", "")
        if not auth.startswith("Basic "):
            raise HTTPException(401, "missing basic auth")
        try:
            decoded = base64.b64decode(auth[6:]).decode()
            cid, csecret = decoded.split(":", 1)
        except Exception:
            raise HTTPException(401, "invalid basic auth")
        if cid != cfg.client_id or csecret != cfg.client_secret:
            raise HTTPException(401, "invalid credentials")

    @app.post("/token")
    async def issue_token(request: Request) -> JSONResponse:
        _check_basic_auth(request)
        form = await request.form()
        grant_type = form.get("grant_type", "")

        if grant_type == "client_credentials":
            requested_scope = str(form.get("scope", ""))
            # Find matching user by scope or use first user
            user = _find_user_by_scope(cfg.users, requested_scope)
            sub = user.name if user else cfg.client_id
            scope = user.scope if user else requested_scope
            email = user.email if user else ""
            username = user.name if user else ""

        elif grant_type == "password":
            uname = str(form.get("username", ""))
            user = _find_user_by_name(cfg.users, uname)
            if user is None:
                raise HTTPException(400, f"unknown user: {uname}")
            sub = user.name
            scope = user.scope
            email = user.email
            username = user.name

        else:
            raise HTTPException(400, f"unsupported grant_type: {grant_type}")

        access_token = secrets.token_urlsafe(32)
        stored = _StoredToken(
            token=access_token,
            sub=sub,
            scope=scope,
            email=email,
            username=username,
            client_id=cfg.client_id,
            expires_at=time.time() + cfg.token_ttl,
        )
        tokens[access_token] = stored

        return JSONResponse({
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": cfg.token_ttl,
            "scope": scope,
        })

    @app.post("/introspect")
    async def introspect_token(request: Request) -> JSONResponse:
        _check_basic_auth(request)
        form = await request.form()
        token_value = str(form.get("token", ""))

        stored = tokens.get(token_value)
        if stored is None or stored.expires_at <= time.time():
            return JSONResponse({"active": False})

        return JSONResponse({
            "active": True,
            "sub": stored.sub,
            "scope": stored.scope,
            "email": stored.email,
            "username": stored.username,
            "client_id": stored.client_id,
            "exp": int(stored.expires_at),
        })

    @app.get("/", response_class=HTMLResponse)
    async def dashboard() -> str:
        user_rows = ""
        for u in cfg.users:
            user_rows += f"<tr><td>{u.name}</td><td>{u.email}</td><td>{u.scope}</td></tr>\n"

        return f"""<!DOCTYPE html>
<html>
<head><title>AuthClient Dev Server</title></head>
<body>
<h1>AuthClient Dev Server</h1>
<h2>Users</h2>
<table border="1">
<tr><th>Name</th><th>Email</th><th>Scopes</th></tr>
{user_rows}
</table>
<h2>Example: Get Token</h2>
<pre>
curl -X POST http://localhost:PORT/token \\
  -u {cfg.client_id}:{cfg.client_secret} \\
  -d "grant_type=client_credentials&scope=admin"
</pre>
<h2>Example: Introspect</h2>
<pre>
curl -X POST http://localhost:PORT/introspect \\
  -u {cfg.client_id}:{cfg.client_secret} \\
  -d "token=YOUR_TOKEN"
</pre>
</body>
</html>"""

    return app


def _find_user_by_scope(users: list[User], scope: str) -> User | None:
    if not scope:
        return users[0] if users else None
    requested = set(scope.split())
    for u in users:
        user_scopes = set(u.scope.split())
        if requested <= user_scopes:
            return u
    return users[0] if users else None


def _find_user_by_name(users: list[User], name: str) -> User | None:
    for u in users:
        if u.name == name:
            return u
    return None


if __name__ == "__main__":
    import os
    import uvicorn

    port = int(os.environ.get("DEV_AUTH_PORT", "9091"))
    client_id = os.environ.get("DEV_AUTH_CLIENT_ID", "dev")
    client_secret = os.environ.get("DEV_AUTH_CLIENT_SECRET", "dev")
    users_env = os.environ.get(
        "DEV_AUTH_USERS", "admin|admin@dev.local|admin openid profile email"
    )

    config = DevServerConfig(
        client_id=client_id,
        client_secret=client_secret,
        users=parse_users_env(users_env),
    )

    app = create_dev_server(config)
    uvicorn.run(app, host="0.0.0.0", port=port)
