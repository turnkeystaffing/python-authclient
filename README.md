# authclient

Python library for OAuth token validation and acquisition, built for FastAPI.

Provides:
- **JWKS Validator** — local JWT validation using remote JWKS keys with background refresh
- **Introspection Client** — RFC 7662 token introspection with caching and optional JWKS fallback
- **Token Provider** — OAuth `client_credentials` token acquisition with proactive refresh
- **FastAPI Middleware** — `Depends()`-based auth and scope checking
- **OpenTelemetry** — tracing and metrics decorators
- **Dev Server** — mock OAuth2 server for local development

Ported from [go-authclient](https://github.com/turnkeystaffing/go-authclient).

## Installation

```bash
pip install authclient
```

With extras:

```bash
pip install authclient[fastapi]      # FastAPI middleware
pip install authclient[redis]        # Redis introspection cache
pip install authclient[otel]         # OpenTelemetry instrumentation
pip install authclient[all]          # Everything
```

Requires Python 3.11+.

## Quick Start

### JWKS Validation

Validates JWT tokens locally using keys fetched from a JWKS endpoint. Keys are cached and refreshed in the background (default: every 5 minutes). Only RS256, RS384, RS512 algorithms are allowed.

```python
from authclient import JWKSValidator, JWKSValidatorConfig, JWKSConfig

validator = JWKSValidator(JWKSValidatorConfig(
    issuer="https://auth.example.com",
    jwks=JWKSConfig(
        url="https://auth.example.com/.well-known/jwks.json",
        refresh_interval=300,  # seconds, default: 300
        http_timeout=10,       # seconds, default: 10
    ),
    audience=["my-api"],  # required
))

claims = await validator.validate_token(token)
print(claims.client_id, claims.scopes)
```

### Introspection

Validates tokens by calling an RFC 7662 introspection endpoint. Supports caching (in-memory or Redis) and an optional JWKS fallback for network errors.

```python
from authclient import (
    IntrospectionClient,
    IntrospectionClientConfig,
    InMemoryCache,
)

client = IntrospectionClient(IntrospectionClientConfig(
    introspection_url="https://auth.example.com/introspect",
    client_id="my-service",
    client_secret="secret",
    cache=InMemoryCache(max_size=1000),  # optional
    cache_ttl=300,                       # seconds, default: 300
    fallback_validator=validator,        # optional, JWKS fallback on network errors
    http_timeout=10,                     # seconds, default: 10
))

# As TokenValidator (raises TokenInactiveError if not active)
claims = await client.validate_token(token)

# Raw introspection response
response = await client.introspect(token)
print(response.active, response.scopes())
```

#### Redis Cache

For multi-worker or multi-replica deployments, use Redis instead of in-memory cache:

```python
from redis.asyncio import Redis
from authclient.cache_redis import RedisIntrospectionCache

redis_client = Redis.from_url("redis://localhost:6379")
cache = RedisIntrospectionCache(redis_client)

client = IntrospectionClient(IntrospectionClientConfig(
    introspection_url="https://auth.example.com/introspect",
    client_id="my-service",
    client_secret="secret",
    cache=cache,
))
```

### Token Provider

Acquires tokens using the `client_credentials` grant. Caches the token in memory and proactively refreshes it at 80% of its lifetime.

```python
from authclient import OAuthTokenProvider, OAuthTokenProviderConfig

provider = OAuthTokenProvider(OAuthTokenProviderConfig(
    client_id="my-service",
    client_secret="secret",
    token_url="https://auth.example.com/token",
    scopes="read write",  # optional
))

access_token = await provider.token()

# When shutting down
await provider.close()
```

## FastAPI Integration

### Bearer Auth

`BearerAuth` is a FastAPI dependency that extracts the Bearer token from the `Authorization` header, validates it, and returns `Claims`:

```python
from fastapi import FastAPI, Depends
from authclient import Claims
from authclient.middleware import BearerAuth

app = FastAPI()
auth = BearerAuth(validator)  # any TokenValidator: JWKSValidator, IntrospectionClient, etc.

@app.get("/protected")
async def protected(claims: Claims = Depends(auth)):
    return {"client": claims.client_id, "scopes": claims.scopes}
```

Returns RFC 6750 error responses:
- `401` with `WWW-Authenticate` header for missing/invalid tokens
- JSON body: `{"error": "invalid_token", "error_description": "..."}`

### Scope Checking

Chain scope dependencies after `BearerAuth`:

```python
from authclient.middleware import RequireScope, RequireAnyScope

# Require a specific scope
@app.get("/admin")
async def admin(
    claims: Claims = Depends(auth),
    _=Depends(RequireScope("admin")),
):
    return {"admin": True}

# Require any of several scopes
@app.get("/items")
async def items(
    claims: Claims = Depends(auth),
    _=Depends(RequireAnyScope(["items:read", "admin"])),
):
    return {"items": []}
```

Returns `403 Forbidden` with `insufficient_scope` error if the required scope is missing.

### Noop Auth (Development)

Skip authentication during local development:

```python
from authclient.middleware import NoopAuth, NoopScope
from authclient import Claims

# Returns default claims without validating any token
dev_auth = NoopAuth(Claims(client_id="dev", scopes=["admin"]))
dev_scope = NoopScope()

@app.get("/protected")
async def protected(claims: Claims = Depends(dev_auth)):
    ...
```

### Custom Error Handler

```python
from fastapi import Request, HTTPException

def custom_error(request: Request, exc: Exception) -> HTTPException:
    return HTTPException(status_code=401, detail=str(exc))

auth = BearerAuth(validator, error_handler=custom_error)
```

## Context Propagation

Claims are stored in `contextvars` after validation, accessible anywhere in the request lifecycle:

```python
from authclient import get_claims

def some_service_function():
    claims = get_claims()
    if claims:
        print(claims.client_id)
```

## Scope Helpers

Standalone scope checking, usable outside middleware:

```python
from authclient import has_scope, has_any_scope

has_scope(claims, "admin")                    # exact match
has_any_scope(claims, "read", "write")        # any match
```

## Claims

The `Claims` dataclass contains all validated token information:

```python
@dataclass
class Claims:
    issuer: str
    subject: str
    audience: list[str]
    expires_at: datetime | None
    not_before: datetime | None
    issued_at: datetime | None
    jwt_id: str
    client_id: str       # OAuth client (mandatory for JWKS)
    scopes: list[str]
    user_id: str          # From subject
    email: str            # From introspection
    username: str         # From introspection
    grant_type: str       # Token grant type (e.g. "client_credentials")
    auth_time: int        # Unix timestamp of user authentication (0 if absent)
```

### Step-up Authentication

Use `authenticated_within()` to require recent credential proof for sensitive operations.
Tokens issued via `client_credentials` have no `auth_time` and will always return `False`.

```python
from datetime import timedelta

# Default: 15 minutes
if not claims.authenticated_within():
    raise HTTPException(403, "recent authentication required")

# Custom window
if not claims.authenticated_within(timedelta(minutes=5)):
    raise HTTPException(403, "recent authentication required")
```

## OpenTelemetry

Wrap any validator or introspector with OTel instrumentation:

```python
from authclient.otel import InstrumentedValidator, InstrumentedIntrospector

# Adds spans + counter + histogram
instrumented = InstrumentedValidator(validator)

# Adds spans only
instrumented_introspector = InstrumentedIntrospector(client)
```

Metrics recorded:
- `authclient.validate_token.total` — counter with `result` and `error_type` labels
- `authclient.validate_token.duration` — histogram in milliseconds

Span attributes: `authclient.validation.result`, `authclient.claims.client_id`, `authclient.claims.scope_count`, `authclient.validation.error_type`.

## Dev Server

A mock OAuth2 server for local development with `/token`, `/introspect`, and a dashboard at `/`.

### Run standalone

```bash
python -m authclient.devserver.server
```

Environment variables:

| Variable | Default |
|---|---|
| `DEV_AUTH_PORT` | `9091` |
| `DEV_AUTH_CLIENT_ID` | `dev` |
| `DEV_AUTH_CLIENT_SECRET` | `dev` |
| `DEV_AUTH_USERS` | `admin\|admin@dev.local\|admin openid profile email` |

Users format: `name|email|scopes;name2|email2|scopes2`

### Embed in your app

```python
from authclient.devserver.server import create_dev_server, DevServerConfig, User

dev_app = create_dev_server(DevServerConfig(
    client_id="dev",
    client_secret="dev",
    users=[
        User(name="admin", email="admin@dev.local", scope="admin openid"),
        User(name="reader", email="reader@dev.local", scope="read"),
    ],
))
```

### Get a token

```bash
curl -X POST http://localhost:9091/token \
  -u dev:dev \
  -d "grant_type=client_credentials&scope=admin"
```

### Introspect a token

```bash
curl -X POST http://localhost:9091/introspect \
  -u dev:dev \
  -d "token=YOUR_TOKEN"
```

## Error Hierarchy

All errors inherit from `AuthClientError`:

```
AuthClientError
├── TokenOversizedError          # Token > 4096 bytes
├── TokenMalformedError          # JWT parse failure
├── TokenExpiredError            # exp in the past
├── TokenNotYetValidError        # nbf in the future
├── TokenUnverifiableError       # Invalid signature
├── AlgorithmNotAllowedError     # Not RS256/384/512
├── MissingClientIDError         # Empty client_id claim
├── TokenInvalidError            # General validation failure
│   └── TokenInactiveError       # Introspection: active=false
├── IntrospectionError           # Network/transport failure
│   ├── IntrospectionRejectedError  # HTTP non-200
│   └── IntrospectionParseError     # Unparseable response
└── TokenProviderClosedError     # token() after close()
```

## Caching Notes

| Setup | InMemoryCache | RedisIntrospectionCache |
|---|---|---|
| Single worker (typical async FastAPI) | Works fine | Works fine |
| Multiple workers (`--workers N`) | Separate cache per worker | Shared |
| Multiple replicas (k8s) | Not shared | Shared |

FastAPI is async — a single worker handles many concurrent requests via the event loop. `InMemoryCache` is sufficient for most deployments.
