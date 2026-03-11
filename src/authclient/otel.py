"""OpenTelemetry instrumentation for token validation and introspection."""

from __future__ import annotations

import time
from typing import Any

from authclient.errors import classify_error
from authclient.interfaces import TokenValidator, Introspector
from authclient.models import Claims, IntrospectionResponse

try:
    from opentelemetry import trace, metrics
    from opentelemetry.trace import StatusCode

    _HAS_OTEL = True
except ImportError:
    _HAS_OTEL = False


def _require_otel() -> None:
    if not _HAS_OTEL:
        raise ImportError(
            "OpenTelemetry is required. Install with: pip install authclient[otel]"
        )


class InstrumentedValidator:
    """Decorator that adds OTel tracing and metrics to a TokenValidator.

    Creates spans and records counters/histograms for validate_token calls.
    """

    def __init__(
        self,
        inner: TokenValidator,
        *,
        tracer_provider: Any = None,
        meter_provider: Any = None,
    ) -> None:
        _require_otel()
        self._inner = inner

        tp = tracer_provider or trace.get_tracer_provider()
        mp = meter_provider or metrics.get_meter_provider()

        self._tracer = tp.get_tracer("authclient")
        meter = mp.get_meter("authclient")

        self._counter = meter.create_counter(
            "authclient.validate_token.total",
            description="Total token validation calls",
        )
        self._histogram = meter.create_histogram(
            "authclient.validate_token.duration",
            unit="ms",
            description="Token validation duration",
        )

    async def validate_token(self, token: str) -> Claims:
        with self._tracer.start_as_current_span("authclient.validate_token") as span:
            start = time.monotonic()
            try:
                claims = await self._inner.validate_token(token)
            except Exception as exc:
                elapsed_ms = (time.monotonic() - start) * 1000
                error_type = classify_error(exc)
                span.set_attribute("authclient.validation.result", "error")
                span.set_attribute("authclient.validation.error_type", error_type)
                span.set_status(StatusCode.ERROR)
                self._counter.add(1, {"result": "error", "error_type": error_type})
                self._histogram.record(elapsed_ms, {"result": "error"})
                raise

            elapsed_ms = (time.monotonic() - start) * 1000
            span.set_attribute("authclient.validation.result", "success")
            span.set_attribute(
                "authclient.claims.client_id", claims.client_id[:256]
            )
            span.set_attribute("authclient.claims.scope_count", len(claims.scopes))
            self._counter.add(1, {"result": "success"})
            self._histogram.record(elapsed_ms, {"result": "success"})
            return claims


class InstrumentedIntrospector:
    """Decorator that adds OTel tracing to an Introspector."""

    def __init__(
        self,
        inner: Introspector,
        *,
        tracer_provider: Any = None,
    ) -> None:
        _require_otel()
        self._inner = inner

        tp = tracer_provider or trace.get_tracer_provider()
        self._tracer = tp.get_tracer("authclient")

    async def introspect(self, token: str) -> IntrospectionResponse:
        with self._tracer.start_as_current_span("authclient.introspect") as span:
            try:
                response = await self._inner.introspect(token)
            except Exception:
                span.set_attribute("authclient.introspection.result", "error")
                span.set_status(StatusCode.ERROR)
                raise

            span.set_attribute("authclient.introspection.result", "success")
            if response.active:
                span.set_attribute("authclient.introspection.active", True)
            return response
