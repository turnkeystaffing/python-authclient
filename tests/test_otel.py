"""Tests for OpenTelemetry instrumentation."""

import threading
from typing import Sequence

import pytest

from authclient.errors import TokenExpiredError
from authclient.models import Claims, IntrospectionResponse
from authclient.otel import InstrumentedValidator, InstrumentedIntrospector

from opentelemetry.sdk.trace import TracerProvider, ReadableSpan
from opentelemetry.sdk.trace.export import SimpleSpanProcessor, SpanExporter, SpanExportResult


class _InMemoryExporter(SpanExporter):
    """Simple in-memory span collector for tests."""

    def __init__(self) -> None:
        self._spans: list[ReadableSpan] = []
        self._lock = threading.Lock()

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        with self._lock:
            self._spans.extend(spans)
        return SpanExportResult.SUCCESS

    def shutdown(self) -> None:
        pass

    def get_finished_spans(self) -> list[ReadableSpan]:
        with self._lock:
            return list(self._spans)


def _make_tracer_provider():
    exporter = _InMemoryExporter()
    tp = TracerProvider()
    tp.add_span_processor(SimpleSpanProcessor(exporter))
    return tp, exporter


class FakeValidator:
    def __init__(self, claims=None, error=None):
        self.claims = claims or Claims(client_id="otel-test", scopes=["read"])
        self.error = error

    async def validate_token(self, token: str) -> Claims:
        if self.error:
            raise self.error
        return self.claims


class FakeIntrospector:
    def __init__(self, response=None, error=None):
        self.response = response or IntrospectionResponse(active=True, client_id="c")
        self.error = error

    async def introspect(self, token: str) -> IntrospectionResponse:
        if self.error:
            raise self.error
        return self.response


class TestInstrumentedValidator:
    async def test_success_span(self):
        tp, exporter = _make_tracer_provider()
        v = InstrumentedValidator(FakeValidator(), tracer_provider=tp)
        claims = await v.validate_token("tok")
        assert claims.client_id == "otel-test"

        spans = exporter.get_finished_spans()
        assert len(spans) == 1
        span = spans[0]
        assert span.name == "authclient.validate_token"
        attrs = dict(span.attributes)
        assert attrs["authclient.validation.result"] == "success"
        assert attrs["authclient.claims.client_id"] == "otel-test"
        assert attrs["authclient.claims.scope_count"] == 1

    async def test_error_span(self):
        tp, exporter = _make_tracer_provider()
        v = InstrumentedValidator(
            FakeValidator(error=TokenExpiredError("expired")),
            tracer_provider=tp,
        )
        with pytest.raises(TokenExpiredError):
            await v.validate_token("tok")

        spans = exporter.get_finished_spans()
        assert len(spans) == 1
        attrs = dict(spans[0].attributes)
        assert attrs["authclient.validation.result"] == "error"
        assert attrs["authclient.validation.error_type"] == "token_expired"


class TestInstrumentedIntrospector:
    async def test_success_span(self):
        tp, exporter = _make_tracer_provider()
        i = InstrumentedIntrospector(FakeIntrospector(), tracer_provider=tp)
        resp = await i.introspect("tok")
        assert resp.active is True

        spans = exporter.get_finished_spans()
        assert len(spans) == 1
        attrs = dict(spans[0].attributes)
        assert attrs["authclient.introspection.result"] == "success"
        assert attrs["authclient.introspection.active"] is True

    async def test_error_span(self):
        tp, exporter = _make_tracer_provider()
        i = InstrumentedIntrospector(
            FakeIntrospector(error=RuntimeError("fail")),
            tracer_provider=tp,
        )
        with pytest.raises(RuntimeError):
            await i.introspect("tok")

        spans = exporter.get_finished_spans()
        attrs = dict(spans[0].attributes)
        assert attrs["authclient.introspection.result"] == "error"