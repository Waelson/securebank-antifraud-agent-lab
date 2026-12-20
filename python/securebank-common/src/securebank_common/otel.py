"""Configuração do OpenTelemetry igual à dos serviços Go: OTLP/gRPC para o Collector
(OTEL_EXPORTER_OTLP_ENDPOINT), amostragem de 100% e propagador W3C."""

from __future__ import annotations

from opentelemetry import metrics, trace
from opentelemetry.baggage.propagation import W3CBaggagePropagator
from opentelemetry.exporter.otlp.proto.grpc.metric_exporter import OTLPMetricExporter
from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
from opentelemetry.propagate import set_global_textmap
from opentelemetry.propagators.composite import CompositePropagator
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import PeriodicExportingMetricReader
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.sdk.trace.sampling import ALWAYS_ON
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator


def setup(service: str, version: str, *, export: bool = True) -> TracerProvider:
    """Registra os providers globais. ``export=False`` serve para testes."""
    resource = Resource.create(
        {"service.name": service, "service.version": version, "deployment.environment": "lab"}
    )
    tp = TracerProvider(resource=resource, sampler=ALWAYS_ON)
    if export:
        tp.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(insecure=True)))
        reader = PeriodicExportingMetricReader(OTLPMetricExporter(insecure=True), export_interval_millis=10_000)
        metrics.set_meter_provider(MeterProvider(resource=resource, metric_readers=[reader]))
    trace.set_tracer_provider(tp)
    set_global_textmap(CompositePropagator([TraceContextTextMapPropagator(), W3CBaggagePropagator()]))
    return tp


def current_trace_id() -> str:
    """trace_id (32 hex) do span atual, ou string vazia."""
    ctx = trace.get_current_span().get_span_context()
    return format(ctx.trace_id, "032x") if ctx.is_valid else ""
