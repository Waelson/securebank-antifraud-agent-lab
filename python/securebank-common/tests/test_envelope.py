import json
from pathlib import Path

import pytest
from opentelemetry import trace
from securebank_common import Actor, Envelope, EnvelopeError, context_from_headers, headers_with_traceparent
from securebank_common.envelope import contracts_dir
from securebank_common.otel import setup

setup("teste", "0.0.0", export=False)
tracer = trace.get_tracer("teste")


def test_envelope_valido_com_trace_id_do_span():
    with tracer.start_as_current_span("x") as span:
        env = Envelope(event_type="platform.smoke_test", producer="teste", data={"message": "oi"},
                       actor=Actor(type="service", id="lab-smoke"))
        raw = env.to_json("platform.smoke_test")
    assert env.trace_id == format(span.get_span_context().trace_id, "032x")
    back = Envelope.from_json("platform.smoke_test", raw)
    assert back.event_id == env.event_id and back.actor.id == "lab-smoke"


def test_campo_fora_do_schema_e_rejeitado():
    with tracer.start_as_current_span("x"):
        env = Envelope(event_type="platform.smoke_test", producer="teste", data={"message": "oi", "cpf": "1"})
    with pytest.raises(EnvelopeError):
        env.to_json("platform.smoke_test")


@pytest.mark.parametrize("path", sorted((contracts_dir() / "examples").glob("*.json")))
def test_exemplos_iguais_ao_go(path: Path):
    """Os mesmos exemplos validados no Go precisam ter o mesmo resultado no Python."""
    topic = path.name.split(".valid")[0].split(".invalid")[0]
    data = json.loads(path.read_text())
    if ".valid" in path.name:
        Envelope.from_json(topic, json.dumps(data))
    else:
        with pytest.raises(EnvelopeError):
            Envelope.from_json(topic, json.dumps(data))


def test_traceparent_ida_e_volta():
    with tracer.start_as_current_span("produtor") as span:
        headers = headers_with_traceparent([("outro", b"1")])
    ctx = context_from_headers(headers)
    got = trace.get_current_span(ctx).get_span_context()
    assert got.trace_id == span.get_span_context().trace_id
    assert ("outro", b"1") in headers
