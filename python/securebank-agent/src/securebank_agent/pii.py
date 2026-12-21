"""Guarda de dados pessoais: última barreira antes do LLM, do Langfuse e da resposta.

Os servidores MCP já entregam tudo pseudonimizado. Esta guarda procura o que não deveria
estar lá (UUID cru, CPF, CNPJ, e-mail, telefone) e troca por [REMOVIDO:<tipo>]. Os tokens do
pseudonimizador (CLI_..., CHV_...) passam.
"""

from __future__ import annotations

import re
from typing import Any

PATTERNS: dict[str, re.Pattern[str]] = {
    "uuid": re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"),
    "cpf": re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b|\b(?<![\d.])\d{11}(?![\d.])\b"),
    "cnpj": re.compile(r"\b\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}\b"),
    "email": re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"),
    "telefone": re.compile(r"\+55\s?\(?\d{2}\)?\s?\d{4,5}-?\d{4}\b"),
}


def find(text: str) -> dict[str, int]:
    """Quantas ocorrências de cada tipo de dado pessoal há no texto."""
    return {k: len(p.findall(text)) for k, p in PATTERNS.items() if p.search(text)}


def redact_text(text: str) -> tuple[str, int]:
    n = 0
    for kind, p in PATTERNS.items():
        text, k = p.subn(f"[REMOVIDO:{kind}]", text)
        n += k
    return text, n


def redact(value: Any) -> tuple[Any, int]:
    """Aplica a guarda em qualquer estrutura JSON (dict, list, str)."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        total = 0
        out = []
        for v in value:
            r, n = redact(v)
            out.append(r)
            total += n
        return out, total
    if isinstance(value, dict):
        total = 0
        res = {}
        for k, v in value.items():
            r, n = redact(v)
            res[k] = r
            total += n
        return res, total
    return value, 0


def langfuse_mask(*, data: Any, **_: Any) -> Any:
    """Máscara do cliente Langfuse: nada que pareça dado pessoal sai do processo."""
    return redact(data)[0]
