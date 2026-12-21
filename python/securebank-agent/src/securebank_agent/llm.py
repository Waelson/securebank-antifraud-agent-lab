"""Modelo do agente: OpenAI (chave no Vault) ou o modelo roteirizado local."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from .roteiro import MODEL_NAME, ModeloRoteirizado


def build_model(provider: str, model: str, openai_key: Callable[[], str]) -> tuple[Any, str]:
    """(modelo LangChain, nome registrado no caso). ``auto`` usa a OpenAI se houver chave."""
    key = openai_key() if provider in ("auto", "openai") else ""
    if provider == "openai" and not key:
        raise RuntimeError("AGENT_LLM_PROVIDER=openai sem chave no Vault (make vault-openai)")
    if key:
        from langchain_openai import ChatOpenAI

        # Sem temperature: os modelos gpt-5.x de raciocínio só aceitam o padrão.
        return ChatOpenAI(model=model, api_key=key, timeout=60, max_retries=2), f"openai/{model}"
    return ModeloRoteirizado(), MODEL_NAME
