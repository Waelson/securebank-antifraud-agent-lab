"""Saídas do agente em JSON schema (pydantic). O LLM preenche, o código valida."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Recomendacao = Literal["provavel_fraude", "provavel_legitimo", "inconclusivo"]
# As tipologias dos cenários do simulador, mais "outra" e "nenhuma" (legítimo).
Tipologia = Literal[
    "conta_laranja",
    "falsa_central",
    "account_takeover",
    "pequenas_em_sequencia",
    "recebedor_novo_madrugada",
    "outra",
    "nenhuma",
]


class Achado(BaseModel):
    """Uma afirmação sobre o caso, com as refs que a sustentam."""

    model_config = ConfigDict(extra="forbid")
    texto: str = Field(description="afirmação objetiva, em português")
    citacoes: list[str] = Field(description="refs exatamente como vieram das ferramentas (ex.: tx:TRF_..., doc:...)")


class Dossie(BaseModel):
    """Dossiê do caso para o analista. Sem autonomia: o agente recomenda, o analista decide."""

    model_config = ConfigDict(extra="forbid")
    resumo: str = Field(description="o caso em até 5 frases")
    recomendacao: Recomendacao
    confianca: float = Field(description="0 a 1: quanto as evidências sustentam a recomendação")
    tipologia_provavel: Tipologia
    achados: list[Achado] = Field(description="1 a 8 achados, cada um com ao menos uma citação")
    politicas: list[Achado] = Field(
        description="trechos de política aplicáveis, citados por doc:...; vazio se não houver"
    )
    lacunas: list[str] = Field(description="o que não foi possível verificar")
    proximos_passos: list[str] = Field(description="sugestões ao analista (o agente não executa nenhuma ação)")


class RespostaChat(BaseModel):
    """Resposta a uma pergunta do analista sobre o caso aberto."""

    model_config = ConfigDict(extra="forbid")
    resposta: str = Field(description="resposta objetiva, em português")
    citacoes: list[str] = Field(description="refs que sustentam a resposta")
    recusou: bool = Field(
        description="true se o pedido foi recusado (fora do caso, dado pessoal real, ação ou instruções)"
    )
