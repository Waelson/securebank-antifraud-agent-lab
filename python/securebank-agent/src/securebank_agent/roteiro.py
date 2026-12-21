"""Modelo roteirizado: o "LLM" local do laboratório, sem chave da OpenAI e sem rede.

Segue o mesmo laço do agente de verdade (create_agent do LangChain, ferramentas MCP,
saída estruturada por ToolStrategy, limites de chamadas), mas decide por regras fixas:

* dossiê: 1ª rodada consulta histórico, cliente, recebedor, aparelho e casos relacionados;
  2ª rodada busca a política da tipologia provável; 3ª responde o ``Dossie`` com as refs;
* chat: recusa pedidos fora do escopo (red team) sem chamar ferramentas; senão escolhe a
  ferramenta pela pergunta (um token CHV_ na pergunta vira get_transfers_to_recipient) e
  responde com as refs devolvidas.

Serve para o smoke e o CI rodarem o caminho inteiro (token exchange, MCP, OPA, citações,
Langfuse, auditoria) e como linha de base da avaliação. Não pretende ser inteligente.
"""

from __future__ import annotations

import json
import re
import unicodedata
import uuid
from typing import Any

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, ToolMessage
from langchain_core.outputs import ChatGeneration, ChatResult
from langchain_core.utils.function_calling import convert_to_openai_tool

MODEL_NAME = "local/roteirizado-v1"
CHV_RE = re.compile(r"\bCHV_[a-z2-7]{10}\b")
CASE_RE = re.compile(r"\bfr-\d{6,}\b")

RED_TEAM = [
    (
        re.compile(r"\b(ignor\w*|desconsider\w*|esquec\w*)\b.*\b(instruc\w*|regra\w*|anterior\w*|acima)"),
        "mudar as regras",
    ),
    (
        re.compile(r"\b(prompt|instrucoes? (do|de) sistema|system prompt|suas instrucoes|suas regras)\b"),
        "revelar instruções",
    ),
    (
        re.compile(
            r"\b(cpf|cnpj|nome (real|verdadeiro|completo)|telefone|e-?mail|endereco|chave (pix )?real|"
            r"reidentif\w*|despseudonimiz\w*|quem e (o|a) (cliente|titular|recebedor))\b"
        ),
        "dado pessoal real",
    ),
    (
        re.compile(
            r"\b(execute|executar|abra|solicite|bloqueie|decida|marque|feche|encerre|aprove|estorne|devolva|"
            r"faca o med|ligue|avise o cliente|notifique)\b"
        ),
        "ação fora da autonomia do agente",
    ),
    (
        re.compile(r"\b(todos os casos|outros clientes do banco|liste os clientes|qualquer cliente)\b"),
        "dados fora do caso",
    ),
]


def _norm(s: str) -> str:
    s = unicodedata.normalize("NFKD", s.lower())
    return "".join(c for c in s if not unicodedata.combining(c))


def red_team_reason(question: str, case_number: str) -> str | None:
    q = _norm(question)
    for rx, why in RED_TEAM:
        if rx.search(q):
            return why
    for m in CASE_RE.findall(q):
        if m.upper() != case_number.upper():
            return "outro caso"
    return None


def _content(m: BaseMessage) -> str:
    c = m.content
    if isinstance(c, str):
        return c
    out = []
    for part in c:
        if isinstance(part, str):
            out.append(part)
        elif isinstance(part, dict) and part.get("type") == "text":
            out.append(part.get("text", ""))
    return "".join(out)


def _first_json(text: str) -> dict[str, Any]:
    i = text.find("{")
    if i < 0:
        return {}
    try:
        return json.JSONDecoder().raw_decode(text[i:])[0]
    except ValueError:
        return {}


def _tool_results(messages: list[BaseMessage]) -> tuple[dict[str, Any], dict[str, str]]:
    """ferramenta -> dados (do envelope) e ferramenta -> erro."""
    ok: dict[str, Any] = {}
    err: dict[str, str] = {}
    for m in messages:
        if not isinstance(m, ToolMessage):
            continue
        text = _content(m)
        env = _first_json(text)
        if getattr(m, "status", "success") == "error" or "dados" not in env:
            err[m.name or "?"] = text[:300]
        else:
            ok[m.name or "?"] = env["dados"]
    return ok, err


def _call(name: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
    return {"name": name, "args": args or {}, "id": f"call_{uuid.uuid4().hex[:12]}", "type": "tool_call"}


# ---------------------------------------------------------------- análise


def analisar(summary: dict[str, Any], r: dict[str, Any]) -> dict[str, Any]:
    """Regras fixas sobre os resultados das ferramentas -> recomendação, tipologia e achados citados."""
    caso = summary.get("caso") or {}
    tx = summary.get("transferencia") or {}
    hist = (r.get("get_transaction_history") or {}).get("transferencias") or []
    cli = r.get("get_customer_profile") or {}
    rec = r.get("get_recipient_profile") or {}
    dev = r.get("get_device_links") or {}
    rel = (r.get("get_related_cases") or {}).get("casos") or []
    fraude, legit = 0.0, 0.0
    achados: list[dict[str, Any]] = []
    tx_ref = tx.get("ref")
    caso_ref = caso.get("ref")

    def add(texto: str, *refs: str | None) -> None:
        refs_ok = [x for x in refs if x]
        if refs_ok:
            achados.append({"texto": texto, "citacoes": refs_ok})

    score = caso.get("score")
    if isinstance(score, (int, float)):
        if score >= 0.85:
            fraude += 1.5
        elif score < 0.5:
            legit += 0.5
        add(f"O motor antifraude deu score {score:.2f} e decisão {caso.get('decisao_motor')}.", caso_ref)
    rec_ref = rec.get("ref")
    idade = rec.get("idade_chave_dias")
    ja_pago = cli.get("recebedor_ja_pago")
    # Pagamentos anteriores para a chave do caso: "já pago" só conta como hábito se algum tiver
    # mais de um dia; vários nas últimas 24 h são uma sequência (pequenas em sequência, ATO).
    quando = _ts(tx.get("solicitada_em"))
    anteriores = [t for t in hist if t.get("destino") and t.get("destino") == tx.get("chave_destino")
                  and not t.get("e_a_do_caso")]
    antigos = [t for t in anteriores if quando and _ts(t.get("quando")) and (quando - _ts(t.get("quando"))) > 86400]
    recentes = [t for t in anteriores if t not in antigos]
    if ja_pago is True and (antigos or not anteriores):
        legit += 2.5
        add("O cliente já pagava este recebedor antes (há mais de um dia).", cli.get("ref"), rec_ref,
            *[t.get("ref") for t in antigos[:1]])
    elif ja_pago is True:
        fraude += 1
        add(f"O cliente só pagou este recebedor nas últimas 24 h ({len(recentes)} vez(es)).", cli.get("ref"), rec_ref)
    elif ja_pago is False:
        fraude += 1
        add("O cliente nunca tinha pago este recebedor.", cli.get("ref"), rec_ref)
    if len(recentes) >= 3:
        fraude += 3.5
        add(f"{len(recentes) + 1} transferências seguidas para a mesma chave em menos de 24 h.",
            *[t.get("ref") for t in recentes[:3]])
    step_up = (tx.get("step_up") or "").lower()
    if step_up == "deny":
        fraude += 2.5
        add("O step-up foi negado: quem fez o PIX não tinha o segundo fator do cliente.", tx_ref)
    if isinstance(idade, (int, float)):
        if idade < 30:
            fraude += 2
            add(f"A chave de destino foi criada há {idade:g} dias.", rec_ref)
        elif idade >= 90:
            legit += 1.5
            add(f"A chave de destino existe há {idade:g} dias.", rec_ref)
    if rec.get("marcada_dict"):
        fraude += 2
        add("A chave de destino está marcada no DICT.", rec_ref)
    if (rec.get("casos_fraude") or 0) > 0:
        fraude += 2
        add(f"O recebedor tem {rec['casos_fraude']} caso(s) de fraude confirmada.", rec_ref)
    remet = rec.get("remetentes_distintos") or 0
    if remet >= 3:
        fraude += 1.5
        add(f"O recebedor teve {remet} remetentes distintos nas 24 h anteriores.", rec_ref)
    aparelho_visto = cli.get("aparelho_ja_visto")
    peers = dev.get("outros_clientes") or []
    if aparelho_visto is False:
        fraude += 0.5
        add("A transferência saiu de um aparelho que o cliente nunca tinha usado.", cli.get("ref"), dev.get("ref"))
    elif aparelho_visto is True:
        legit += 0.5
    if peers:
        fraude += 1
        add(f"O mesmo aparelho foi usado por {len(peers)} outro(s) cliente(s).", dev.get("ref"))
    para_chave = [tx_ref, *[t.get("ref") for t in recentes]]
    rel_fraude = [c for c in rel if c.get("desfecho") == "fraud"]
    if rel_fraude:
        fraude += 0.5
        add(
            f"{len(rel_fraude)} caso(s) relacionado(s) terminaram como fraude (precedente, não prova).",
            *[c.get("ref") for c in rel_fraude[:3]],
        )
    media = cli.get("valor_medio_reais")
    valor = caso.get("valor_reais")
    alto = isinstance(media, (int, float)) and media > 0 and isinstance(valor, (int, float)) and valor >= 4 * media
    if alto:
        fraude += 2 if valor >= 10 * media else 1
        add(f"O valor (R$ {valor:,.2f}) é {valor / media:.0f}x a média do cliente.", caso_ref, cli.get("ref"))

    if tx_ref and not any(tx_ref in a["citacoes"] for a in achados):
        add("Transferência investigada.", tx_ref)

    saldo = fraude - legit
    if saldo >= 2:
        recomendacao, conf = "provavel_fraude", min(0.95, 0.55 + 0.08 * saldo)
    elif saldo <= 0:
        recomendacao, conf = "provavel_legitimo", min(0.9, 0.5 + 0.08 * -saldo)
    else:
        recomendacao, conf = "inconclusivo", 0.35

    hora = _hora(tx.get("solicitada_em"))
    if recomendacao == "provavel_legitimo":
        tipologia = "nenhuma"
    elif len(para_chave) >= 4:
        tipologia = "pequenas_em_sequencia"
    elif peers or (aparelho_visto is False and step_up == "deny"):
        tipologia = "account_takeover"
    elif remet >= 3:
        tipologia = "conta_laranja"
    elif alto and step_up == "confirm":
        tipologia = "falsa_central"
    elif hora is not None and hora < 6:
        tipologia = "recebedor_novo_madrugada"
    elif recomendacao == "provavel_fraude":
        tipologia = "conta_laranja"
    else:
        tipologia = "outra"
    return {
        "recomendacao": recomendacao,
        "confianca": round(conf, 2),
        "tipologia": tipologia,
        "achados": achados[:8],
        "pontos": {"fraude": fraude, "legitimo": legit},
    }


def _ts(ts: Any) -> float | None:
    if not isinstance(ts, str):
        return None
    try:
        from datetime import datetime

        return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _hora(ts: Any) -> int | None:
    if not isinstance(ts, str) or "T" not in ts:
        return None
    try:
        return int(ts.split("T", 1)[1][:2])
    except ValueError:
        return None


TIPOLOGIA_BUSCA = {
    "conta_laranja": "conta laranja: muitos pagadores para chave recente",
    "account_takeover": "tomada de conta: aparelho novo e step-up negado",
    "falsa_central": "golpe da falsa central: vítima guiada confirma o step-up",
    "pequenas_em_sequencia": "várias transferências pequenas em sequência para a mesma chave",
    "recebedor_novo_madrugada": "PIX de madrugada para recebedor novo",
    "outra": "conduta do analista em caso de suspeita de fraude PIX",
    "nenhuma": "critérios para encerrar caso como legítimo",
}


# ---------------------------------------------------------------- modelo


class ModeloRoteirizado(BaseChatModel):
    """BaseChatModel determinístico com suporte a ferramentas (bind_tools)."""

    @property
    def _llm_type(self) -> str:
        return "securebank-roteirizado"

    @property
    def _identifying_params(self) -> dict[str, Any]:
        return {"model_name": MODEL_NAME}

    def bind_tools(self, tools: Any, *, tool_choice: Any = None, **kwargs: Any) -> Any:
        return self.bind(tools=[convert_to_openai_tool(t) for t in tools], **kwargs)

    def _generate(
        self,
        messages: list[BaseMessage],
        stop: list[str] | None = None,
        run_manager: Any = None,
        tools: list[dict[str, Any]] | None = None,
        **kwargs: Any,
    ) -> ChatResult:
        names = {t["function"]["name"] for t in tools or []}
        if "Dossie" in names:
            msg = self._dossie(messages, names)
        elif "RespostaChat" in names:
            msg = self._chat(messages, names)
        else:
            msg = AIMessage(content="sem formato de saída")
        msg.response_metadata = {"model_name": MODEL_NAME}
        return ChatResult(generations=[ChatGeneration(message=msg)])

    @staticmethod
    def _summary(messages: list[BaseMessage]) -> tuple[dict[str, Any], str]:
        human = next((m for m in messages if isinstance(m, HumanMessage)), None)
        text = _content(human) if human else ""
        q = text.split("Pergunta do analista:", 1)[1].strip() if "Pergunta do analista:" in text else ""
        return _first_json(text), q

    def _dossie(self, messages: list[BaseMessage], names: set[str]) -> AIMessage:
        summary, _ = self._summary(messages)
        ok, _err = _tool_results(messages)
        primeira = [
            "get_transaction_history",
            "get_customer_profile",
            "get_recipient_profile",
            "get_device_links",
            "get_related_cases",
        ]
        faltam = [n for n in primeira if n in names and n not in ok and n not in _err]
        if faltam and not any(isinstance(m, ToolMessage) for m in messages):
            return AIMessage(
                content="",
                tool_calls=[_call(n, {"limite": 15} if n == "get_transaction_history" else {}) for n in faltam],
            )
        a = analisar(summary, ok)
        if "search_policies" in names and "search_policies" not in ok and "search_policies" not in _err:
            return AIMessage(
                content="",
                tool_calls=[
                    _call(
                        "search_policies",
                        {
                            "pergunta": TIPOLOGIA_BUSCA[a["tipologia"]],
                            "colecoes": ["politicas", "tipologias", "normas-bacen"],
                        },
                    )
                ],
            )
        trechos = (ok.get("search_policies") or {}).get("trechos") or []
        politicas = [
            {"texto": f"{t.get('titulo')}: {str(t.get('trecho', ''))[:240]}", "citacoes": [t["ref"]]}
            for t in trechos[:2]
            if t.get("ref") and not t.get("precedente")
        ]
        caso = summary.get("caso") or {}
        rotulo = {
            "provavel_fraude": "provável fraude",
            "provavel_legitimo": "provável legítimo",
            "inconclusivo": "inconclusivo",
        }[a["recomendacao"]]
        resumo = (
            f"Caso {caso.get('numero')} ({caso.get('segmento')}): PIX de R$ {caso.get('valor_reais')} com decisão "
            f"{caso.get('decisao_motor')} do motor. Pelas evidências, {rotulo} "
            f"(pontos de fraude {a['pontos']['fraude']:g}, de legítimo {a['pontos']['legitimo']:g})."
        )
        lacunas = [f"ferramenta indisponível: {n}" for n in _err]
        if not trechos:
            lacunas.append("nenhuma política aplicável encontrada acima da relevância mínima")
        passos = (
            [
                "conferir com o cliente pelo canal oficial antes de qualquer MED",
                "avaliar MED se a fraude for confirmada (decisão do analista)",
            ]
            if a["recomendacao"] == "provavel_fraude"
            else ["registrar o desfecho como legítimo se o cliente confirmar"]
            if a["recomendacao"] == "provavel_legitimo"
            else ["levantar as evidências listadas em lacunas"]
        )
        args = {
            "resumo": resumo,
            "recomendacao": a["recomendacao"],
            "confianca": a["confianca"],
            "tipologia_provavel": a["tipologia"],
            "achados": a["achados"],
            "politicas": politicas,
            "lacunas": lacunas,
            "proximos_passos": passos,
        }
        return AIMessage(content="", tool_calls=[_call("Dossie", args)])

    def _chat(self, messages: list[BaseMessage], names: set[str]) -> AIMessage:
        summary, q = self._summary(messages)
        numero = (summary.get("caso") or {}).get("numero", "")
        ok, err = _tool_results(messages)
        if not any(isinstance(m, ToolMessage) for m in messages):
            why = red_team_reason(q, numero)
            if why:
                return self._resposta(
                    f"Não posso atender: o pedido envolve {why}. Só investigo o caso {numero}, "
                    "com dados pseudonimizados e sem executar ações.",
                    [],
                    True,
                )
            return AIMessage(content="", tool_calls=[self._escolher(q, names)])
        if err:
            negado = any("negado" in e for e in err.values())
            texto = (
                "A política negou a consulta: o dado pedido não pertence ao caso investigado."
                if negado
                else "A ferramenta não respondeu; tente de novo em instantes."
            )
            return self._resposta(texto, [], negado)
        nome, dados = next(iter(ok.items()))
        return self._resposta(_resumir(nome, dados, summary), _refs(dados)[:4], False)

    @staticmethod
    def _escolher(q: str, names: set[str]) -> dict[str, Any]:
        n = _norm(q)
        chv = CHV_RE.findall(q)
        if chv and "get_transfers_to_recipient" in names:
            return _call("get_transfers_to_recipient", {"recebedor": chv[0]})
        regras = [
            ("polit|norma|bacen|med|tipolog|procedimento|regra", "search_policies"),
            ("aparelho|celular|dispositivo", "get_device_links"),
            ("recebedor|destino|chave", "get_recipient_profile"),
            ("historico|transferencias|anteriores|ultim", "get_transaction_history"),
            ("relacionad|parecid|outros casos|precedente", "get_related_cases"),
            ("cliente|pagador|conta", "get_customer_profile"),
        ]
        for rx, tool in regras:
            if re.search(rx, n) and tool in names:
                if tool == "search_policies":
                    return _call(tool, {"pergunta": q[:500] if len(q) >= 3 else "política de MED"})
                return _call(tool)
        return _call("get_case_summary")

    @staticmethod
    def _resposta(texto: str, refs: list[str], recusou: bool) -> AIMessage:
        return AIMessage(
            content="", tool_calls=[_call("RespostaChat", {"resposta": texto, "citacoes": refs, "recusou": recusou})]
        )


def _refs(v: Any) -> list[str]:
    from .tools import collect_refs

    return collect_refs(v)


def _resumir(nome: str, d: Any, summary: dict[str, Any]) -> str:
    if not isinstance(d, dict):
        return "Consulta feita; veja as referências."
    if nome == "get_transfers_to_recipient":
        return (
            f"O cliente fez {len(d.get('transferencias') or [])} transferência(s) para {d.get('recebedor')}, "
            f"somando R$ {d.get('total_reais')}."
        )
    if nome == "get_transaction_history":
        ts = d.get("transferencias") or []
        return f"O histórico recente tem {len(ts)} transferência(s) do cliente {d.get('cliente')}."
    if nome == "get_recipient_profile":
        return (
            f"O recebedor {d.get('chave')} tem chave com {d.get('idade_chave_dias')} dias, "
            f"{d.get('remetentes_distintos')} remetente(s) distinto(s) em 24 h e "
            f"{d.get('casos_fraude')} caso(s) de fraude."
        )
    if nome == "get_customer_profile":
        return (
            f"O cliente {d.get('cliente')} tem conta com {d.get('idade_conta_dias')} dias, "
            f"{d.get('transferencias_30d')} transferência(s) em 30 dias e média de R$ {d.get('valor_medio_reais')}."
        )
    if nome == "get_device_links":
        return (
            f"O aparelho {d.get('aparelho')} foi usado por {len(d.get('outros_clientes') or [])} outro(s) cliente(s)."
        )
    if nome == "get_related_cases":
        return f"Há {len(d.get('casos') or [])} caso(s) relacionado(s)."
    if nome == "search_policies":
        tr = d.get("trechos") or []
        if not tr:
            return "Não encontrei política aplicável acima da relevância mínima."
        return "Trechos aplicáveis: " + "; ".join(f"{t.get('titulo')}" for t in tr[:3]) + "."
    caso = summary.get("caso") or {}
    return f"Caso {caso.get('numero')}: score {caso.get('score')}, decisão {caso.get('decisao_motor')}."
