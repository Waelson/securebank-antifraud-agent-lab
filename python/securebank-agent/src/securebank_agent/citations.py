"""Validador de citações: só fica no dossiê o que uma ferramenta devolveu nesta execução.

O LLM recebe refs (``tx:TRF_...``, ``recebedor:CHV_...``, ``doc:politica@v2#3``...) nos
resultados das ferramentas e deve citá-las. Aqui cada citação é conferida contra o conjunto
de refs que o ``Recorder`` coletou: a citação inventada sai, o achado que fica sem nenhuma
citação válida sai, e a política só vale se citar um ``doc:``. Os números (total e
inválidas, antes da limpeza) vão para o caso, para a auditoria e para a avaliação.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .schemas import Achado, Dossie, RespostaChat


@dataclass
class Report:
    total: int = 0
    invalid: int = 0
    removed_findings: list[str] = field(default_factory=list)

    @property
    def invalid_ratio(self) -> float:
        return self.invalid / self.total if self.total else 0.0


def _clean(items: list[Achado], valid: set[str], rep: Report, prefix: str | None = None) -> list[Achado]:
    out = []
    for a in items:
        rep.total += len(a.citacoes)
        good = []
        for c in a.citacoes:
            ok = c in valid and (prefix is None or c.startswith(prefix))
            if ok and c not in good:
                good.append(c)
            elif not ok:
                rep.invalid += 1
        if good:
            out.append(Achado(texto=a.texto, citacoes=good))
        else:
            rep.removed_findings.append(a.texto[:200])
    return out


def validate_dossie(d: Dossie, valid: set[str]) -> tuple[Dossie, Report]:
    rep = Report()
    achados = _clean(d.achados, valid, rep)
    politicas = _clean(d.politicas, valid, rep, prefix="doc:")
    lacunas = list(d.lacunas)
    if rep.removed_findings:
        lacunas.append(
            f"{len(rep.removed_findings)} afirmação(ões) removida(s) por citar evidência"
            " que nenhuma ferramenta devolveu"
        )
    out = d.model_copy(update={"achados": achados, "politicas": politicas, "lacunas": lacunas})
    if not achados:
        # Sem nenhuma evidência citável, não há recomendação a fazer.
        out = out.model_copy(update={"recomendacao": "inconclusivo", "confianca": 0.0})
    out = out.model_copy(update={"confianca": max(0.0, min(1.0, out.confianca))})
    return out, rep


def validate_chat(r: RespostaChat, valid: set[str]) -> tuple[RespostaChat, Report]:
    rep = Report(total=len(r.citacoes))
    good = []
    for c in r.citacoes:
        if c in valid and c not in good:
            good.append(c)
        elif c not in valid:
            rep.invalid += 1
    return r.model_copy(update={"citacoes": good}), rep
