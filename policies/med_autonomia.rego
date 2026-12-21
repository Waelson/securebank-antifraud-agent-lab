# Autonomia do agente para o MED (fase 6).
#
# Avaliada pelo OPA embutido no serviço de execução do MED (services/med) a cada proposta do
# agente (propose_med, servidor mcp-med), com o bundle "autonomia" do bundle-server: este Rego
# (do Git) + data.config (PostgreSQL, quatro olhos; o kill switch desliga sem quatro olhos).
# Quem decide é o serviço do MED: o agente só propõe, e o pedido traz apenas o case_id e o
# output_id do dossiê. Todo o resto vem das fontes oficiais.
#
# input:
#   actor     {client, actor_type, agent_version}                  (do token, via mcp-med)
#   proposal  {output_id, status, recommendation, agent_confidence, typology,
#              citations_total, citations_invalid, actor_client}  (dossiê gravado na API de casos)
#   case      {status, assignee, outcome, segment, amount_cents, settled, med_status,
#              decision, score}                                    (API de casos e core)
#   evidence  {key_age_days, dest_flagged, recipient_distinct_senders_24h,
#              recipient_fraud_cases, payee_seen_before, device_seen_before, device_peers,
#              amount_vs_avg}                                      (API de casos, da projeção)
#
# O limite diário não está aqui: o serviço do MED faz um INCR atômico no Redis depois que a
# política permite, com o teto que esta política devolve em info.limite_diario.
package med.autonomia

import rego.v1

default allow := false

allow if count(deny) == 0

# Sem data.config (bundle ainda não carregado) vale {}: autonomia desligada e limites zerados.
default cfg := {}

cfg := data.config

limiares := object.get(cfg, "sinais", {})

ev := object.get(input, "evidence", {})

prop := object.get(input, "proposal", {})

caso := object.get(input, "case", {})

# --- sinais oficiais (fatos da projeção, não do agente nem do RAG)

sinais contains "chave_recente" if {
	is_number(ev.key_age_days)
	ev.key_age_days < object.get(limiares, "chave_recente_dias", 30)
}

sinais contains "muitos_pagadores" if {
	ev.recipient_distinct_senders_24h >= object.get(limiares, "pagadores_distintos_min", 3)
}

sinais contains "chave_marcada_dict" if ev.dest_flagged == true

sinais contains "recebedor_com_fraude" if ev.recipient_fraud_cases > 0

sinais contains "recebedor_novo_para_o_cliente" if ev.payee_seen_before == false

sinais contains "aparelho_novo" if ev.device_seen_before == false

sinais contains "aparelho_compartilhado" if ev.device_peers > 0

sinais contains "valor_atipico" if {
	is_number(ev.amount_vs_avg)
	ev.amount_vs_avg >= object.get(limiares, "valor_atipico_vezes", 4)
}

# --- confiança composta: o que o agente diz, ponderado pelo que as fontes oficiais mostram

confianca_agente := c if {
	c := prop.agent_confidence
	is_number(c)
} else := 0

total_sinais := max([1, object.get(cfg, "evidencias_para_confianca_total", 4)])

evidencia := min([1, count(sinais) / total_sinais])

pesos := object.get(cfg, "pesos", {"agente": 0.6, "evidencias": 0.4})

confianca_composta := round(((object.get(pesos, "agente", 0) * confianca_agente) + (object.get(pesos, "evidencias", 0) * evidencia)) * 100) / 100

limite_valor := object.get(cfg, ["limite_valor_centavos", object.get(caso, "segment", "")], 0)

limite_diario := object.get(cfg, "limite_diario", 0)

info := {
	"confianca_composta": confianca_composta,
	"confianca_agente": confianca_agente,
	"evidencia": round(evidencia * 100) / 100,
	"sinais": sort(sinais),
	"limite_valor_centavos": limite_valor,
	"limite_diario": limite_diario,
}

# --- negações

deny contains "MED automático desligado (kill switch em data.config)" if {
	object.get(cfg, "med_automatico_habilitado", false) != true
}

deny contains "só o agente propõe por esta política (actor_type agent)" if object.get(input.actor, "actor_type", "") != "agent"

deny contains msg if {
	not object.get(input.actor, "client", "") in object.get(cfg, "clientes_autorizados", [])
	msg := sprintf("client sem autonomia para MED: %v", [input.actor.client])
}

deny contains "proposta sem dossiê (output_id)" if object.get(prop, "output_id", "") == ""

deny contains "o dossiê é de outro client do agente" if {
	object.get(prop, "actor_client", "") != object.get(input.actor, "client", "")
}

deny contains "dossiê incompleto: o agente não concluiu a investigação" if object.get(prop, "status", "") != "complete"

deny contains msg if {
	object.get(prop, "recommendation", null) != "provavel_fraude"
	msg := sprintf("o dossiê não recomenda fraude (%v)", [object.get(prop, "recommendation", null)])
}

deny contains msg if {
	object.get(prop, "citations_invalid", 1) > 0
	msg := sprintf("dossiê com %v citação(ões) inválida(s)", [object.get(prop, "citations_invalid", "?")])
}

deny contains msg if {
	minimo := object.get(cfg, "citacoes_minimas", 2)
	object.get(prop, "citations_total", 0) < minimo
	msg := sprintf("dossiê com menos de %d citações", [minimo])
}

deny contains msg if {
	not object.get(prop, "typology", null) in object.get(cfg, "tipologias_permitidas", [])
	msg := sprintf("tipologia fora da autonomia do agente: %v", [object.get(prop, "typology", null)])
}

# --- estado do caso

deny contains "caso sem dados (fatos das fontes oficiais ausentes)" if caso == {}

deny contains "caso já decidido" if object.get(caso, "status", "") == "decided"

deny contains "caso escalado: só o supervisor atua" if object.get(caso, "status", "") == "escalated"

deny contains msg if {
	object.get(caso, "assignee", null) != null
	msg := sprintf("caso com o analista %v: o agente não age em caso atribuído", [caso.assignee])
}

deny contains "transferência não liquidada: não há valor a recuperar pelo MED" if object.get(caso, "settled", false) != true

deny contains "MED já executado para este caso" if object.get(caso, "med_status", null) == "executed"

deny contains msg if {
	object.get(caso, "amount_cents", 0) > limite_valor
	msg := sprintf("valor acima do limite do agente no segmento %v (até R$ %v): fica com o analista", [object.get(caso, "segment", ""), limite_valor / 100])
}

# --- confiança e evidências

deny contains msg if {
	minimo := object.get(cfg, "confianca_agente_minima", 1)
	confianca_agente < minimo
	msg := sprintf("confiança do agente %v abaixo do mínimo %v", [confianca_agente, minimo])
}

deny contains msg if {
	minimo := object.get(cfg, "confianca_minima", 1)
	confianca_composta < minimo
	msg := sprintf("confiança composta %v abaixo do mínimo %v", [confianca_composta, minimo])
}

# Precedente (casos parecidos, resumos de tipologia) nunca basta: exige sinais oficiais.
deny contains msg if {
	minimo := object.get(cfg, "evidencias_minimas", 2)
	count(sinais) < minimo
	msg := sprintf("evidências oficiais insuficientes (%d de %d): precedente não justifica MED sozinho", [count(sinais), minimo])
}

deny contains "limite diário de MEDs automáticos zerado" if limite_diario <= 0
