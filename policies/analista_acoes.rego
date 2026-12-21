# Ações do analista na API de casos e no serviço de execução do MED (fase 3).
#
# Avaliada pelo OPA embutido (services/pkg/opax) nos dois serviços, com o bundle
# "analista" do bundle-server: este Rego (do Git) + data.config (PostgreSQL, alterado
# com quatro olhos). Quem decide é a API; a UI só esconde botões.
#
# input:
#   action           assign | reassign | decide | escalate | request_med | contest_agent_med
#   outcome          fraud | legitimate (em decide)
#   justification    texto livre (fica na auditoria)
#   target_assignee  em reassign
#   actor            {id, roles[], actor_type, mfa_age_s, segments[]}  (do token)
#   case             {status, assignee, outcome, segment, amount_cents, customer_id,
#                     final_status, settled, med_status, decided_by_agent,
#                     agent_contested}                                (da base, nunca do pedido)
package analista.acoes

import rego.v1

default allow := false

allow if {
	acao_conhecida
	count(deny) == 0
}

acoes := {"assign", "reassign", "decide", "escalate", "request_med", "contest_agent_med"}

# Quem pode cada ação (RBAC). Os atributos (ABAC) vêm nas regras de deny abaixo.
permitidos := {
	"assign": {"analista_n1", "analista_n2", "supervisor"},
	"reassign": {"supervisor"},
	"decide": {"analista_n1", "analista_n2", "supervisor"},
	"escalate": {"analista_n1", "analista_n2"},
	"request_med": {"analista_n2", "supervisor"},
	"contest_agent_med": {"analista_n2", "supervisor"},
}

acao_conhecida if input.action in acoes

tem_papel(acao) if {
	some r in input.actor.roles
	r in permitidos[acao]
}

supervisor if "supervisor" in input.actor.roles

n2_ou_supervisor if {
	some r in input.actor.roles
	r in {"analista_n2", "supervisor"}
}

# Sem data.config (bundle ainda não carregado) vale {}: os limites caem para os padrões
# mais restritivos e o MED fica desligado.
default cfg := {}

cfg := data.config

deny contains msg if {
	not acao_conhecida
	msg := sprintf("ação desconhecida: %v", [input.action])
}

deny contains "só pessoas agem por esta política (actor_type humano)" if input.actor.actor_type != "human"

deny contains msg if {
	acao_conhecida
	not tem_papel(input.action)
	msg := sprintf("papel sem permissão para %s", [input.action])
}

deny contains msg if {
	not input.case.segment in object.get(input.actor, "segments", [])
	msg := sprintf("segmento %s fora dos permitidos para você", [input.case.segment])
}

# Segregação de funções: ninguém atua em caso de cliente vinculado a si (conta própria
# ou de parente). Os vínculos ficam em data.config.vinculos (usuário -> customer_ids).
deny contains "conflito de interesse: cliente vinculado a você" if {
	input.case.customer_id in object.get(cfg, ["vinculos", input.actor.id], [])
}

# --- estado do caso

deny contains "caso já decidido" if {
	input.case.status == "decided"
	input.action in {"assign", "reassign", "decide", "escalate"}
}

deny contains "caso decidido como legítimo: não cabe MED" if {
	input.action == "request_med"
	input.case.status == "decided"
	input.case.outcome != "fraud"
}

deny contains msg if {
	input.action == "assign"
	input.case.assignee != null
	input.case.assignee != input.actor.id
	msg := sprintf("caso já atribuído a %s (reatribuição só pelo supervisor)", [input.case.assignee])
}

deny contains "caso não está atribuído a você" if {
	input.action in {"decide", "escalate", "request_med"}
	input.case.assignee != input.actor.id
	not supervisor
}

deny contains "caso escalado: só o supervisor atua" if {
	input.case.status == "escalated"
	input.action in {"assign", "decide", "escalate", "request_med"}
	not supervisor
}

deny contains "reatribuição precisa de um destinatário diferente do atual" if {
	input.action == "reassign"
	object.get(input, "target_assignee", "") in {"", input.case.assignee}
}

# --- decisão

deny contains "decisão precisa de outcome fraud ou legitimate" if {
	input.action == "decide"
	not input.outcome in {"fraud", "legitimate"}
}

deny contains "analista N1 aprova ou escala; confirmar fraude exige N2 ou supervisor" if {
	input.action == "decide"
	input.outcome == "fraud"
	not n2_ou_supervisor
}

precisa_justificativa if input.action in {"reassign", "escalate", "request_med", "contest_agent_med"}

precisa_justificativa if {
	input.action == "decide"
	input.outcome == "fraud"
}

deny contains msg if {
	precisa_justificativa
	minimo := object.get(cfg, "justificativa_min_caracteres", 15)
	count(trim_space(object.get(input, "justification", ""))) < minimo
	msg := sprintf("justificativa obrigatória (mínimo de %d caracteres)", [minimo])
}

# --- MED

deny contains "MED pelo analista desligado (kill switch em data.config)" if {
	input.action == "request_med"
	object.get(cfg, "med_analista_habilitado", false) != true
}

deny contains "transferência não liquidada: não há valor a recuperar pelo MED" if {
	input.action == "request_med"
	input.case.settled != true
}

deny contains "MED já executado para este caso" if {
	input.action == "request_med"
	input.case.med_status == "executed"
}

mfa_recente if {
	is_number(input.actor.mfa_age_s)
	input.actor.mfa_age_s >= 0
	input.actor.mfa_age_s <= object.get(cfg, "mfa_max_idade_s", 300)
}

deny contains "MFA recente exigido: confirme com o segundo fator (step-up)" if {
	input.action == "request_med"
	not mfa_recente
}

deny contains msg if {
	input.action == "request_med"
	not supervisor
	limite := object.get(cfg, ["limite_med_n2_centavos", input.case.segment], 0)
	input.case.amount_cents > limite
	msg := sprintf("valor acima do limite do analista N2 no segmento %s (até R$ %v)", [input.case.segment, limite / 100])
}

# --- contestação do MED executado pelo agente (fase 6)

deny contains "só um MED executado pelo agente pode ser contestado" if {
	input.action == "contest_agent_med"
	object.get(input.case, "decided_by_agent", false) != true
}

deny contains "o MED do agente já foi contestado" if {
	input.action == "contest_agent_med"
	object.get(input.case, "agent_contested", false) == true
}
