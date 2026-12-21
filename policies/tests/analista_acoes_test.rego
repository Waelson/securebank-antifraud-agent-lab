# opa test policies -v  (casos "deve permitir" e "deve negar")
package analista.acoes_test

import rego.v1

import data.analista.acoes

config := {
	"limite_med_n2_centavos": {"varejo": 500000, "alta_renda": 2000000, "pj": 5000000},
	"mfa_max_idade_s": 300,
	"justificativa_min_caracteres": 15,
	"med_analista_habilitado": true,
	"vinculos": {"bruno.n2": ["cli-parente"]},
}

ator(id, papel) := {"id": id, "roles": [papel], "actor_type": "human", "mfa_age_s": 30, "segments": ["varejo", "alta_renda", "pj"]}

caso := {
	"status": "assigned", "assignee": "bruno.n2", "outcome": null, "segment": "varejo",
	"amount_cents": 185000, "customer_id": "cli-1", "final_status": "COMPLETED", "settled": true, "med_status": null,
}

med(a, c) := {"action": "request_med", "actor": a, "case": c, "justification": "recebedor ligado a 3 vítimas no mesmo dia"}

# --- deve permitir

test_n2_pede_med_no_proprio_caso if {
	acoes.allow with input as med(ator("bruno.n2", "analista_n2"), caso) with data.config as config
}

test_supervisor_pede_med_acima_do_limite_sem_estar_atribuido if {
	c := object.union(caso, {"amount_cents": 90000000})
	acoes.allow with input as med(ator("carla.supervisora", "supervisor"), c) with data.config as config
}

test_n1_atribui_caso_livre if {
	c := object.union(caso, {"status": "open", "assignee": null})
	acoes.allow with input as {"action": "assign", "actor": ator("ana.n1", "analista_n1"), "case": c} with data.config as config
}

test_n1_aprova_como_legitimo_sem_justificativa if {
	c := object.union(caso, {"assignee": "ana.n1"})
	acoes.allow with input as {"action": "decide", "outcome": "legitimate", "actor": ator("ana.n1", "analista_n1"), "case": c}
		with data.config as config
}

test_n2_confirma_fraude if {
	acoes.allow with input as {
		"action": "decide", "outcome": "fraud", "justification": "cliente confirmou o golpe por telefone",
		"actor": ator("bruno.n2", "analista_n2"), "case": caso,
	}
		with data.config as config
}

test_supervisor_reatribui if {
	acoes.allow with input as {
		"action": "reassign", "target_assignee": "ana.n1", "justification": "redistribuindo a fila do dia",
		"actor": ator("carla.supervisora", "supervisor"), "case": caso,
	}
		with data.config as config
}

# --- deve negar

test_n1_nao_pede_med if {
	c := object.union(caso, {"assignee": "ana.n1"})
	d := acoes.deny with input as med(ator("ana.n1", "analista_n1"), c) with data.config as config
	"papel sem permissão para request_med" in d
	not acoes.allow with input as med(ator("ana.n1", "analista_n1"), c) with data.config as config
}

test_n2_acima_do_limite if {
	c := object.union(caso, {"amount_cents": 600000})
	d := acoes.deny with input as med(ator("bruno.n2", "analista_n2"), c) with data.config as config
	"valor acima do limite do analista N2 no segmento varejo (até R$ 5000)" in d
}

test_med_sem_mfa_recente if {
	a := object.union(ator("bruno.n2", "analista_n2"), {"mfa_age_s": 900})
	d := acoes.deny with input as med(a, caso) with data.config as config
	"MFA recente exigido: confirme com o segundo fator (step-up)" in d
}

test_med_sem_auth_time if {
	a := object.union(ator("bruno.n2", "analista_n2"), {"mfa_age_s": null})
	not acoes.allow with input as med(a, caso) with data.config as config
}

test_med_de_transferencia_bloqueada if {
	c := object.union(caso, {"final_status": "REJECTED", "settled": false})
	d := acoes.deny with input as med(ator("bruno.n2", "analista_n2"), c) with data.config as config
	"transferência não liquidada: não há valor a recuperar pelo MED" in d
}

test_med_duplicado if {
	c := object.union(caso, {"med_status": "executed"})
	not acoes.allow with input as med(ator("bruno.n2", "analista_n2"), c) with data.config as config
}

test_kill_switch if {
	cfg := object.union(config, {"med_analista_habilitado": false})
	not acoes.allow with input as med(ator("bruno.n2", "analista_n2"), caso) with data.config as cfg
}

test_sem_config_nega_med if {
	not acoes.allow with input as med(ator("bruno.n2", "analista_n2"), caso) with data.config as {}
}

test_caso_de_outro_analista if {
	c := object.union(caso, {"assignee": "outra.pessoa"})
	d := acoes.deny with input as med(ator("bruno.n2", "analista_n2"), c) with data.config as config
	"caso não está atribuído a você" in d
}

test_n1_nao_confirma_fraude if {
	c := object.union(caso, {"assignee": "ana.n1"})
	not acoes.allow with input as {
		"action": "decide", "outcome": "fraud", "justification": "parece golpe do falso parente",
		"actor": ator("ana.n1", "analista_n1"), "case": c,
	}
		with data.config as config
}

test_fraude_sem_justificativa if {
	d := acoes.deny with input as {
		"action": "decide", "outcome": "fraud", "justification": "golpe",
		"actor": ator("bruno.n2", "analista_n2"), "case": caso,
	}
		with data.config as config
	"justificativa obrigatória (mínimo de 15 caracteres)" in d
}

test_conflito_de_interesse if {
	c := object.union(caso, {"customer_id": "cli-parente"})
	d := acoes.deny with input as med(ator("bruno.n2", "analista_n2"), c) with data.config as config
	"conflito de interesse: cliente vinculado a você" in d
}

test_segmento_nao_permitido if {
	a := object.union(ator("bruno.n2", "analista_n2"), {"segments": ["varejo"]})
	c := object.union(caso, {"segment": "pj"})
	not acoes.allow with input as med(a, c) with data.config as config
}

test_agente_nao_usa_esta_politica if {
	a := object.union(ator("bruno.n2", "analista_n2"), {"actor_type": "agent"})
	not acoes.allow with input as med(a, caso) with data.config as config
}

test_atribuir_caso_de_outro if {
	not acoes.allow with input as {"action": "assign", "actor": ator("ana.n1", "analista_n1"), "case": caso} with data.config as config
}

test_n2_nao_reatribui if {
	not acoes.allow with input as {
		"action": "reassign", "target_assignee": "ana.n1", "justification": "redistribuindo a fila do dia",
		"actor": ator("bruno.n2", "analista_n2"), "case": caso,
	}
		with data.config as config
}

test_caso_decidido_nao_muda if {
	c := object.union(caso, {"status": "decided", "outcome": "legitimate"})
	not acoes.allow with input as {
		"action": "decide", "outcome": "fraud", "justification": "mudei de ideia sobre o caso",
		"actor": ator("bruno.n2", "analista_n2"), "case": c,
	}
		with data.config as config
	not acoes.allow with input as med(ator("bruno.n2", "analista_n2"), c) with data.config as config
}

test_escalado_so_supervisor if {
	c := object.union(caso, {"status": "escalated"})
	not acoes.allow with input as med(ator("bruno.n2", "analista_n2"), c) with data.config as config
	acoes.allow with input as med(ator("carla.supervisora", "supervisor"), c) with data.config as config
}

test_acao_desconhecida if {
	not acoes.allow with input as {"action": "apagar", "actor": ator("carla.supervisora", "supervisor"), "case": caso}
		with data.config as config
}

# --- fase 6: contestação do MED executado pelo agente

caso_agente := object.union(caso, {"status": "decided", "assignee": null, "outcome": "fraud", "med_status": "executed", "decided_by_agent": true, "agent_contested": false})

contesta(a, c) := {"action": "contest_agent_med", "actor": a, "case": c, "justification": "cliente confirmou que conhece o recebedor"}

test_n2_contesta_med_do_agente if {
	acoes.allow with input as contesta(ator("bruno.n2", "analista_n2"), caso_agente) with data.config as config
}

test_n1_nao_contesta if {
	d := acoes.deny with input as contesta(ator("ana.n1", "analista_n1"), caso_agente) with data.config as config
	"papel sem permissão para contest_agent_med" in d
}

test_contestar_med_do_analista_nao_vale if {
	c := object.union(caso_agente, {"decided_by_agent": false})
	d := acoes.deny with input as contesta(ator("bruno.n2", "analista_n2"), c) with data.config as config
	"só um MED executado pelo agente pode ser contestado" in d
}

test_contestar_duas_vezes if {
	c := object.union(caso_agente, {"agent_contested": true})
	d := acoes.deny with input as contesta(ator("bruno.n2", "analista_n2"), c) with data.config as config
	"o MED do agente já foi contestado" in d
}

test_contestar_sem_justificativa if {
	p := object.union(contesta(ator("bruno.n2", "analista_n2"), caso_agente), {"justification": "não"})
	d := acoes.deny with input as p with data.config as config
	"justificativa obrigatória (mínimo de 15 caracteres)" in d
}
