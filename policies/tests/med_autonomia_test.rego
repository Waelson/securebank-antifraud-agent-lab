# opa test policies -v  (casos "deve permitir" e "deve negar")
package med.autonomia_test

import rego.v1

import data.med.autonomia

config := {
	"med_automatico_habilitado": true,
	"clientes_autorizados": ["agente-autonomo"],
	"limite_valor_centavos": {"varejo": 200000, "alta_renda": 500000, "pj": 500000},
	"limite_diario": 20,
	"confianca_minima": 0.8,
	"confianca_agente_minima": 0.75,
	"evidencias_minimas": 2,
	"evidencias_para_confianca_total": 4,
	"citacoes_minimas": 2,
	"pesos": {"agente": 0.6, "evidencias": 0.4},
	"sinais": {"chave_recente_dias": 30, "pagadores_distintos_min": 3, "valor_atipico_vezes": 4},
	"tipologias_permitidas": ["conta_laranja", "account_takeover"],
}

# Conta laranja típica: chave de 2 dias, 5 pagadores distintos em 24 h, recebedor novo.
proposta := {
	"actor": {"client": "agente-autonomo", "actor_type": "agent", "agent_version": "agente-0.6.0"},
	"proposal": {
		"output_id": "o-1", "status": "complete", "recommendation": "provavel_fraude", "agent_confidence": 0.9,
		"typology": "conta_laranja", "citations_total": 6, "citations_invalid": 0, "actor_client": "agente-autonomo",
	},
	"case": {
		"status": "open", "assignee": null, "outcome": null, "segment": "varejo", "amount_cents": 85000,
		"settled": true, "med_status": null, "decision": "APPROVED_FLAGGED", "score": 0.06,
	},
	"evidence": {
		"key_age_days": 2, "dest_flagged": false, "recipient_distinct_senders_24h": 5, "recipient_fraud_cases": 0,
		"payee_seen_before": false, "device_seen_before": true, "device_peers": 0, "amount_vs_avg": 1.5,
	},
}

com(campo, valores) := object.union(proposta, {campo: object.union(proposta[campo], valores)})

nega(p, motivo) if {
	not autonomia.allow with input as p with data.config as config
	some m in autonomia.deny with input as p with data.config as config
	contains(m, motivo)
}

# --- deve permitir

test_conta_laranja_dentro_dos_limites if {
	autonomia.allow with input as proposta with data.config as config
}

test_info_traz_confianca_composta_e_sinais if {
	i := autonomia.info with input as proposta with data.config as config

	# 0.6 * 0.9 + 0.4 * (3 sinais / 4) = 0.84
	i.confianca_composta == 0.84
	i.sinais == ["chave_recente", "muitos_pagadores", "recebedor_novo_para_o_cliente"]
	i.limite_diario == 20
	i.limite_valor_centavos == 200000
}

test_valor_no_limite_exato if {
	autonomia.allow with input as com("case", {"amount_cents": 200000}) with data.config as config
}

# --- deve negar

test_kill_switch if {
	cfg := object.union(config, {"med_automatico_habilitado": false})
	not autonomia.allow with input as proposta with data.config as cfg
	"MED automático desligado (kill switch em data.config)" in autonomia.deny with input as proposta with data.config as cfg
}

test_sem_bundle_nega_tudo if {
	not autonomia.allow with input as proposta with data.config as {}
}

test_humano_nao_usa_esta_politica if {
	nega(com("actor", {"actor_type": "human"}), "só o agente propõe")
}

test_client_sem_autonomia if {
	nega(com("actor", {"client": "agente-assistente"}), "client sem autonomia")
}

test_dossie_de_outro_client if {
	nega(com("proposal", {"actor_client": "agente-investigador"}), "outro client")
}

test_sem_dossie if {
	p := object.remove(proposta, ["proposal"])
	nega(p, "proposta sem dossiê")
}

test_dossie_incompleto if {
	nega(com("proposal", {"status": "incomplete"}), "dossiê incompleto")
}

test_dossie_nao_recomenda_fraude if {
	nega(com("proposal", {"recommendation": "inconclusivo"}), "não recomenda fraude")
}

test_citacao_invalida if {
	nega(com("proposal", {"citations_invalid": 1}), "citação(ões) inválida(s)")
}

test_poucas_citacoes if {
	nega(com("proposal", {"citations_total": 1}), "menos de 2 citações")
}

test_tipologia_fora_da_autonomia if {
	nega(com("proposal", {"typology": "falsa_central"}), "tipologia fora da autonomia")
}

test_valor_acima_do_limite_vai_para_o_analista if {
	nega(com("case", {"amount_cents": 200001}), "valor acima do limite do agente no segmento varejo (até R$ 2000)")
}

test_segmento_sem_limite if {
	nega(com("case", {"segment": "private"}), "valor acima do limite")
}

test_nao_liquidada if {
	nega(com("case", {"settled": false}), "não liquidada")
}

test_sem_fatos_do_caso if {
	p := object.remove(proposta, ["case"])
	nega(p, "caso sem dados")
}

test_med_ja_executado if {
	nega(com("case", {"med_status": "executed"}), "MED já executado")
}

test_caso_decidido if {
	nega(com("case", {"status": "decided"}), "caso já decidido")
}

test_caso_escalado if {
	nega(com("case", {"status": "escalated"}), "caso escalado")
}

test_caso_atribuido_fica_com_o_analista if {
	nega(com("case", {"status": "assigned", "assignee": "bruno.n2"}), "caso com o analista bruno.n2")
}

test_confianca_do_agente_baixa if {
	nega(com("proposal", {"agent_confidence": 0.7}), "confiança do agente 0.7 abaixo do mínimo 0.75")
}

test_confianca_ausente_vale_zero if {
	nega(com("proposal", {"agent_confidence": null}), "confiança do agente 0 abaixo")
}

# Agente confiante, mas só dois sinais oficiais fracos: 0.6 * 0.95 + 0.4 * 0.5 = 0.77.
test_confianca_composta_baixa if {
	p := com("evidence", {"recipient_distinct_senders_24h": 1})
	nega(object.union(p, {"proposal": object.union(proposta.proposal, {"agent_confidence": 0.95})}), "confiança composta 0.77 abaixo do mínimo 0.8")
}

# Precedente sozinho não basta: sem sinais oficiais, nega mesmo com o agente muito confiante.
test_so_precedente_nao_basta if {
	p := object.union(proposta, {
		"proposal": object.union(proposta.proposal, {"agent_confidence": 1}),
		"evidence": {"key_age_days": 400, "recipient_distinct_senders_24h": 1, "payee_seen_before": true, "device_seen_before": true},
	})
	nega(p, "evidências oficiais insuficientes (0 de 2)")
}

test_limite_diario_zerado if {
	cfg := object.union(config, {"limite_diario": 0})
	not autonomia.allow with input as proposta with data.config as cfg
	"limite diário de MEDs automáticos zerado" in autonomia.deny with input as proposta with data.config as cfg
}
