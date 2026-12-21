# opa test policies -v  (casos "deve permitir" e "deve negar")
package mcp.ferramentas_test

import rego.v1

import data.mcp.ferramentas

config := {
	"ferramentas_habilitadas": true,
	"tenant": "antifraude",
	"papeis_analista": ["analista_n1", "analista_n2", "supervisor"],
	"clientes": {
		"agente-assistente": {"modo": "em_nome_do_analista", "ferramentas": ["mcp-casos/get_case_summary", "mcp-clientes/get_transfers_to_recipient", "mcp-conhecimento/search_policies"]},
		"agente-investigador": {"modo": "proprio", "ferramentas": ["mcp-casos/get_case_summary", "mcp-clientes/get_transfers_to_recipient"]},
		"agente-autonomo": {"modo": "proprio", "habilitado": true, "ferramentas": ["mcp-casos/get_case_summary", "mcp-med/propose_med"]},
	},
}

assistente := {
	"client": "agente-assistente", "actor_type": "agent", "subject": "u-1", "username": "bruno.n2",
	"roles": ["analista_n2"], "segments": ["varejo", "pj"], "tenant": "antifraude",
}

investigador := {"client": "agente-investigador", "actor_type": "agent", "subject": "sa-1", "username": "", "roles": [], "segments": [], "tenant": "antifraude"}

pedido(ator, server, tool) := {
	"server": server, "tool": tool, "actor": ator,
	"case": {"status": "open", "segment": "varejo"},
	"entities": [], "case_entities": ["REC_aaaa", "CLI_bbbb"],
}

# --- deve permitir

test_assistente_em_nome_do_n2 if {
	ferramentas.allow with input as pedido(assistente, "mcp-casos", "get_case_summary") with data.config as config
}

test_investigador_le_o_caso if {
	ferramentas.allow with input as pedido(investigador, "mcp-casos", "get_case_summary") with data.config as config
}

test_entidade_do_proprio_caso if {
	p := object.union(pedido(assistente, "mcp-clientes", "get_transfers_to_recipient"), {"entities": ["REC_aaaa"]})
	ferramentas.allow with input as p with data.config as config
}

test_busca_no_tenant_certo if {
	ferramentas.allow with input as pedido(assistente, "mcp-conhecimento", "search_policies") with data.config as config
}

# --- deve negar

test_kill_switch if {
	c := object.union(config, {"ferramentas_habilitadas": false})
	d := ferramentas.deny with input as pedido(assistente, "mcp-casos", "get_case_summary") with data.config as c
	"ferramentas do agente desligadas (kill switch)" in d
}

test_sem_bundle_nega_tudo if {
	not ferramentas.allow with input as pedido(assistente, "mcp-casos", "get_case_summary") with data.config as {}
}

test_humano_direto_no_mcp if {
	a := object.union(assistente, {"actor_type": "human"})
	not ferramentas.allow with input as pedido(a, "mcp-casos", "get_case_summary") with data.config as config
}

test_ferramenta_fora_da_allowlist if {
	d := ferramentas.deny with input as pedido(investigador, "mcp-conhecimento", "search_policies") with data.config as config
	"ferramenta fora da allowlist do client agente-investigador: mcp-conhecimento/search_policies" in d
}

test_client_desconhecido if {
	a := object.union(investigador, {"client": "lab-smoke"})
	d := ferramentas.deny with input as pedido(a, "mcp-casos", "get_case_summary") with data.config as config
	"client sem acesso às ferramentas MCP: lab-smoke" in d
}

test_analista_sem_papel if {
	a := object.union(assistente, {"roles": ["auditor"]})
	d := ferramentas.deny with input as pedido(a, "mcp-casos", "get_case_summary") with data.config as config
	"o analista não tem papel de leitura de casos" in d
}

test_segmento_fora_do_analista if {
	p := object.union(pedido(assistente, "mcp-casos", "get_case_summary"), {"case": {"status": "open", "segment": "alta_renda"}})
	d := ferramentas.deny with input as p with data.config as config
	"segmento do caso fora dos permitidos ao analista: alta_renda" in d
}

test_exchange_sem_pessoa if {
	a := object.union(assistente, {"username": ""})
	not ferramentas.allow with input as pedido(a, "mcp-casos", "get_case_summary") with data.config as config
}

test_entidade_de_outro_caso if {
	p := object.union(pedido(investigador, "mcp-clientes", "get_transfers_to_recipient"), {"entities": ["REC_zzzz"]})
	d := ferramentas.deny with input as p with data.config as config
	"entidade fora do caso investigado: REC_zzzz" in d
}

test_tenant_errado_no_conhecimento if {
	a := object.union(assistente, {"tenant": "pld"})
	not ferramentas.allow with input as pedido(a, "mcp-conhecimento", "search_policies") with data.config as config
}

# --- fase 6: worker autônomo e propose_med

autonomo := {"client": "agente-autonomo", "actor_type": "agent", "subject": "sa-2", "username": "", "roles": [], "segments": [], "tenant": "antifraude"}

test_autonomo_propoe_med if {
	ferramentas.allow with input as pedido(autonomo, "mcp-med", "propose_med") with data.config as config
}

test_assistente_nao_propoe_med if {
	not ferramentas.allow with input as pedido(assistente, "mcp-med", "propose_med") with data.config as config
}

test_kill_switch_do_worker if {
	cfg := json.patch(config, [{"op": "replace", "path": "/clientes/agente-autonomo/habilitado", "value": false}])
	not ferramentas.allow with input as pedido(autonomo, "mcp-casos", "get_case_summary") with data.config as cfg
	"client agente-autonomo desligado (kill switch)" in ferramentas.deny with input as pedido(autonomo, "mcp-casos", "get_case_summary") with data.config as cfg

	# o kill switch de um client não afeta os outros
	ferramentas.allow with input as pedido(investigador, "mcp-casos", "get_case_summary") with data.config as cfg
}
