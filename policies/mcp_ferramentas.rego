# Ferramentas MCP do agente (fase 5: leitura; fase 6: propose_med e o worker autônomo).
#
# Avaliada pelo OPA embutido (services/pkg/opax) em cada servidor MCP (mcp-casos,
# mcp-clientes, mcp-conhecimento, mcp-med) a cada tools/call, com o bundle "mcp" do
# bundle-server: este Rego (do Git) + data.config (PostgreSQL, quatro olhos). Dois kill
# switches: data.config.ferramentas_habilitadas (todas as ferramentas) e
# clientes.<client>.habilitado (um client só, ex.: o worker autônomo agente-autonomo).
#
# input:
#   server         mcp-casos | mcp-clientes | mcp-conhecimento | mcp-med
#   tool           nome da ferramenta (ex.: get_case_summary)
#   actor          {client, actor_type, subject, username, roles[], segments[], tenant} (do token)
#   case           {status, segment} do caso ao qual a sessão MCP está presa (da API de casos)
#   entities       tokens de entidades citados nos argumentos (ex.: recebedor)
#   case_entities  tokens das entidades que pertencem ao caso
#
# Dois modos de identidade:
#   em_nome_do_analista  token exchange (agente-assistente): vale a interseção entre o que o
#                        agente pode (allowlist) e o que o analista pode (papel e segmento).
#   proprio              client credentials (agente-investigador na avaliação, agente-autonomo
#                        no worker por evento): só a allowlist.
package mcp.ferramentas

import rego.v1

default allow := false

allow if count(deny) == 0

default cfg := {}

cfg := data.config

clientes := object.get(cfg, "clientes", {})

cliente := clientes[input.actor.client]

ferramenta := sprintf("%s/%s", [input.server, input.tool])

deny contains "ferramentas do agente desligadas (kill switch)" if {
	not object.get(cfg, "ferramentas_habilitadas", false)
}

deny contains "só o agente usa os servidores MCP (actor_type precisa ser agent)" if {
	input.actor.actor_type != "agent"
}

deny contains msg if {
	not clientes[input.actor.client]
	msg := sprintf("client sem acesso às ferramentas MCP: %v", [input.actor.client])
}

deny contains msg if {
	cliente
	object.get(cliente, "habilitado", true) != true
	msg := sprintf("client %v desligado (kill switch)", [input.actor.client])
}

deny contains msg if {
	cliente
	not ferramenta in object.get(cliente, "ferramentas", [])
	msg := sprintf("ferramenta fora da allowlist do client %v: %v", [input.actor.client, ferramenta])
}

# Em nome do analista: o agente nunca enxerga mais do que o analista enxergaria.
em_nome_do_analista if cliente.modo == "em_nome_do_analista"

deny contains "token exchange sem analista: o sub precisa ser uma pessoa" if {
	em_nome_do_analista
	object.get(input.actor, "username", "") == ""
}

deny contains "o analista não tem papel de leitura de casos" if {
	em_nome_do_analista
	papeis := {r | some r in input.actor.roles}
	count(papeis & {r | some r in object.get(cfg, "papeis_analista", [])}) == 0
}

deny contains msg if {
	em_nome_do_analista
	not input.case.segment in input.actor.segments
	msg := sprintf("segmento do caso fora dos permitidos ao analista: %v", [input.case.segment])
}

# A sessão MCP está presa a um caso: argumentos só podem citar entidades desse caso.
deny contains msg if {
	some e in input.entities
	not e in input.case_entities
	msg := sprintf("entidade fora do caso investigado: %v", [e])
}

deny contains "tenant do token diferente do tenant da plataforma de conhecimento" if {
	input.server == "mcp-conhecimento"
	object.get(input.actor, "tenant", "") != object.get(cfg, "tenant", "antifraude")
}
