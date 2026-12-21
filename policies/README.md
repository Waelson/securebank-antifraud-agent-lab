# Políticas (Rego)

Políticas do OPA embutido nos serviços Go (pacote `services/pkg/opax`). Por convenção,
todo pacote expõe `allow` (boolean) e `deny` (set de motivos em texto).

| Arquivo | Pacote | Fase |
|---|---|---|
| `analista_acoes.rego` | `analista.acoes` | 3 |
| `med_autonomia.rego` | `med.autonomia` | 6 |
| `mcp_ferramentas.rego` | `mcp.ferramentas` | 5 |

Os testes ficam em `tests/` (casos "deve permitir" e "deve negar") e rodam no CI com
`opa test policies -v` (e `opa check --strict`, `opa fmt`).

O `data.config` em vigor não fica aqui: vem do PostgreSQL do serviço `politicas`, com
aprovação de quatro olhos (ADR 0008). `analista_acoes.config.json` é só a carga inicial, usada
na primeira subida.

## analista.acoes

Input: `action` (`assign`, `reassign`, `escalate`, `decide`, `request_med`), `actor` (`id`,
`roles`, `actor_type`, `segments`, `mfa_age_s`), `case` (segmento, cliente, status,
responsável, valor, `settled`, `med_status`, desfecho), e conforme a ação `outcome`,
`justification` e `target_assignee`.

| Ação | Quem | Outras condições |
|---|---|---|
| `assign` | N1, N2, supervisor | caso sem responsável e não decidido |
| `reassign` | supervisor | destinatário diferente do atual, justificativa |
| `escalate` | N1, N2 (responsável) | justificativa |
| `decide` | N1 (só legítima), N2, supervisor (responsável) | justificativa para fraude |
| `request_med` | N2, supervisor (responsável) | kill switch ligado, transferência liquidada, MED ainda não executado, MFA recente, valor até o limite do N2 no segmento (o supervisor não tem limite) |

Valem para todas: só `actor_type` humano, segmento do caso entre os permitidos ao analista,
sem conflito de interesse (`data.config.vinculos`), e caso escalado só com o supervisor.
"Responsável" quer dizer que o caso está atribuído a quem age; o supervisor atua em qualquer
caso.

## mcp.ferramentas

Avaliada pelos servidores MCP (`mcp-casos`, `mcp-clientes`, `mcp-conhecimento`) a cada
`tools/call`, com o bundle `mcp`. `mcp_ferramentas.config.json` é a carga inicial do
`data.config`.

Input: `server`, `tool`, `actor` (`client`, `actor_type`, `subject`, `username`, `roles`,
`segments`, `tenant`, do token), `case` (status e segmento do caso preso na URL da sessão),
`entities` (tokens citados nos argumentos) e `case_entities` (tokens que pertencem ao caso).

| Regra | Nega quando |
|---|---|
| kill switch | `ferramentas_habilitadas` é falso |
| só agente | `actor_type` diferente de `agent` |
| allowlist | o client não está em `clientes` ou a ferramenta não está na lista dele |
| em nome do analista (`agente-assistente`) | o token não tem um usuário humano, o analista não tem papel de leitura de casos (`papeis_analista`) ou o segmento do caso não está entre os dele |
| caso preso | um argumento cita uma entidade que não é do caso da sessão |
| tenant | em `mcp-conhecimento`, o tenant do token é diferente de `config.tenant` |

No modo `proprio` (`agente-investigador`, fase 6) só valem o kill switch, o `actor_type`, a
allowlist, o caso preso e o tenant.
