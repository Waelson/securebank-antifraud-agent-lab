# Políticas (Rego)

Políticas do OPA embutido nos serviços Go (pacote `services/pkg/opax`). Por convenção,
todo pacote expõe `allow` (boolean) e `deny` (set de motivos em texto).

| Arquivo | Pacote | Fase |
|---|---|---|
| `analista_acoes.rego` | `analista.acoes` | 3 |
| `med_autonomia.rego` | `med.autonomia` | 6 |
| `mcp_ferramentas.rego` | `mcp.ferramentas` | 5 |

Os testes ficam em `tests/` (casos "deve permitir" e "deve negar") e rodam no CI com
`opa test policies -v`. O `data.config` (limites e kill switch) não fica aqui: vem do
PostgreSQL pelo bundle-server, com aprovação de quatro olhos.
