// Servidores MCP do agente investigador (fase 5: só leitura), um binário para os três:
//
//	mcp serve   MCP_SERVER=casos        mcp-casos: resumo do caso, histórico, casos ligados e
//	                                    attach_agent_output (só o código do agente, não o LLM)
//	            MCP_SERVER=clientes     mcp-clientes: cliente, recebedor, aparelho
//	            MCP_SERVER=conhecimento mcp-conhecimento: busca na plataforma de conhecimento
//
// Transporte Streamable HTTP (sem estado) em /mcp/cases/{case_id}: a sessão nasce presa ao
// caso investigado, e nenhuma ferramenta recebe case_id do LLM. A cada tools/call:
//
//  1. valida o JWT do agente (JWKS do Keycloak, audiência do próprio servidor);
//  2. valida os argumentos contra o JSON Schema da ferramenta (sem campos extras);
//  3. lê o caso na API de casos com a identidade do próprio servidor (não repassa o token);
//  4. troca CPF, nome, chave PIX, aparelho, cliente e transferência por tokens
//     (pseudonimizador);
//  5. pergunta ao OPA embutido (mcp.ferramentas): allowlist do client, kill switch,
//     interseção com o analista no token exchange, entidades só do caso;
//  6. devolve a resposta delimitada, marcada como conteúdo externo e com tamanho limitado;
//  7. publica agent.action (tool_called ou tool_denied) para a auditoria.
package main

import (
	"github.com/waelson/securebank-antifraud-agent-lab/services/pkg/svcx"
)

const version = "0.5.0"

func main() {
	svcx.Main("mcp", map[string]svcx.Command{"serve": serve})
}
