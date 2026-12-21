"""Agente investigador assistido (fase 5).

O agente monta o dossiê de um caso e responde ao analista na tela do caso, só com
ferramentas de leitura dos servidores MCP em Go (mcp-casos, mcp-clientes, mcp-conhecimento).

- ``identity``: token exchange (em nome do analista) e client credentials (avaliação);
- ``tools``: ferramentas MCP com allowlist e hash de cada definição;
- ``schemas``: saída em JSON schema (dossiê e resposta do chat);
- ``citations``: validador de citações (só vale ref devolvida por ferramenta nesta execução);
- ``llm``: OpenAI (LangChain) ou o modelo roteirizado local, sem chave;
- ``agent``: a investigação, com orçamento de chamadas e timeout;
- ``app``: API HTTP chamada pelo BFF da análise;
- ``evals``: dataset de avaliação (casos e red team) e execução no Langfuse.
"""

AGENT_VERSION = "agente-0.5.0"
