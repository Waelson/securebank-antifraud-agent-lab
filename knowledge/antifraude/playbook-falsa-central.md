# Playbook: golpe da falsa central

## Como o golpe funciona

O golpista liga para o cliente fingindo ser a central de segurança do banco. Diz que houve uma
compra suspeita ou uma invasão da conta e pede que o cliente faça um PIX para uma "conta de
segurança" ou "conta de proteção" enquanto o problema é resolvido. Muitas vezes o número que
aparece no celular imita o do banco e o golpista já sabe dados reais do cliente.

## Sinais na transação

- Primeiro PIX do cliente para aquela chave, com valor alto para o perfil dele.
- Chave do recebedor criada há poucos dias, recebedor pessoa física sem relação com o cliente.
- Cliente em ligação no momento da transação (quando o app informa) e urgência fora do padrão.
- Várias transferências seguidas para a mesma chave, cada uma perto do limite.

## O que o analista faz

1. Confirme com o cliente, por canal oficial, se ele recebeu ligação do "banco" pedindo a transferência.
2. Verifique se o recebedor aparece em outros casos (grafo de relacionamentos da tela do caso).
3. Se a fraude for confirmada e houver contestação do cliente, o analista N2 pode solicitar o MED
   dentro da alçada (ver "Alçadas e critérios para solicitar o MED").
4. Registre a tipologia `falsa_central` na decisão do caso: ela vira rótulo de treino do modelo.

## O que não fazer

O banco nunca pede transferência para conta de segurança. Não oriente o cliente a "testar" a
conta com um PIX pequeno. Não execute devolução sem a análise do caso.
