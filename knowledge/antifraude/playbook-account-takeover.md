# Playbook: account takeover

## O que é

Account takeover é a tomada da conta do cliente por um terceiro: o fraudador consegue a senha e
o segundo fator (por phishing, troca de chip ou malware) e faz as transferências a partir de um
dispositivo novo, sem a participação do cliente.

## Sinais

- Dispositivo nunca visto antes, logo seguido de alteração de limite ou de cadastro de chave.
- Transferência no meio da madrugada para recebedor novo, em valor próximo ao limite diário.
- Step-up de MFA recusado ou respondido de forma diferente do padrão do cliente.

## Ação

1. Bloqueie o acesso do dispositivo novo e peça a revalidação do cliente pelos canais oficiais.
2. Diferença para a falsa central: aqui o cliente não fez a transferência. Pergunte se ele
   reconhece o dispositivo e o horário.
3. Fraude confirmada: o analista N2 pode solicitar o MED dentro da alçada.
4. Tipologia na decisão: `account_takeover`.
