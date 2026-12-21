# Playbook: conta laranja (recebedor)

## Definição

Conta laranja é a conta de um terceiro usada para receber e repassar dinheiro de fraudes. O
titular pode ter vendido o acesso, emprestado a conta ou ter tido a conta aberta com documentos
roubados. Do ponto de vista do banco recebedor, ela concentra PIX de várias vítimas diferentes.

## Sinais

- Conta aberta há pouco tempo que passa a receber muitos PIX de pagadores sem relação entre si.
- Dinheiro sai logo depois de entrar (saldo zerado em minutos), muitas vezes para outras contas novas.
- Chave aleatória ou chave criada recentemente; vários dispositivos diferentes acessando a conta.
- Recebedor já marcado em casos anteriores como destino de fraude.

## Ação

1. Marque o recebedor como suspeito no caso e relacione os outros casos com a mesma chave.
2. Quando a vítima é nossa cliente, avalie o MED pela alçada do segmento.
3. Quando a conta laranja é nossa, o PSP do recebedor pode aplicar bloqueio cautelar e deve
   comunicar a área de PLD.
4. Tipologia na decisão: `conta_laranja`.
