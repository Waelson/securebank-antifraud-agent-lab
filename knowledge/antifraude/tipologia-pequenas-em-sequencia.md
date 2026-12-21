# Tipologia: transações pequenas em sequência

Várias transferências de valor baixo, em poucos minutos, para recebedores diferentes ou para o
mesmo recebedor. Dois usos comuns:

- teste de conta: o fraudador confere se a conta tomada funciona antes de transferir um valor alto;
- fracionamento: dividir um valor grande em partes para ficar abaixo dos limites e dos alertas.

Sinais: sequência de PIX abaixo de R$ 100,00 em menos de 10 minutos, recebedores novos, seguidos
de um PIX alto. A feature de contagem por janela do motor antifraude costuma subir o score.

Ação: tratar o PIX alto que vem depois como provável account takeover e conferir o dispositivo.
