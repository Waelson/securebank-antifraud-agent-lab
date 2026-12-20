# ADR 0005: simulador de eventos discretos e um evento de decisão por transferência

**Status:** aceita (fase 1)

- **Relógio simulado.** O simulador anda pelos eventos: chegadas do tráfego normal (cerca de
  3 PIX por cliente por dia, com peso por hora) e passos dos cenários, com os intervalos do
  YAML em segundos simulados. O ritmo real é só o TPS. Assim 10 mil transações cobrem dias
  simulados em minutos, e as janelas de 1 h e 24 h do antifraude veem um comportamento
  plausível. O core aceita `simulated_at` só com `LAB_MODE=true` e de clients do laboratório.
- **Um `pix.transfer.decided` por transferência.** STEP_UP não emite na hora: o evento sai
  quando o step-up é resolvido (confirmado, negado ou expirado). Com isso "total do core =
  total da auditoria" por `simulation_run_id` vira uma conta exata.
- **Recusa na validação não é transferência.** Saldo insuficiente, limite diário e conta
  inativa voltam 4xx sem criar transferência nem evento; o placar mostra essas linhas como
  "recusada no core".
- **Antifraude provisório com estado em memória.** As features de velocidade e recebedor
  ficam na memória do serviço, indexadas pelo relógio das transações. Reiniciar o serviço zera
  o histórico; a feature store em Redis entra na fase 2, junto com o modelo.
- **Conta de liquidação sem saldo.** A contrapartida dos PIX Out é uma conta `clearing` cujo
  saldo sai do razão, para não virar uma linha disputada por todas as transações.
- **Jaeger com memória limitada.** Cada PIX gera cerca de 60 spans. O Jaeger guarda no máximo
  4 mil traces (`JAEGER_MAX_TRACES`), suficiente para abrir as transações recentes do log ao vivo.
