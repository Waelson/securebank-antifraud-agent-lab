# ADR 0007: MLflow com champion e challenger, e o servidor num processo só

**Status:** aceita (fase 2)

- **Registry por alias.** O modelo `antifraude-xgb` tem os aliases `champion` (decide),
  `challenger` (shadow) e `previous` (o champion anterior, para voltar). A inferência consulta
  os aliases a cada 30 s e troca o modelo de forma atômica. Treinar (`make ml-train`) registra
  um challenger; promover (`make ml-promote`) é um passo explícito, depois de olhar o
  `make ml-compare` numa execução do simulador.
- **Pacote do modelo.** Cada versão leva `model.json` (XGBoost), `calibrator.json`
  (isotônica) e `meta.json` (lista de features, versão das faixas, referência do PSI). A
  inferência baixa pela API REST do MLflow e confere a lista de features; não depende do
  pacote `mlflow` em produção.
- **Shadow nunca decide.** O challenger pontua a mesma requisição, o gateway publica
  `shadow_score` em `fraud.evaluated` e conta a concordância (`fraud.shadow.decisions`), e a
  decisão é sempre do champion.
- **Calibração e faixas.** O score é a probabilidade calibrada (isotônica num trecho do
  tempo que o modelo não viu, com suavização). O treino propõe cortes (bloqueio a partir de
  probabilidade 0,9, step-up para chegar a 88% de recall, flag para no máximo 4,5% de
  alertas), mas quem vale é o `services/fraud/bands.json` versionado (`faixas-v2`); o treino
  mede os dois e registra se o arquivo cumpre os critérios.
- **Motivos só quando importam.** TreeSHAP custa perto de 1 ms por transação contra 0,1 ms do
  score; os motivos são calculados só acima do corte `flag` do segmento, que o gateway manda
  na requisição. As matrizes do XGBoost usam uma thread (`OMP_NUM_THREADS=1`): com o pool
  OpenMP, montar uma matriz de uma linha numa máquina ocupada passava de 5 ms e derrubava o
  p99.
- **MLflow num processo só.** `mlflow server` sobe um processo de CLI, um worker e os
  consumidores de jobs (perto de 2,5 GB). A imagem roda o app do MLflow direto no uvicorn,
  com jobs desligados (~220 MB), SQLite e artefatos no volume `mlflow-data`, telemetria
  desligada e cabeçalho `Host` restrito.
