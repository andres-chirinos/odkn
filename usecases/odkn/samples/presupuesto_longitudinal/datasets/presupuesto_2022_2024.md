---
type: Dataset
title: "Ejecución Presupuestaria 2022–2024"
description: "Serie muestral de ejecución presupuestaria por partida y gestión fiscal con cobertura declarada y contrato tabular."
resource: "/datasets/presupuesto_muestra.csv"
tags:
  - presupuesto
  - finanzas-publicas
  - longitudinal
  - "TLP:CLEAR"
sources:
  - id: contrato-dp
    resource: "/datasets/datapackage.yaml"
    title: "Data Package de Ejecución Presupuestaria 2022–2024"
  - id: resolucion-25200
    resource: "/rules/resolucion_split_25200.md"
    title: "Resolución de División de la Partida 25200"
generated:
  by: "antigravity/odkn-v0.4"
  at: "2026-12-04T10:35:00Z"
x-odkn:
  coverage:
    temporal:
      start: 2022-01-01
      end: 2024-12-31
      accrual_periodicity: P1Y
  metadata:
    - path: /datasets/datapackage.yaml
      sha256: 56e2a6f47feed375a20458f97638d084b23e04112173ea3a285c06c153a6f406
      standard: datapackage/2.0
  contracts:
    - path: /datasets/presupuesto_muestra.schema.json
      sha256: 41df1ad5321f9b008ba99a2150c9da0d5c33ff7f3bc44bfb9728e30e502a675c
      standard: tableschema/2.0
  distributions:
    - path: /datasets/presupuesto_muestra.csv
      sha256: e6fd862cd391dca3df1227f82d4e94349888717727fd5bdf8c05063045e2f062
      media_type: text/csv
  relations:
    - predicate: dct:spatial
      ref: https://www.wikidata.org/wiki/Q750
---

# Ejecución Presupuestaria 2022–2024

Serie muestral anual de ejecución presupuestaria en bolivianos (`monto_bob`) desagregada por código de objeto del gasto (`partida_codigo`).[^contrato-dp]

La estructura física y las restricciones de cada columna se definen exclusivamente en el contrato tabular (`presupuesto_muestra.schema.json`). Para el significado semántico del código de partida, consultar [Código de Partida Presupuestaria](../variables/partida_codigo.md).

A partir de la gestión 2023, la partida `25200` se dividió en `25210` y `25220`, y la partida `25900` fue retirada.[^resolucion-25200] Para cruzar montos entre 2022 y 2023–2024 en modo `strict`, utilizar [Crosswalk de Partidas 2022–2023](../crosswalks/partidas_2022_2023.md) junto con la consulta sancionada [Armonización Longitudinal de Partidas](../computations/harmonizar_partidas.md).

[^contrato-dp]: Data Package y Table Schema de `presupuesto_muestra.csv`.
[^resolucion-25200]: Regla normativa de división 1:N de la partida `25200` y retiro `1:0` de `25900`.
