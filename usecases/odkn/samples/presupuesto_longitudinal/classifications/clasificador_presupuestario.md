---
type: Classification
title: "Clasificador Presupuestario de Objeto del Gasto"
description: "Lista controlada de códigos de partidas presupuestarias con vigencia temporal semiabierta [valid_from, valid_to)."
resource: "/classifications/clasificador_presupuestario.csv"
tags:
  - clasificador
  - presupuesto
  - "TLP:CLEAR"
sources:
  - id: dp-clasificador
    resource: "/classifications/datapackage.yaml"
    title: "Data Package del Clasificador Presupuestario"
generated:
  by: "antigravity/odkn-v0.4"
  at: "2026-12-04T10:35:00Z"
x-odkn:
  metadata:
    - path: /classifications/datapackage.yaml
      sha256: 5d0362bcf833cb8b23b44138756738e2bd58a1c1065e4403ae0d8016606e2212
      standard: datapackage/2.0
  contracts:
    - path: /classifications/clasificador_presupuestario.schema.json
      sha256: 801ec4b1777f8ac512a808ceef08097621d345ec8b8920942d04efa50df72681
      standard: tableschema/2.0
  distributions:
    - path: /classifications/clasificador_presupuestario.csv
      sha256: 358955b19c8afac498aa265d030f114c4ad412021a5d061f7a96864d213bf0d8
      media_type: text/csv
---

# Clasificador Presupuestario de Objeto del Gasto

Catálogo tabular de partidas presupuestarias de 5 dígitos (`code`, `label`, `parent_code`, `valid_from`, `valid_to`, `notes`).[^dp-clasificador]

Los códigos y sus fechas de vigencia viven en `clasificador_presupuestario.csv` y no se duplican en Markdown. Para cambios entre gestiones (escisión de `25200` y retiro de `25900`), consultar [Crosswalk de Partidas 2022–2023](../crosswalks/partidas_2022_2023.md).

[^dp-clasificador]: Data Package y Table Schema de `clasificador_presupuestario.csv`.
