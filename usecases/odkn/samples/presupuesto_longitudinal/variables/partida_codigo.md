---
type: Variable
title: "Código de Partida Presupuestaria (`partida_codigo`)"
description: "Definición semántica Contract-First del campo partida_codigo enlazada al contrato físico y al clasificador presupuestario."
resource: "/datasets/datapackage.yaml#presupuesto_muestra/partida_codigo"
tags:
  - variable
  - presupuesto
  - "TLP:CLEAR"
sources:
  - id: contrato-presupuesto
    resource: "/datasets/datapackage.yaml"
    title: "Data Package de Ejecución Presupuestaria 2022–2024"
  - id: clasificador-oficial
    resource: "/classifications/clasificador_presupuestario.md"
    title: "Clasificador Presupuestario de Objeto del Gasto"
generated:
  by: "antigravity/odkn-v0.4"
  at: "2026-12-04T10:35:00Z"
x-odkn:
  relations:
    - predicate: dct:conformsTo
      path: /classifications/clasificador_presupuestario.md
---

# Código de Partida Presupuestaria (`partida_codigo`)

Identifica el objeto del gasto al que se imputa cada registro en [Ejecución Presupuestaria 2022–2024](../datasets/presupuesto_2022_2024.md).[^contrato-presupuesto]

El tipo físico y el patrón de formato residen exclusivamente en el contrato `presupuesto_muestra.schema.json`. Los valores válidos y sus vigencias se gobiernan por [Clasificador Presupuestario de Objeto del Gasto](../classifications/clasificador_presupuestario.md).[^clasificador-oficial]

## Caveats Longitudinales
Los códigos de la gestión 2022 no son directamente comparables fila a fila con 2023–2024 para las partidas `25200` y `25900`; los consumidores en modo `strict` deben armonizar vía [Crosswalk de Partidas 2022–2023](../crosswalks/partidas_2022_2023.md).

[^contrato-presupuesto]: Contrato físico del dataset (`datapackage.yaml`).
[^clasificador-oficial]: Clasificador oficial de partidas presupuestarias.
