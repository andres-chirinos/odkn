---
type: Rule
title: "Resolución de División de la Partida 25200 y Retiro de 25900"
description: "Regla normativa y metodológica que justifica la escisión 1:N (60% / 40%) de la partida 25200 y el retiro 1:0 de 25900 desde 2023."
tags:
  - rule
  - presupuesto
  - "TLP:CLEAR"
sources:
  - id: normativa-demo
    resource: "https://example.org/normativa/resolucion-presupuestaria-2023"
    title: "Resolución Ministerial de Actualización del Clasificador Presupuestario 2023 (Ejemplo)"
generated:
  by: "antigravity/odkn-v0.4"
  at: "2026-12-04T10:35:00Z"
---

# Resolución de División de la Partida 25200 y Retiro de 25900

A partir del 1 de enero de 2023, el clasificador presupuestario escinde la partida `25200` (*Estudios e Investigaciones y Auditorías Externas*) en dos partidas independientes: `25210` (*Consultorías por Producto*) y `25220` (*Auditorías Externas*), y retira la partida `25900` sin sucesora directa.[^normativa-demo]

## Criterio de Asignación Ponderada
Con base en la ejecución histórica de contratos de la gestión 2022, los montos aditivos (`monto_bob`) registrados bajo `25200` se redistribuyen en `0.60` hacia `25210` y `0.40` hacia `25220` (suma exacta `1.0`). Esta asignación aplica exclusivamente a medidas aditivas y está prohibida sobre tasas o indicadores no aditivos.

[^normativa-demo]: Resolución normativa de referencia del ejemplo piloto.
