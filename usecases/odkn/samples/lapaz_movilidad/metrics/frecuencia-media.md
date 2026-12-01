---
type: Metric
title: Frecuencia Media por Ruta
description: Promedio semanal del intervalo operativo entre salidas por ruta municipal activa.
tags: [metrica, movilidad, frecuencia]
status: stable
generated: { by: "human:achirinos", at: "2026-11-30T12:00:00Z" }
verified:
  - { by: "human:achirinos", at: "2026-11-30T12:05:00Z" }
stale_after: "2027-06-30T00:00:00Z"
sources:
  - id: manual-movilidad
    resource: /datasets/rutas-puma.md
    title: Dataset de rutas y frecuencias municipales
    author: "org:sec-movilidad-lapaz"
    last_modified: "2026-11-28T00:00:00Z"
x-odkn:
  lineage:
    - relation: prov:wasDerivedFrom
      path: /datasets/rutas-puma.md
  relations:
    - predicate: skos:broader
      path: /concepts/transporte-urbano.md
    - predicate: skos:relatedMatch
      ref: global:kpis/headway-mean
---

# Definición

`Frecuencia Media por Ruta` calcula `AVG(frecuencia_min)` por `ruta_id` a partir de [Rutas y Frecuencias del Transporte Municipal](../datasets/rutas-puma.md).[^manual-movilidad]

Como métrica (`type: Metric`), declara su procedencia operativa mediante `x-odkn.lineage` y sus enlaces conceptuales vía `x-odkn.relations`, sin adjuntar `x-odkn.contracts` de tabla o servicio.

[^manual-movilidad]: Dataset de rutas y frecuencias municipales
