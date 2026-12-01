---
type: Dataset
title: Rutas y Frecuencias del Transporte Municipal (v0)
description: Instantánea histórica del esquema v0 reemplazada por el dataset actual de rutas PumaKatari.
resource: https://datos.lapaz.bo/archive/rutas-v0
tags: [transporte, movilidad, archivo]
status: deprecated
superseded_by: /datasets/rutas-puma.md
generated: { by: odkn-ckan/0.1.0, at: "2026-06-01T10:00:00Z" }
verified:
  - { by: "human:achirinos", at: "2026-06-02T09:00:00Z" }
stale_after: "2027-06-30T00:00:00Z"
sources:
  - id: archivo-v0
    resource: https://datos.lapaz.bo/archive/rutas-v0
    title: Archivo histórico municipal v0
    last_modified: "2026-05-20T00:00:00Z"
x-odkn:
  metadata:
    - standard: datapackage/2.0
      path: ./rutas-puma-v0.datapackage.json
      ref: https://datos.lapaz.bo/archive/rutas-v0.datapackage.json
      sha256: dba6757decb7e63bf9fcb2cdedc236dfadbc71be843879548740493c82a26381
  relations:
    - predicate: skos:broader
      path: /concepts/transporte-urbano.md
---

# Estado histórico

Este concepto está marcado como `deprecated` y ha sido reemplazado por [Rutas y Frecuencias del Transporte Municipal](./rutas-puma.md).[^archivo-v0]

Dado su estado `deprecated`, tanto el plano de lectura como el de validación ignoran la URL remota `ref:` y conservan `./rutas-puma-v0.datapackage.json` como instantánea histórica autoritativa.

[^archivo-v0]: Archivo histórico municipal v0
