---
type: Dataset
title: Rutas y Frecuencias del Transporte Municipal
description: Frecuencias operativas semanales y trazado oficial de rutas municipales PumaKatari.
resource: https://datos.lapaz.bo/dataset/rutas-transporte
tags: [transporte, movilidad, lapaz]
status: stable
generated: { by: odkn-ckan/0.1.0, at: "2026-11-30T12:00:00Z" }
verified:
  - { by: "human:achirinos", at: "2026-11-30T12:10:00Z" }
stale_after: "2027-06-30T00:00:00Z"
sources:
  - id: ckan-pkg
    resource: https://datos.lapaz.bo/api/3/action/package_show?id=rutas-transporte
    title: Paquete CKAN de rutas municipales
    author: "org:sec-movilidad-lapaz"
    last_modified: "2026-11-28T00:00:00Z"
x-odkn:
  labels:
    pref_label:
      es: Rutas y frecuencias del transporte municipal
      en: Municipal transit routes and headways
    alt_label:
      es: [Rutas PumaKatari, Frecuencia La Paz BUS]
  in_series:
    ref: lapaz:series/transporte-municipal
    position: "2026-W48"
  distributions:
    - ref: https://datos.lapaz.bo/dataset/rutas-transporte/rutas-frecuencias.parquet
      format: parquet
      media_type: application/vnd.apache.parquet
  metadata:
    - standard: datapackage/2.0
      path: ./rutas-puma.datapackage.json
      ref: https://datos.lapaz.bo/dataset/rutas-transporte/datapackage.json
      sha256: a0d826f93f37bf4516c042c4c729dac6649cc7578dc7d21d3ce7a5017acc47ec
    - standard: dcat/3.0
      ref: https://datos.lapaz.bo/dataset/rutas-transporte.jsonld
      publisher:
        name: Secretaría Municipal de Movilidad
        ref: https://lapaz.bo/movilidad
      license: CC-BY-4.0
      source_adapter: ckan-v3
  contracts:
    - standard: odcs/3.2.0
      path: ./rutas-puma.odcs.yaml
      ref: https://datos.lapaz.bo/contracts/rutas-puma.odcs.yaml
      sha256: 6d793ddae3465b2cfd4e64b011d1e9760cc81dd632c01d550ff6f2ed61aaaa16
      format: parquet
  lineage:
    - relation: prov:wasDerivedFrom
      ref: lapaz:gps/telemetria-buses
      engine: dbt
      job: agg_frecuencias_semanales
      repository: https://github.com/lapaz-movilidad/etl-movilidad
  relations:
    - predicate: skos:broader
      path: /concepts/transporte-urbano.md
    - predicate: skos:broader
      ref: eurovoc:4514
    - predicate: skos:exactMatch
      ref: global:gtfs/routes
    - predicate: skos:relatedMatch
      ref: ine:censo/poblacion-distritos
  drift:
    checked_at: "2026-11-30T12:15:00Z"
    status: ok
    target_sha256: 6d793ddae3465b2cfd4e64b011d1e9760cc81dd632c01d550ff6f2ed61aaaa16
---

# Schema

| Columna | Tipo | Descripción |
| :--- | :--- | :--- |
| `ruta_id` | string | Identificador único y clave primaria de la ruta municipal. [^ckan-pkg] |
| `nombre_ruta` | string | Nombre oficial de la línea del servicio municipal. [^ckan-pkg] |
| `frecuencia_min` | integer | Intervalo promedio semanal entre salidas (1 a 120 minutos). [^ckan-pkg] |

# Notas de consumo

- Este dataset sirve como fuente tabular autoritativa para [la API de rutas](../services/rutas-api.md) y forma parte del concepto [Transporte Urbano](../concepts/transporte-urbano.md).
- En lecturas locales y MCP, los consumidores resuelven primero `./rutas-puma.odcs.yaml` y `./rutas-puma.datapackage.json`.
- El SLA de frescura (`P7D`) vive únicamente en `./rutas-puma.odcs.yaml` para evitar duplicación; el estado de chequeo CI se registra en `x-odkn.drift` sin alterar `verified`.

[^ckan-pkg]: Paquete CKAN de rutas municipales
