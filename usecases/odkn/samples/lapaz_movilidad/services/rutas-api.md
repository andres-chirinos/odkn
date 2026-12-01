---
type: API Endpoint
title: API de Rutas y Frecuencias Municipales
description: Endpoint HTTP/REST de consulta de rutas activas y sus frecuencias vigentes.
resource: https://api.lapaz.bo/movilidad/v1/rutas
tags: [api, transporte, movilidad]
status: stable
generated: { by: odkn-ckan/0.1.0, at: "2026-11-30T12:00:00Z" }
verified:
  - { by: "human:achirinos", at: "2026-11-30T12:12:00Z" }
stale_after: "2027-06-30T00:00:00Z"
sources:
  - id: api-docs
    resource: https://api.lapaz.bo/movilidad/v1/openapi.yaml
    title: Especificación pública OpenAPI de movilidad
    author: "team:movilidad-api"
    last_modified: "2026-11-29T00:00:00Z"
x-odkn:
  metadata:
    - standard: dcat/3.0
      ref: https://datos.lapaz.bo/services/rutas-api.jsonld
      publisher:
        name: Secretaría Municipal de Movilidad
        ref: https://lapaz.bo/movilidad
  contracts:
    - standard: openapi/3.1.0
      path: ./rutas-api.openapi.yaml
      ref: https://api.lapaz.bo/movilidad/v1/openapi.yaml
      sha256: f5d00b2e8ae78900ceb54ecc05313c2b783d39792d899f6110d8491b49227480
      format: json
  lineage:
    - relation: prov:wasDerivedFrom
      path: /datasets/rutas-puma.md
  relations:
    - predicate: skos:related
      path: /concepts/transporte-urbano.md
    - predicate: skos:exactMatch
      ref: global:gtfs/routes-api
---

# Especificación de servicio

El contrato técnico en `./rutas-api.openapi.yaml` describe el recurso `GET /rutas`.[^api-docs]

Los datos servidos derivan del dataset [Rutas y Frecuencias del Transporte Municipal](../datasets/rutas-puma.md).

[^api-docs]: Especificación pública OpenAPI de movilidad
