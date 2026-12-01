---
type: Concept
title: Transporte Urbano
description: Concepto taxonómico que agrupa servicios, rutas y métricas de movilidad colectiva municipal.
tags: [taxonomia, transporte, skos]
status: stable
generated: { by: "human:achirinos", at: "2026-11-30T12:00:00Z" }
verified:
  - { by: "human:achirinos", at: "2026-11-30T12:05:00Z" }
stale_after: "2027-06-30T00:00:00Z"
sources:
  - id: eurovoc-4514
    resource: http://eurovoc.europa.eu/4514
    title: EuroVoc descriptor 4514 — Transporte urbano
    author: "org:publications-office-eu"
    last_modified: "2026-01-15T00:00:00Z"
x-odkn:
  labels:
    pref_label:
      es: Transporte urbano
      en: Urban transport
    alt_label:
      es: [Movilidad colectiva, Transporte público municipal]
  metadata:
    - standard: skos/2009
      ref: https://datos.lapaz.bo/vocab/transporte-urbano.jsonld
  relations:
    - predicate: skos:exactMatch
      ref: eurovoc:4514
      concept_scheme: global:vocab/transporte-urbano
    - predicate: skos:relatedMatch
      ref: dcat:Theme
    - predicate: skos:narrower
      path: /datasets/rutas-puma.md
    - predicate: skos:related
      path: /metrics/frecuencia-media.md
---

# Definición conceptual

En la taxonomía de movilidad municipal, *Transporte Urbano* alinea el vocabulario local con el descriptor estándar de EuroVoc.[^eurovoc-4514]

Como concepto genérico (`type: Concept`), únicamente declara `metadata` y `relations` SKOS; no define `contracts` ni `lineage` técnicos.

[^eurovoc-4514]: EuroVoc descriptor 4514 — Transporte urbano
