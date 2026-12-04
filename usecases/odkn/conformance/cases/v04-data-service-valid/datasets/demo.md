---
type: Dataset
title: Mapa Base GeoServer WFS
description: Capa geográfica servida vía OGC WFS 2.0.
resource: https://geo.example.org/wfs
tags:
  - geografia
  - "TLP:CLEAR"
x-odkn:
  distributions:
    - ref: https://geo.example.org/wfs
      media_type: application/geo+json
  coverage:
    temporal:
      start: 2024-01-01
      end: 2026-12-31
      accrual_periodicity: P1M
    spatial_bbox: [-69.64, -22.90, -57.45, -9.67]
---

# Mapa Base GeoServer WFS
