---
type: Attested Computation
title: "Armonización Longitudinal de Partidas (Modo Strict)"
description: "Consulta SQL sancionada que armoniza montos aditivos 2022–2024 verificando ventanas de vigencia y conservación de pesos 1:N."
runtime: "duckdb"
parameters:
  - name: target_year
    type: integer
    description: "Gestión fiscal objetivo (>= 2023) a la que se armonizan los códigos históricos."
tags:
  - computation
  - crosswalk
  - presupuesto
  - "TLP:CLEAR"
sources:
  - id: src-dataset
    resource: "/datasets/presupuesto_2022_2024.md"
    title: "Ejecución Presupuestaria 2022–2024"
  - id: src-crosswalk
    resource: "/crosswalks/partidas_2022_2023.md"
    title: "Crosswalk de Partidas 2022–2023"
generated:
  by: "antigravity/odkn-v0.4"
  at: "2026-12-04T10:35:00Z"
---

# Armonización Longitudinal de Partidas (Modo Strict)

Armoniza la medida aditiva `monto_bob` de [Ejecución Presupuestaria 2022–2024](../datasets/presupuesto_2022_2024.md)[^src-dataset] aplicando [Crosswalk de Partidas 2022–2023](../crosswalks/partidas_2022_2023.md)[^src-crosswalk] con validación determinística de suma de pesos (`1.0 ± 1e-6`) y preservación explícita de partidas retiradas (`1:0`).

*(En este bundle piloto sin firmar, `executor` y `attester` se omiten intencionalmente, emitiendo solo el aviso informativo `I205` en `validate.py --strict`.)*

# Computation

```sql
WITH cw_checked AS (
  SELECT
    source_code,
    target_code,
    cardinality,
    weight,
    SUM(weight) OVER (PARTITION BY source_code, valid_from) AS weight_sum
  FROM read_csv_auto('crosswalks/partidas_2022_2023.csv')
  WHERE valid_from <= MAKE_DATE(:target_year, 1, 1)
    AND (valid_to IS NULL OR valid_to > MAKE_DATE(:target_year, 1, 1))
),
cw_valid AS (
  SELECT *
  FROM cw_checked
  WHERE (cardinality IN ('1:N', 'M:N') AND weight IS NOT NULL AND ABS(weight_sum - 1.0) <= 1e-6)
     OR cardinality IN ('1:1', 'N:1', '1:0', '0:1')
)
SELECT
  p.gestion,
  COALESCE(c.target_code, CASE WHEN c.cardinality = '1:0' THEN 'UNMAPPED_RETIRED' ELSE p.partida_codigo END) AS partida_armonizada,
  SUM(p.monto_bob * COALESCE(c.weight, 1.0)) AS monto_armonizado_bob
FROM read_csv_auto('datasets/presupuesto_muestra.csv') AS p
LEFT JOIN cw_valid AS c
  ON p.partida_codigo = c.source_code
 AND p.gestion < :target_year
GROUP BY 1, 2
ORDER BY 1, 2;
```

[^src-dataset]: Dataset fuente de ejecución presupuestaria 2022–2024.
[^src-crosswalk]: Tabla de correspondencia longitudinal `partidas_2022_2023.csv`.
