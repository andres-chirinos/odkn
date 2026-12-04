---
okf_version: "0.3"
title: "Presupuesto Público Longitudinal (Piloto ODKN v0.4)"
description: "Bundle piloto autoexplicativo de ejecución presupuestaria con clasificador, crosswalk temporal 1:N, variable Contract-First DRY, computación atestada y regla normativa."
license: "CC-BY-4.0"
x-odkn:
  base_uri: https://example.org/odkn/presupuesto-longitudinal/
  tlp_ceiling: TLP:CLEAR
  prefixes:
    dct: http://purl.org/dc/terms/
    dcat: http://www.w3.org/ns/dcat#
    skos: http://www.w3.org/2004/02/skos/core#
  type_map:
    Classification: data
    Crosswalk: data
---

# Presupuesto Público Longitudinal (Piloto ODKN v0.4)

Bundle de referencia que aplica [`usecases/odkn/METHODOLOGY.md`](../../METHODOLOGY.md) sobre OKF v0.3 y ODKN v0.4.

## Datasets
* [Ejecución Presupuestaria 2022–2024](datasets/presupuesto_2022_2024.md) - Serie muestral de ejecución presupuestaria por partida y gestión fiscal.

## Clasificaciones y Correspondencias
* [Clasificador Presupuestario de Objeto del Gasto](classifications/clasificador_presupuestario.md) - Lista controlada de partidas presupuestarias con vigencia temporal.
* [Crosswalk de Partidas 2022–2023](crosswalks/partidas_2022_2023.md) - Tabla de correspondencia longitudinal incluyendo división 1:N de la partida 25200 y retiro 1:0 de 25900.

## Variables
* [Código de Partida Presupuestaria](variables/partida_codigo.md) - Definición semántica Contract-First enlazada al contrato físico y al clasificador oficial.

## Computaciones y Reglas
* [Armonización Longitudinal de Partidas](computations/harmonizar_partidas.md) - Consulta SQL sancionada con verificación determinística de vigencia temporal y conservación de pesos.
* [Resolución de División de la Partida 25200](rules/resolucion_split_25200.md) - Regla normativa que justifica la división 1:N (60% / 40%) de la partida 25200 desde la gestión 2023.
