---
type: Reference
title: "ODKN v0.4: Cobertura Interoperable, Servicios de Datos Componibles, Perfiles Observados y Glosario Ubicuo"
description: "Diseño técnico de evolución ODKN v0.4 (retrocompatible con v0.3) para cobertura DCAT-3/relaciones, observed_profile en odkn-drift, perfiles componibles con data-service en Capa 2 y glosario DDD en formato OKF v0.3."
tags:
  - odkn
  - design
  - v0.4
  - dcat
  - dqv
---

# ODKN v0.4: Cobertura Interoperable, Servicios de Datos Componibles, Perfiles Observados y Glosario Ubicuo

- **Autor:** andreschirinos
- **Fecha:** 2026-12-04
- **Estado:** Draft
- **Especificación base:** [Open Knowledge Format (OKF v0.3)](../../SPEC.md) · [Open Data Knowledge Network (ODKN v0.3)](../../usecases/odkn/README.md) · [Proceso de Estándares](../../usecases/odkn/STANDARDS_PROCESS.md)

---

## Resumen

Este documento diseña la evolución aditiva de **Open Data Knowledge Network (ODKN)** hacia **v0.4** (manteniendo retrocompatibilidad con bundles `0.3`) sobre **Open Knowledge Format (OKF v0.3)**. Cubre cuatro necesidades detectadas al operar catálogos abiertos federados sin sacrificar la independencia de país ni de dominio del estándar:

1. **Cobertura declarada interoperable y opcional:** Exponer en Capa 1 únicamente intención normativa estable mediante relaciones discretas (`dct:spatial`, `skos:*`) y cobertura continua opcional (W3C DCAT-3 / ISO 8601 / RFC 7946), sin exigir campos artificiales en datasets científicos o experimentales.
2. **Perfiles observados compilados dentro de `.odkn/drift/`:** Extender la evidencia observada no autoritativa (`odkn-drift.schema.json`) con métricas estructuradas de perfilado y calidad (W3C Data Quality Vocabulary — DQV + Frictionless/Croissant), mitigando *Indirect Prompt Injection* (IPI) al prohibir texto libre del origen, junto con diagnósticos no fatales (`ODKN-W014`) e ingesta de latidos de ejecución (`_run.json`).
3. **Frontera de 3 niveles y perfiles componibles en Capa 2 (`v0.4`):** Habilitar composición de capacidades y un descriptor `data-service` para servicios multi-formato (OGC WFS/WMS/API-Features, CKAN, STAC) con selector de recurso obligatorio y límites anti-DoS, separando estándares globales en el núcleo, conectores de protocolo externos y `cli-sandbox` exclusivamente para software personalizado.
4. **Glosario canónico de Lenguaje Ubicuo (Domain-Driven Design — DDD):** Consolidar en [`usecases/odkn/GLOSSARY.md`](../../usecases/odkn/GLOSSARY.md) (redactado en OKF v0.3) los actores, capas, artefactos, roles y relaciones del ecosistema, anclado a los esquemas normativos.

---

## El Problema

1. **Tensión entre cobertura ISO/DCAT y estabilidad criptográfica de Capa 1:** En ODKN v0.3, Capa 1 firma los archivos Markdown con *Dead Simple Signing Envelope* (DSSE v1.0). Colocar métricas rodantes (fechas finales móviles, conteos de filas) dentro del `.md` firmado invalida firmas en cada ejecución ([ADR D10](../../usecases/odkn/README.md#10-registro-consolidado-de-decisiones-adr-v03)) y duplica `x-odkn.contracts[].sla.freshness`. Al mismo tiempo, imponer campos geográficos obligatorios añade ruido en datasets científicos sin dimensión territorial.
2. **Falta de visibilidad previa de volumen, huecos y validaciones contextuales:** Antes de descargar distribuciones pesadas, agentes LLM y UIs necesitan conocer filas, peso, rango temporal observado, intervalos de huecos y resultados de reglas de dominio (p. ej. cuadre fiscal u horizonte mínimo de proyección). Serializar mensajes crudos de error del origen abriría un canal IPI, y el verificador actual silencia cualquier fallo al leer `.odkn/drift/` devolviendo `("unknown", None)` sin diagnóstico ni lectura de `_run.json`.
3. **Brecha en Capa 2 para portales multi-formato (GeoServer / CKAN / OGC):** Los portales geoespaciales y catálogos abiertos sirven múltiples formatos y decenas de capas desde un mismo endpoint. En Capa 2 (`schema_version: "0.3"`), `api-stream` solo acepta `openapi-3.1` y `mcp-streamable-http`, no existe un `resource_selector` que evite descargar `GetCapabilities` XML de varios MB (riesgo XXE/SSRF), y el validador emite `ODKN-W003` (contrato incompatible con categoría) en nodos híbridos dataset+servicio y `ODKN-W004` (predicado de relación no recomendado) al usar `dct:spatial`.
4. **Deriva terminológica:** Existen 5 árboles bajo `.odkn/` (`attestations/`, `access/`, `policy/`, `origins/`, `drift/`), roles de firma (`signerRole`) y de procedencia (`wrapper_provenance`), niveles de acceso (`L0`–`L3`), clasificación *Traffic Light Protocol* (`TLP:CLEAR`–`TLP:RED`) y perfiles de confianza (`discovery`, `production`, `regulated`) dispersos entre documentos sin un glosario canónico único.

---

## Objetivos

1. **Separar intención declarada (Capa 1) y evidencia observada (`.odkn/drift/`):** Permitir `dct:spatial`, `dct:conformsTo` y `dcat:theme` en `x-odkn.relations` sin `ODKN-W004`, añadir cobertura continua estática opcional (`x-odkn.coverage`) y eliminar falsos warnings `ODKN-W003` en nodos de datos con contratos de entrega OGC/CKAN/STAC/OpenAPI manteniendo independencia total de Capa 1.
2. **Aportar perfilado observado acotado y mitigado contra IPI:** Extender `odkn-drift.schema.json` con `observed_profile` (métricas DQV/Frictionless, `gap_intervals` compactos y `checks[]` estructurados con `rule_id` y `rule_ref` acotado), aislado por distribución y con tope total de 32 KiB por concepto en MCP.
3. **Garantizar observabilidad operativa en la lectura de deriva:** Emitir diagnósticos no fatales bajo código primario `ODKN-W014` (`DRIFT_TOO_LARGE`, `DRIFT_SCHEMA_INVALID`, `DRIFT_CONCEPT_MISMATCH`, `DRIFT_IPI_REJECTED`, `DRIFT_HEARTBEAT_INVALID`) e ingerir `.odkn/drift/_run.json`.
4. **Definir la frontera de 3 niveles y perfiles componibles en Capa 2 (`v0.4`):** Versionar en `schema_version: "0.4"` (con compuerta estricta para `"0.3"`) los traits `capabilities[]` y `access_kind: "data-service"` con gramática segura en `resource_selector`, límites duros en consumidor, `ODKN-W012` para `read_only: false` y contrato de seguridad publicado en [`usecases/odkn/README.md`](../../usecases/odkn/README.md).
5. **Consolidar el Lenguaje Ubicuo (DDD) en formato OKF v0.3:** Publicar [`usecases/odkn/GLOSSARY.md`](../../usecases/odkn/GLOSSARY.md) como única fuente de verdad terminológica anclada a los esquemas JSON.

---

## No-Objetivos

1. **Sin campos volátiles en Capa 1:** No se añadirán fechas finales rodantes, latencia redundante ni conteos de filas al frontmatter firmado `.md`.
2. **Sin un 6.º árbol `.odkn/profiles/` en `main`:** Toda evidencia observada/compilada de distribuciones reside en la rama huérfana `refs/heads/odkn-drift` / `.odkn/drift/`.
3. **Sin clientes HTTP OGC/CKAN/STAC en el SDK núcleo `odkn`:** El SDK base permanece offline-first y agnóstico; los conectores de protocolo viven en paquetes downstream (`datos-bo`, `datamesh-sdk` u otros).
4. **Sin romper retrocompatibilidad con `schema_version: "0.3"`:** Todo bundle v0.3 existente **MUST** seguir validando sin cambios; los campos v0.4 se habilitan exclusivamente bajo `schema_version: "0.4"`.
5. **Sin modificar [`SPEC.md`](../../SPEC.md) (OKF v0.3) ni `src/reference_agent/`.**

---

## Plan Técnico

### Arquitectura General

```mermaid
flowchart TB
    subgraph L1["Capa 1: Intención Normativa Firmada (main / DSSE)"]
        Concept["concept.md (x-odkn)\n- relations: dct:spatial, skos:*\n- coverage (opcional, estático)\n- contracts / distributions"]
        RuleDoc["rules/{rule_id}.md\n(type: Rule / Policy)\nJustificación + referencias legales/ISO"]
    end

    subgraph L2["Capa 2: Descriptores de Acceso (.odkn/access/ v0.4)"]
        Base["Nivel 1 — Tipos Base Core\n- tabular-descriptor (+ capabilities)\n- server-sql\n- api-stream\n- data-service (DCAT-3: conforms_to,\n  resource_selector, supported_formats)"]
        CLI["Nivel 3 — cli-sandbox\n(Solo software custom sin API estándar)"]
    end

    subgraph Downstream["Paquetes Downstream (Fuera del Core odkn)"]
        Conn["Nivel 2 — Conectores de Protocolo\n(OGC WFS/WMS/API-Features, CKAN, STAC)\nRegistran conforms_to + aplican SSRF/XXE"]
    end

    subgraph Obs["Evidencia Observada No Autoritativa (refs/heads/odkn-drift)"]
        Drift[".odkn/drift/{cid}.json\n- range_probe / etag\n- observed_profile (DQV/Frictionless):\n  row_count, observed_temporal,\n  gap_intervals, checks[{rule_id, rule_ref}]"]
        Heart[".odkn/drift/_run.json\n(runHeartbeat)"]
    end

    subgraph Runtime["Verificador Offline"]
        Ver["BundleVerifier + MCPServer\n(proyección acotada + ODKN-W014)"]
    end

    Concept --> Base
    Base --> Conn
    Base --> CLI
    Drift -.->|"rule_ref (ruta local verificada / CURIE)"| RuleDoc
    Drift --> Ver
    Heart --> Ver
    Concept --> Ver
    Base --> Ver
```

### 1. Capa 1: Cobertura Interoperable, Relaciones Discretas e Independencia de `ODKN-W003`

1. **Relaciones discretas (`x-odkn.relations`):**
   - [`odkn-frontmatter.schema.json`](../../usecases/odkn/schema/odkn-frontmatter.schema.json) ya admite cualquier `refValue` CURIE/IRI en `relationEntry.predicate`.
   - El validador **SHOULD** aceptar `dct:spatial`, `dct:conformsTo` y `dcat:theme` junto con los predicados SKOS recomendados sin emitir `ODKN-W004`, permitiendo referenciar entidades geográficas o temáticas discretas (p. ej. un país o municipio) a conceptos locales o vocabularios externos sin incrustar polígonos.
2. **Cobertura continua declarada opcional (`x-odkn.coverage`):**
   - Se añade el subesquema opcional `#/$defs/declaredCoverage` en `conceptXOdkn` y se prohíbe `coverage` en el `index.md` raíz (`bundleXOdkn.not.anyOf`):
     - `declaredCoverage` **MUST** contener al menos uno de `temporal` o `spatial_bbox` (`anyOf`; objetos vacíos `{}` se rechazan).
     - `temporal`: `start` (`#/$defs/rfc3339OrDate`, requerido), `end` (`#/$defs/rfc3339OrDate | null`, donde `null` indica serie abierta y una fecha fija indica entrega histórica cerrada como un censo), y `accrual_periodicity` (`#/$defs/isoDuration | null`, cadencia de publicación del dataset — distinta del SLA de frescura operativo en `contracts[].sla.freshness`). No se incluye `latency` para evitar duplicación.
     - `spatial_bbox`: 4 números `[west, south, east, north]` en orden estricto RFC 7946 / WGS84 (`-180 <= west,east <= 180`, `-90 <= south,north <= 90`, `south <= north`).
   - El validador **MUST** normalizar recursivamente objetos `date`/`datetime` de YAML nativo a cadenas ISO 8601 antes de validar JSON Schema (conforme a [OKF §5](../../SPEC.md#L249)) y verificar `south <= north` y `start <= end` (emitiendo `ODKN-E002` / `COVERAGE_INVALID` en caso de violación).
   - Los datasets científicos o experimentales sin dimensión territorial omiten `coverage` por completo.
3. **Independencia de Capa 1 en `ODKN-W003` y convención `type: Rule`:**
   - Para eliminar el acoplamiento inverso Capa 1 → Capa 2 ([ADR D15](../../usecases/odkn/README.md#10-registro-consolidado-de-decisiones-adr-v03)), los prefijos de contratos de entrega de datos solo lectura (`ogc-wfs/`, `ogc-wms/`, `ogc-api/`, `ckan/`, `stac/`, `openapi/`) se permiten en conceptos de categoría `data` directamente dentro de Capa 1 sin inspeccionar `.odkn/access/`, manteniendo `ODKN-W003` para protocolos RPC genéricos (`asyncapi/`, `protobuf/`) en conceptos `data`.
   - Los documentos que explican reglas de validación usan la convención OKF `type: Rule` (que el validador ya clasifica como categoría `generic` por defecto conforme a OKF §4.1, sin emitir `ODKN-W001`).

### 2. Perfil Compilado Observado (`observed_profile`) y Observabilidad en `.odkn/drift/`

1. **Extensión en [`odkn-drift.schema.json`](../../usecases/odkn/schema/odkn-drift.schema.json) (`#/$defs/observedProfile`):**
   - Cada entrada de `distributionDrift` admite el campo opcional `observed_profile` (evidencia no autoritativa bajo `evidence_class: "observed_attestation"`, `additionalProperties: false`), evitando un 6.º árbol en `main`.
   - **Regla de convivencia en `refs/heads/odkn-drift`:** Las sondas ligeras periódicas (`check-drift`) **MUST** preservar (merge no destructivo) el último `observed_profile` compilado en release salvo que produzcan uno nuevo.
   - Campos de `observedProfile`:
     - `profiled_at` (`rfc3339DateTime`, requerido).
     - `row_count` (`integer >= 0`, opcional) y `byte_size` (`integer >= 0`, opcional).
     - `observed_temporal` (`{start, end}` en `#/$defs/rfc3339OrDate` con `start <= end`, opcional).
     - `observed_bbox` (`[west, south, east, north]` WGS84 con `south <= north`, opcional).
     - `gap_intervals`: lista acotada (`maxItems: 64`) de pares `[start, end]` ISO 8601 (`start <= end`) + `gaps_truncated: bool`.
     - `checks`: lista acotada (`maxItems: 64`) de `#/$defs/qualityCheck` (`additionalProperties: false`):
       - `rule_id` (requerido, `^[a-z0-9][a-z0-9._-]{1,63}$`).
       - `rule_ref` (opcional, `maxLength: 256`, sin `?` ni `#`): **MUST** ser o bien una ruta local `.md` dentro del bundle (`bundlePath` terminado en `\.md$` excluyendo `..`) o bien un CURIE no descargable excluyendo `DISALLOWED_CURIE_SCHEMES` (`http`, `https`, `urn`, `mailto`, `file`, `data`, `javascript`, `ftp`) y sin `..`. Los agentes **MUST NOT** desreferenciar `rule_ref` por red; si es ruta local, **MUST** pasar las compuertas de TLP y verificación del concepto antes de leerse.
       - `status` (requerido, `"pass" | "warn" | "fail"`).
       - `severity` (opcional, `"info" | "warning" | "error"`).
       - `affected_count` (`integer >= 0`, opcional), `observed_num` (`number`, opcional), `expected_num` (`number`, opcional).
       - No existe ningún campo de texto libre del origen, mitigando IPI desde celdas o volcados de parser.
2. **Aislamiento por distribución, presupuesto de contexto y diagnósticos `ODKN-W014`:**
   - Si el `observed_profile` de una distribución supera **16 KiB**, falla validación de esquema o falla escaneo IPI en `rule_ref`, el verificador **MUST** anular únicamente el `observed_profile` de esa distribución y emitir un warning no fatal `ODKN-W014` (`DRIFT_TOO_LARGE`, `DRIFT_SCHEMA_INVALID`, `DRIFT_IPI_REJECTED`), preservando `drift_status` y los perfiles válidos de distribuciones hermanas.
   - Si el archivo completo `.odkn/drift/{cid}.json` excede 256 KiB, falla esquema `conceptDrift` o no coincide `concept_id`, degrada a `drift_status = "unknown"` emitiendo `ODKN-W014` (`DRIFT_TOO_LARGE`, `DRIFT_SCHEMA_INVALID`, `DRIFT_CONCEPT_MISMATCH`).
   - En respuestas MCP (`get_concept`), la proyección agregada de todos los `observed_profile` de un concepto **MUST** acotarse a **32 KiB** (truncando perfiles excedentes con indicador de truncado; el detalle completo permanece disponible en `get_trust_report`).
   - El verificador **MUST** ingerir `.odkn/drift/_run.json` (tope 16 KiB, validado contra `#/$defs/runHeartbeat`: `run_at`, `git_main_sha`, `concepts_checked`, `drifted_count`, `error_count`), exponiendo `drift_heartbeat_at` y `drift_git_main_sha` en el verificador y en MCP `initialize`; si `_run.json` está corrupto o excede 16 KiB, emite `ODKN-W014` (`DRIFT_HEARTBEAT_INVALID`) sin bloquear la carga del bundle.

### 3. Frontera de 3 Niveles y Perfiles Componibles en Capa 2 (`schema_version: "0.4"`)

1. **Versionado y compuerta estricta `0.3` vs `0.4`:**
   - [`odkn-access-descriptor.schema.json`](../../usecases/odkn/schema/odkn-access-descriptor.schema.json) amplía `schema_version` a `["0.3", "0.4"]` con compuerta condicional Draft 2020-12 (`if/then/else` moviendo `items` fuera de `properties.resources` en raíz): bajo `"0.3"` solo se admiten los 4 tipos v0.3 sin `capabilities`; bajo `"0.4"` se habilitan `capabilities` (en `data-service` y `tabular-descriptor`) y `data-service`.
   - Solo Capa 2 requiere `schema_version: "0.4"` porque exige `additionalProperties: false` en raíz y recursos, mientras Capa 1 (`conceptXOdkn`) y Drift (`distributionDrift`) permiten `additionalProperties: true`. Los `$id`, DSSE `predicateType` (`v0.3`), `odkn-manifest.schema.json` y `odkn-verify-result.schema.json` permanecen en `0.3`.
2. **Frontera de 3 niveles:**
   - **Nivel 1 — Núcleo ODKN (estándares globales):** `tabular-descriptor`, `server-sql`, `api-stream` (contratos OpenAPI/MCP específicos) y el nuevo `data-service` (ortogonal a `api-stream`: servicios de consulta estándar parametrizados multi-formato modelados sobre W3C DCAT-3 `dcat:DataService`). `data-service` y `tabular-descriptor` admiten `capabilities` opcional (`array` de tokens de pushdown como `bbox-filter`, `temporal-filter`, `format-negotiation`, `pagination`, `column-pruning`; `maxItems: 32`, `uniqueItems: true`; no se duplica `http-range` ya medido por `range_probe` en drift).
   - **Nivel 2 — Conectores de protocolo (paquetes downstream):** Implementan el transporte HTTP/XML/JSON contra `conforms_to` (OGC WFS/WMS/API-Features, CKAN Action API, STAC) y traducen consultas abstractas aplicando el contrato de seguridad normativo de [`usecases/odkn/README.md`](../../usecases/odkn/README.md).
   - **Nivel 3 — `cli-sandbox`:** Reservado exclusivamente para software personalizado sin API HTTP estándar.
3. **Contrato de campos de `access_kind: "data-service"` (`v0.4`, `additionalProperties: false`):**

| Campo | Requerido | Tipo / Restricción (RE2-safe) | Propósito |
| :--- | :---: | :--- | :--- |
| `id` | Sí | `#/$defs/resourceId` | Identificador único del recurso en el descriptor |
| `access_kind` | Sí | `"data-service"` | Tipo de descriptor Capa 2 |
| `endpoint_uri` | Sí | `#/$defs/httpsUri` | Punto de entrada HTTPS del servicio |
| `conforms_to` | Sí | URI `https://` o token `^[a-z][a-z0-9-]*:[a-z0-9._-]+$` | Protocolo estándar (`ogc:wfs-2.0`, `ckan:action-api-3`, `stac:1.0`) |
| `resource_selector` | Sí | `^[A-Za-z0-9][A-Za-z0-9:._/-]{0,255}$` (sin `..`) | Capa/colección/paquete exacto; evita descargar `GetCapabilities` |
| `supported_formats` | Sí | `array[string]` (`minItems: 1`, `maxItems: 32`, `uniqueItems: true`) | Formatos/MIME soportados por el recurso |
| `capabilities` | No | `array[capabilityTrait]` (`maxItems: 32`, `uniqueItems: true`) | Capacidades de filtrado/paginación soportadas |
| `distribution_ref` / `contract_ref` | No | `#/$defs/locatorRef` | Correlación opcional con Capa 1 y `.odkn/drift/` |
| `max_bytes_hint` / `max_features_hint` | Al menos 1 | `integer >= 1` | Asesoría de tamaño (el consumidor **MUST** aplicar techos duros) |
| `read_only` | Sí | `boolean` | Si es `false`, dispara `ODKN-W012` sin política y se bloquea en `discovery` |
| `connector_id` | Sí | `#/$defs/connectorId` | Conector Nivel 2 encargado del despacho |

### 4. Glosario Canónico de Lenguaje Ubicuo (DDD) en Formato OKF v0.3

- Crear [`usecases/odkn/GLOSSARY.md`](../../usecases/odkn/GLOSSARY.md) con frontmatter OKF v0.3 (`type: Reference`, `title`, `description`, `tags: [odkn, glossary, ddd]`) como única fuente de verdad terminológica, reemplazando la tabla duplicada en [`docs/designs/odkn-three-layer-dataspace-design.md`](./odkn-three-layer-dataspace-design.md) y enlazado desde [`usecases/odkn/README.md`](../../usecases/odkn/README.md).
- Categorías DDD mapeadas 1:1 a `$defs` y enums de `usecases/odkn/schema/`:
  - **Actores y Roles:** `Custodian`, `Curator`, `Observer`, `Node Operator`, los 5 `signerRole` y su distinción frente a `wrapper_provenance`.
  - **Capas y Artefactos:** Capa 1 (OKF/`x-odkn`), Capa 2 (`.odkn/access/`), Capa 3 (`.odkn/policy/`), Evidencia Observada (`.odkn/drift/` + `observed_profile`), `snapshot.sig.json` y `manifest.json`.
  - **Niveles de Acceso y Confianza:** `L0`–`L3`, `TLP:CLEAR`–`TLP:RED`, `discovery`/`production`/`regulated`.
  - **Relaciones y Reglas:** `dct:spatial`, `skos:*`, `prov:*`, `rule_ref` y `type: Rule`.
- La documentación de referencia bajo `usecases/odkn/` y `docs/designs/` adopta frontmatter OKF v0.3 válido (sin exigir que fixtures de conformidad inválidos bajo `usecases/odkn/conformance/` validen como bundle).

---

## Consideraciones de Seguridad y Privacidad

Conforme a [`usecases/odkn/STANDARDS_PROCESS.md`](../../usecases/odkn/STANDARDS_PROCESS.md) §4:

1. **Verificación offline *fail-closed* y mitigación IPI en `observed_profile`:**
   - `.odkn/drift/{cid}.json` y `_run.json` son evidencia no autoritativa y **MUST NOT** elevar el nivel de confianza criptográfica ni alterar el estado de Capa 1/2/3. Cualquier fallo de lectura, tamaño o esquema degrada de forma segura (`drift_status = "unknown"` o `observed_profile = null`) emitiendo `ODKN-W014`.
   - Excluir texto libre del origen y restringir `rule_ref` a rutas locales verificadas (sujetas a TLP y verificación del concepto) o CURIEs no descargables mitiga IPI y cierra el vector SSRF desde archivos de deriva no firmados.
2. **Privacidad, PII, TLP y controles de acceso externos (PEP/PDP):**
   - En conceptos con `TLP:AMBER`/`TLP:AMBER+STRICT` o `has_personal_data: true`, la exposición de `observed_profile` (`row_count`, `observed_bbox`, `gap_intervals`, `affected_count`) **MUST** quedar protegida por la compuerta de visibilidad/TLP del verificador y por la respuesta uniforme anti-oracle `-32000` en `MCPServer`. En datasets con riesgo de re-identificación por celdas pequeñas, los publicadores **SHOULD** omitir `observed_bbox` y `affected_count`.
   - `data-service` nunca sustituye a un *Policy Enforcement Point* (PEP) / *Policy Decision Point* (PDP) externo (RFC 9457): los conectores Nivel 2 **MUST** propagar rechazos `401`/`403`/`428` y respetar `.odkn/policy/` (disparando `ODKN-W012` cuando `read_only: false` carece de política).
3. **SSRF, XXE, DoS e inyección de parámetros en `data-service` (contrato normativo publicado en `usecases/odkn/README.md`):**
   - **SSRF:** Los conectores Nivel 2 **MUST** aplicar íntegramente la política normativa de [`usecases/odkn/README.md`](../../usecases/odkn/README.md) §6.3 (bloqueo completo IPv4/IPv6 IANA, desmapeo `::ffff:`, CGNAT `100.64.0.0/10`, `https://:443`, máximo 3 redirecciones con re-validación de host y `Proxy: nil`).
   - **XML / OGC anti-XXE y anti-*Billion Laughs*:** Aunque `resource_selector` evita `GetCapabilities`, OGC devuelve XML en `GetFeature` (GML), `DescribeFeatureType` y `ServiceExceptionReport`. Los conectores **MUST** prohibir DTDs por completo, deshabilitar expansión de entidades internas/externas (`defusedxml` o equivalente) y aplicar límites de profundidad y bytes.
   - **Inyección y DoS:** Los conectores **MUST** codificar `resource_selector` según RFC 3986, aplicar `read_only: true` mediante lista blanca estricta de verbos/acciones HTTP (nunca WFS-T `Transaction` ni CKAN `package_create`) y aplicar techos duros locales de bytes y registros independientemente de `max_bytes_hint`/`max_features_hint`.
4. **Integridad de snapshots:** Al residir `observed_profile` dentro de `.odkn/drift/` (excluido de `snapshot.sig.json`), las actualizaciones de perfilado no rompen firmas DSSE de Capa 1 ni el estado anti-*rollback*.

---

## Alternativas Consideradas

### Alternativa A: Crear un 6.º árbol `.odkn/profiles/<concept_id>.profile.json` en `main`
- **Pros:** Separa visualmente el perfil de compilación en release de las sondas de red periódicas en `.odkn/drift/`.
- **Cons:** Introduce una sexta estructura bajo `.odkn/`, rompe `odkn-manifest.schema.json` (`additionalProperties: false`), reintroduce commits de métricas volátiles en `main` ([ADR D10](../../usecases/odkn/README.md#10-registro-consolidado-de-decisiones-adr-v03)) y crea verdad partida entre `.odkn/profiles/` y `.odkn/drift/`.
- **Motivo de rechazo:** Integrar `observed_profile` dentro de `odkn-drift.schema.json` (`refs/heads/odkn-drift` / `.odkn/drift/`) ofrece la misma capacidad de descubrimiento sin crear un árbol nuevo ni romper `manifest.json`.

### Alternativa B: Guardar `temporal.end` móvil y `latency` en el frontmatter `x-odkn` de Capa 1
- **Pros:** Permite filtrar series vivas directamente desde el `.md` sin leer `.odkn/drift/`.
- **Cons:** Cada ejecución diaria o semanal mutaría el `.md` del concepto e invalidaría su firma DSSE ([ADR D10/D15](../../usecases/odkn/README.md#10-registro-consolidado-de-decisiones-adr-v03)); además `latency` duplica `x-odkn.contracts[].sla.freshness` (`isoDuration`).
- **Motivo de rechazo:** Capa 1 conserva únicamente intención declarada estable (`dct:spatial` en `relations` + `coverage` estático opcional), mientras toda extensión temporal/espacial observada vive en `observed_profile`.

### Alternativa C: Serializar mensajes de error crudos del origen en `observed_profile`
- **Pros:** Permite describir anomalías sin definir `rule_id` ni documentos `type: Rule`.
- **Cons:** Abre un canal directo de IPI desde celdas o encabezados CSV/Parquet no confiables hacia el contexto del agente LLM y dispara el tamaño del contexto con volcados de parser.
- **Motivo de rechazo:** `checks[]` estructurado (`rule_id`, `rule_ref`, `status`, `severity`, `affected_count`, `observed_num`, `expected_num`) cubre validaciones de estado, conteo y umbrales numéricos delegando la explicación humana a conceptos confiables `type: Rule` o estándares referenciados vía `rule_ref`.

### Alternativa D: Añadir `access_kind: "data-service"` mutando `schema_version: "0.3"` o modelar herencia por plataforma (`geoserver`, `ckan`, `stac`)
- **Pros:** Evita subir la versión de esquema de Capa 2 y tipa campos específicos de cada plataforma en el núcleo.
- **Cons:** Mutar `const: "0.3"` rompe todos los validadores v0.3 estrictos; crear un `access_kind` por plataforma acopla el estándar agnóstico a cada proveedor.
- **Motivo de rechazo:** Se versiona el cambio en `v0.4` (manteniendo retrocompatibilidad con `0.3` mediante compuerta `if/then`) usando composición (`conforms_to` + `capabilities[]` + `resource_selector`).

### Alternativa E: Mantener un glosario DDD independiente junto a la tabla existente en `odkn-three-layer-dataspace-design.md`
- **Pros:** Evita modificar documentos de diseño anteriores.
- **Cons:** Genera dos fuentes de verdad terminológicas que divergen con el tiempo.
- **Motivo de rechazo:** Se consolida un único glosario canónico en `usecases/odkn/GLOSSARY.md` anclado 1:1 a `$defs` y enums de los esquemas, enlazado desde `docs/` y `usecases/odkn/README.md`.

---

## Plan de Implementación Detallado

La implementación se realiza íntegramente en `usecases/odkn/` y `docs/`, sin añadir dependencias externas nuevas ni modificar [`SPEC.md`](../../SPEC.md) ni `src/reference_agent/`. Se organiza en **4 fases incrementales** con checkpoints verificables (las fases de fixes v0.3 + glosario pueden entregarse en PRs separados antes de habilitar `v0.4`).

### Fase 1: Esquemas Normativos (`v0.4` retrocompatible con `v0.3`) y Sincronización `_schemas/`

#### 1. `usecases/odkn/schema/odkn-frontmatter.schema.json` (Modificar)
- **Tipo / Alcance:** JSON Schema Draft 2020-12 (Capa 1).
- **Cambios propuestos:**
  - Añadir `$defs/rfc3339OrDate` (regex RE2-safe aceptando RFC 3339 `date-time` o `YYYY-MM-DD`).
  - Añadir `$defs/declaredCoverage` (`additionalProperties: false`, `anyOf` exigiendo al menos uno no nulo entre `temporal` y `spatial_bbox`): `temporal` (`additionalProperties: false`, `required: ["start"]`, `start: $defs/rfc3339OrDate`, `end: $defs/rfc3339OrDate | null`, `accrual_periodicity: $defs/isoDuration | null`) y `spatial_bbox` (`type: array`, `minItems: 4`, `maxItems: 4`, `items: {"type": "number"}`; validación de rangos WGS84 y `south <= north` en `validator.py` para evitar duplicar `ODKN-E002`).
  - Añadir propiedad opcional `coverage` con `anyOf: [{"type": "null"}, {"$ref": "#/$defs/declaredCoverage"}]` en `$defs/conceptXOdkn` y añadir `{"required": ["coverage"]}` en `$defs/bundleXOdkn.not.anyOf`.
- **Por qué:** Exponer cobertura continua declarada opcional y estable sin exigir campos ajenos en datasets científicos ni romper firmas DSSE.

#### 2. `usecases/odkn/schema/odkn-drift.schema.json` (Modificar)
- **Tipo / Alcance:** JSON Schema Draft 2020-12 (Evidencia observada; reutiliza `$defs/runHeartbeat` ya existente).
- **Cambios propuestos:**
  - Añadir `$defs/rfc3339OrDate` y `$defs/ruleRef` (`maxLength: 256`, `oneOf`: ruta local `.md` dentro del bundle con `"not": {"pattern": "(^|/)\\.\\.($|/)"}` y sin `?`/`#`, o CURIE no descargable excluyendo `http`/`https`/`urn`/`mailto`/`file`/`data`/`javascript`/`ftp` con `"not": {"pattern": "(:|/)\\.\\.($|/)"}`).
  - Añadir `$defs/qualityCheck` (`additionalProperties: false`, `required: ["rule_id", "status"]`): `rule_id` (`^[a-z0-9][a-z0-9._-]{1,63}$`), `rule_ref` (`$defs/ruleRef | null`), `status` (`"pass"|"warn"|"fail"`), `severity` (`"info"|"warning"|"error" | null`), `affected_count` (`integer >= 0 | null`), `observed_num` (`number | null`), `expected_num` (`number | null`).
  - Añadir `$defs/observedProfile` (`additionalProperties: false`, `required: ["profiled_at"]`): `profiled_at` (`$defs/rfc3339DateTime`), `row_count` (`integer >= 0 | null`), `byte_size` (`integer >= 0 | null`), `observed_temporal` (`additionalProperties: false`, `required: ["start", "end"]`, ambos `$defs/rfc3339OrDate`), `observed_bbox` (`array[4 number] | null`), `gap_intervals` (`maxItems: 64`), `gaps_truncated` (`boolean`), `checks` (`maxItems: 64`).
  - Añadir propiedad opcional `observed_profile` (`anyOf: [{"type": "null"}, {"$ref": "#/$defs/observedProfile"}]`) en `$defs/distributionDrift`.
- **Por qué:** Centralizar perfilado compilado en release y validaciones contextuales mitigadas contra IPI dentro de `refs/heads/odkn-drift`.

#### 3. `usecases/odkn/schema/odkn-access-descriptor.schema.json` (Modificar)
- **Tipo / Alcance:** JSON Schema Draft 2020-12 (Capa 2 `v0.3` + `v0.4`).
- **Cambios propuestos:**
  - Cambiar `schema_version` a `{"enum": ["0.3", "0.4"]}` y remover `items` de `properties.resources` en raíz.
  - Añadir `$defs/capabilityTrait` (`^[a-z0-9][a-z0-9._-]{1,63}$`) y propiedad opcional `capabilities` (`maxItems: 32`, `uniqueItems: true`) en `$defs/tabularDescriptor` y `$defs/dataService` (omitido en `serverSQL` y `apiStream`).
  - Añadir `$defs/dataService` (`additionalProperties: false`): requeridos `id`, `access_kind: "data-service"`, `endpoint_uri`, `conforms_to`, `resource_selector` (`^[A-Za-z0-9][A-Za-z0-9:._/-]{0,255}$` + `"not": {"pattern": "(^|/)\\.\\.($|/)"}`), `supported_formats` (`minItems: 1`, `maxItems: 32`, `uniqueItems: true`), `read_only`, `connector_id`, más `anyOf: [{"required": ["max_bytes_hint"]}, {"required": ["max_features_hint"]}]`; opcionales `capabilities`, `distribution_ref`, `contract_ref`.
  - Añadir compuerta raíz `if/then/else`: si `schema_version == "0.3"`, `properties.resources.items` restringe a `oneOf` de los 4 `$defs` v0.3 y `"not": {"required": ["capabilities"]}`; en `else` (`"0.4"`), `properties.resources.items` permite `oneOf` de los 5 `$defs`.
- **Por qué:** Habilitar perfiles componibles y servicios multi-formato (OGC, CKAN, STAC) manteniendo retrocompatibilidad estricta con `0.3`.

#### 4. `usecases/odkn/python/src/odkn/_schemas/*.schema.json` (Modificar)
- **Tipo / Alcance:** Copia empaquetada sincronizada.
- **Cambios propuestos:** Sincronizar los 3 esquemas modificados desde `usecases/odkn/schema/` hacia `usecases/odkn/python/src/odkn/_schemas/` (`test_schemas_in_sync`).
- **Por qué:** Garantizar que `wheel` y `sdist` sirvan los esquemas actualizados.

> **Checkpoint Fase 1:** `cd usecases/odkn/python && pytest -v && ruff check src tests`.

---

### Fase 2: Validador (`validator.py`) y Observabilidad de Deriva (`verifier.py`, `mcp_server.py`)

#### 5. `usecases/odkn/python/src/odkn/validator.py` (Modificar)
- **Tipo / Alcance:** Validación Capa 1 y Capa 2.
- **Cambios propuestos:**
  - En `_normalize_frontmatter()`: convertir recursivamente `date`/`datetime` de PyYAML a cadenas ISO 8601 preservando `None` anidados (ej. `coverage.temporal.end: null`).
  - Ampliar `RECOMMENDED_SKOS` (manteniendo el nombre de constante para compatibilidad) con `"dct:spatial"`, `"dct:conformsTo"`, `"dcat:theme"`.
  - Ampliar `DATA_CONTRACT_PREFIXES` con `"dcat/"`, `"ogc-wfs/"`, `"ogc-wms/"`, `"ogc-api/"`, `"ckan/"`, `"stac/"`, `"openapi/"` para permitir contratos de entrega de datos en conceptos `data` dentro de Capa 1 sin leer `.odkn/access/`.
  - Validar `x-odkn.coverage`: rangos WGS84, `south <= north` y comparación temporal UTC normalizada (`YYYY-MM-DD` → `00:00:00Z`) para `start <= end`; fallo → `ODKN-E002` `COVERAGE_INVALID`.
  - En `_validate_concept_access()`: cruzar `distribution_ref` y `contract_ref` opcionales de `data-service` contra `_collect_xodkn_locators(c)` (`ODKN-E003` `ACCESS_REF_INVALID`), y emitir `ODKN-W012` (`PROTECTED_ACCESS_NO_POLICY`) si `data-service` declara `read_only: false` sin `.odkn/policy/`.
- **Por qué:** Mantener independencia Capa 1/Capa 2, soportar fechas YAML nativas (OKF §5) y aplicar restricciones de escritura en `data-service`.

#### 6. `usecases/odkn/python/src/odkn/verifier.py` y `usecases/odkn/python/src/odkn/mcp_server.py` (Modificar)
- **Tipo / Alcance:** Proyección de `observed_profile`, diagnósticos `ODKN-W014` y latido de ejecución `_run.json`.
- **Cambios propuestos:**
  - En `verifier.py`:
    - Cambiar `_ingest_offline_drift(bundle, concept_id)` a firma `-> tuple[str, dict[str, Any] | None, list[Finding]]` (importando `SEVERITY_WARNING`) y añadir `"observed_profile"` a `_DRIFT_DIST_ALLOWLIST`; los `Finding` de concepto se añaden a `rep.diagnostics` (`path=f".odkn/drift/{cid}.json"`).
    - Para aislamiento real por distribución: validar primero una copia superficial de `doc` con `observed_profile` removido de cada entrada en `distributions[]` contra `#/$defs/conceptDrift` (ejecutando `scan_ipi()` sobre `summary`/`etag`/`target_ref` → `DRIFT_IPI_REJECTED`); luego validar cada `observed_profile` independientemente en orden estricto: `len(utf8_compact) > 16384` (`DRIFT_TOO_LARGE`) → `scan_ipi(rule_ref)` (`DRIFT_IPI_REJECTED`) → `#/$defs/observedProfile` + semántica `south <= north`/`start <= end`/`gap_intervals` (`DRIFT_SCHEMA_INVALID`), anulando solo el `observed_profile` inválido.
    - Ingerir `.odkn/drift/_run.json` (tope 16 KiB, `#/$defs/runHeartbeat`) en `BundleVerifier.reload()`, exponiendo `self.drift_heartbeat_at: str | None` y `self.drift_git_main_sha: str | None` (en error, añadir `ODKN-W014` `DRIFT_HEARTBEAT_INVALID` a `self.bundle_findings` con `path=".odkn/drift/_run.json"`). `VerifyConceptResult` (`v0.3`) permanece sin cambios.
    - En `BundleVerifier.verify_concept()`: si algún recurso `data-service` tiene `read_only is False`, bloquear en `discovery` (`overall_ok = False`, `acc_out = None`, `err_msg = "writable data-service blocked in discovery mode"`) y exigir `require_human_or_inst=True` en `production`/`regulated`.
  - En `mcp_server.py`:
    - Exponer `drift_heartbeat_at` y `drift_git_main_sha` en `initialize` (`capabilities.experimental.odkn`) cuando no sean `None`.
    - Aplicar el tope agregado de **32 KiB** (JSON UTF-8 compacto de `observed_profile` proyectados) únicamente sobre una copia de `report` en `get_concept` (preservando el detalle completo en `get_trust_report`), marcando `report["observed_attestation"]["observed_profiles_truncated"] = True` y poniendo en `None` los `observed_profile` excedentes.
- **Por qué:** Exponer perfiles compilados acotados sin romper `get_trust_report` y eliminar el colapso silencioso de errores de deriva.

> **Checkpoint Fase 2:** `cd usecases/odkn/python && pytest -v && ruff check src tests`.

---

### Fase 3: Especificación Normativa (`README.md`) y Glosario Canónico DDD (`GLOSSARY.md`)

#### 7. `usecases/odkn/GLOSSARY.md` (Crear), `usecases/odkn/README.md` y `docs/designs/odkn-three-layer-dataspace-design.md` (Modificar)
- **Tipo / Alcance:** Lenguaje Ubicuo (DDD) en OKF v0.3 y actualización normativa conforme a `STANDARDS_PROCESS.md`.
- **Cambios propuestos:**
  - Crear `usecases/odkn/GLOSSARY.md` (frontmatter OKF v0.3 `type: Reference`) cubriendo actores, roles, capas, artefactos, niveles y relaciones anclados a `usecases/odkn/schema/`.
  - Actualizar `usecases/odkn/README.md`: actualizar §5.2 (predicados recomendados), §5.4 y §7 (matriz de categorías/contratos `data`), registrar `ODKN-W014`, documentar `data-service` (`v0.4`) y el contrato normativo de seguridad Nivel 2 (§6.4, referenciando §6.3 SSRF + anti-XXE/Billion Laughs + `read_only`), enlazar `GLOSSARY.md` y registrar **ADR `D17`**.
  - Reemplazar la tabla duplicada en `docs/designs/odkn-three-layer-dataspace-design.md` por una referencia a `usecases/odkn/GLOSSARY.md`.
- **Por qué:** Cumplir `STANDARDS_PROCESS.md` §5–§6 y mantener una única fuente terminológica sin colisionar con `ADR D16`.

> **Checkpoint Fase 3:** `cd usecases/odkn/python && python3 -c "from pathlib import Path; from odkn import parse_document; assert parse_document(Path('../GLOSSARY.md').read_bytes()).frontmatter.get('type') == 'Reference'"`.

---

### Fase 4: Vectores de Conformidad (`suite.json`) y Suite Unitaria v0.4

#### 8. `usecases/odkn/conformance/suite.json` (Modificar), `usecases/odkn/conformance/cases/` (Crear) y `usecases/odkn/python/tests/test_v04_coverage_profiles_and_dataservice.py` (Crear)
- **Tipo / Alcance:** Conformidad agnóstica al lenguaje y tests unitarios/seguridad v0.4.
- **Cambios propuestos:**
  - Añadir 3 casos en `usecases/odkn/conformance/suite.json` + `cases/`:
    - `v04-data-service-valid` → 0 errores.
    - `v03-data-service-rejected` → `ODKN-E010` / `ACCESS_SCHEMA_INVALID`.
    - `v04-coverage-bbox-invalid` (`south > north`) → `ODKN-E002` / `COVERAGE_INVALID`.
  - Crear `test_v04_coverage_profiles_and_dataservice.py`:
    - Cobertura `x-odkn.coverage` (fechas YAML nativas, `spatial_bbox` válido/inválido, `coverage` rechazado en `index.md`), `dct:spatial` sin `ODKN-W004` y nodos híbridos sin `ODKN-W003`.
    - `observed_profile` en `.odkn/drift/{cid}.json`: aislamiento por distribución, `checks` con `rule_id` + `rule_ref`, rechazo de `../` y URLs externas, `ODKN-W014` (`DRIFT_IPI_REJECTED`, `DRIFT_TOO_LARGE`, `DRIFT_SCHEMA_INVALID`, `DRIFT_HEARTBEAT_INVALID`), tope 32 KiB solo en `get_concept` (`observed_profiles_truncated: true` + detalle intacto en `get_trust_report`) e ingesta de `_run.json`.
    - Capa 2 `v0.4`: `capabilities` en `tabular-descriptor`/`data-service`, `data-service` (GeoServer WFS / CKAN), `ODKN-E003` en `distribution_ref`/`contract_ref` inválidos, rechazo bajo `0.3`, `ODKN-W012` y bloqueo en `discovery` para `read_only: false`, y compatibilidad regresiva completa con bundles `0.3`.
    - Paridad de glosario: verifica parseo OKF v0.3 válido de `usecases/odkn/GLOSSARY.md` y presencia de los enums de dominio (`signerRole`, `access_kind`, `evidence_class`, `status`, `severity`, `tlp_ceiling`).
- **Por qué:** Garantizar conformidad agnóstica al lenguaje, seguridad y paridad documental.

### Plan de Verificación Final

- **Tests unitarios y de conformidad:** `cd usecases/odkn/python && pytest -v` (0 fallos en `suite.json`, `verify-suite.json`, `test_schemas_in_sync` y `test_v04_coverage_profiles_and_dataservice.py`).
- **Análisis estático y linting:** `cd usecases/odkn/python && ruff check src tests` (0 errores).
- **Smoke check opcional (no bloqueante, condicionado a checkout local de un catálogo L0 externo como `catalogo-datamesh`):** `odkn validate <bundle_dir> --verify --json` confirmando 0 errores y 0 warnings `ODKN-W003` en nodos híbridos.

---

*Drafted with EGM*
