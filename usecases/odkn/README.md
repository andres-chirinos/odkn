# Open Data Knowledge Network (ODKN v0.3) — Perfil sobre OKF v0.3

Especificación normativa del perfil **ODKN v0.3** como caso de uso (*use case*) sobre el estándar **Open Knowledge Format (OKF v0.3)** definido en [`SPEC.md`](../../SPEC.md).

> **Semántica normativa (BCP 14):** Las palabras clave `"MUST"`, `"MUST NOT"`, `"REQUIRED"`, `"SHALL"`, `"SHALL NOT"`, `"SHOULD"`, `"SHOULD NOT"`, `"RECOMMENDED"`, `"NOT RECOMMENDED"`, `"MAY"` y `"OPTIONAL"` en este documento deben interpretarse según [RFC 2119](https://www.rfc-editor.org/info/rfc2119/) y [RFC 8174 §2](https://www.rfc-editor.org/info/rfc8174/) cuando, y solo cuando, aparecen en mayúsculas. El proceso de evolución, versionado y conformidad de esta especificación se rige por [`STANDARDS_PROCESS.md`](./STANDARDS_PROCESS.md) y la suite *golden* [`conformance/suite.json`](./conformance/suite.json).

ODKN habilita un puente declarativo, descentralizado y verificable criptográficamente sin conexión a red entre portales tradicionales de datos abiertos (p. ej. CKAN), catálogos de ingeniería de datos (p. ej. OpenMetadata) y agentes de IA (vía lectura directa, OG-RAG y MCP), **sin modificar el núcleo de OKF v0.3** ni exigir permisos de escritura o migración en los portales origen.

---

## 1. Resumen Ejecutivo, Tesis y Posicionamiento SOTA

El ecosistema de datos abiertos enfrenta una brecha operativa entre los portales públicos orientados a descubrimiento humano (CKAN, DKAN, DCAT básico) y los consumidores modernos (catálogos técnicos, pipelines de calidad y agentes de IA) que exigen contratos verificables, series de datos, semántica navegable y procedencia clara.

### Por qué un perfil sobre OKF v0.3 y no un formato monolítico independiente

1. **Colisión y duplicación de formato:** OKF v0.3 ya existe como formato universal en Markdown + YAML frontmatter que **referencia** artefactos externos en lugar de absorberlos ([`README.md`](../../README.md)). Crear un segundo formato incompatible fragmentaría las herramientas existentes (`validate.py`, `scan.py`).
2. **Pérdida semántica en ida y vuelta ($N \times M$ encubierto):** Traducir bidireccionalmente entre modelos no isomorfos (CKAN $\leftrightarrow$ IR monolítico $\leftrightarrow$ OpenMetadata) obliga a perder campos o a inflar el IR con la unión de todos los esquemas.
3. **Cuello de botella de incentivos:** Los portales públicos carecen de incentivos operativos para mantener SLAs técnicos en sus servidores. La capa de enriquecimiento (contratos ODCS/OpenAPI, linaje declarativo, taxonomías SKOS) debe poder residir en un repositorio Git externo sin requerir acceso de escritura sobre el portal origen.

### Posicionamiento frente al Estado del Arte (2025–2026)

| Ámbito | Dónde ODKN aporta valor diferencial | Dónde es redundante frente al SOTA |
| :--- | :--- | :--- |
| **Portales públicos (CKAN / DKAN)** | Enriquecimiento externo en Git por sociedad civil, academia o terceros sin permisos admin ni extensiones `ckanext-*`. | Si el publicador administra CKAN 2.11/2.12, `ckanext-dcat` v2 + `ckanext-scheming` + `ckanext-validation` v2 cubren nativamente DCAT-AP 3 y Frictionless. |
| **Catálogos modernos (OpenMetadata v2.0 / DataHub v1.3)** | Capa narrativa con prosa curada, citas `[^id]`, *trust tiers*, `status: deprecated` congelado y contratos ligeros sin desplegar servidores Java/Python pesados. | En organizaciones con OpenMetadata v2.0 o DataHub v1.3 activos, ambos ingieren Bitol ODCS directamente, editan vía UI y exponen MCP nativo con RBAC. |
| **Consumo por IA (MCP / OG-RAG)** | **Zero-Infra OG-RAG** local-primero: Markdown legible + SKOS (`relations` + `labels`) + PROV-O + `Attested Computation` en un repo Git offline. | Telemetría en tiempo real de pipelines (pertenece a OpenLineage runtime) o *credential vending* Lakehouse (Iceberg REST / Polaris / Gravitino). |

---

## 2. Arquitectura de Flujo Unidireccional

ODKN opera como un **pipeline unidireccional de enriquecimiento** con Git como fuente de verdad de las capas agregadas:

```mermaid
flowchart LR
    CKAN["Portal CKAN / API Abierta\n(solo lectura)"] -->|"Extract / Infer (no destructivo)"| Bundle["Bundle OKF v0.3 + x-odkn\n(Repositorio Git = SoT)"]
    subgraph Bundle
        MD["Conceptos .md\n(core OKF + x-odkn)"]
        Assets["Assets nativos intactos\n(datapackage.json, odcs.yaml, openapi.yaml)"]
        Idx["index.md raíz\n(okf_version, license, x-odkn)"]
        MD -->|"path: + sha256:"| Assets
    end
    Bundle -->|"CI periódico (odkn check-drift)"| Drift["Escribe refs/heads/odkn-drift\n(materializado en .odkn/drift/ sin tocar main)"]
    Bundle -->|"JSON-Patch RFC 6902"| OM["OpenMetadata v2.0"]
    Bundle -->|"Lectura local-primero + firmas offline"| MCP["Servidor MCP Go\n(<10 ms en caliente)"]
    Bundle -->|"Proyección bajo demanda"| RDF["JSON-LD / Croissant 1.1\n(DCAT v3 + PROV-O + SKOS)"]
```

### Justificación de la unidireccionalidad y ámbito en catálogos empresariales

- **Sin escritura de vuelta a CKAN:** Los equipos que curan contratos y vocabularios externos raramente poseen credenciales administrativas en portales gubernamentales.
- **Mitigación de *split-brain* en OpenMetadata v2.0:** Dado que OpenMetadata v2.0 permite editar contratos y glosarios desde su UI y MCP nativo, un `PUT` completo sobrescribiría curación manual. El conector de salida (M4) debe operar vía `GET` $\rightarrow$ diff $\rightarrow$ **RFC 6902 `JSON-Patch`** (`application/json-patch+json`) únicamente sobre propiedades gestionadas por ODKN (`customProperties` `odkn_*` y campos derivados), evitando conflictos cuando no exista un catálogo empresarial como maestro único.

---

## 3. Frontera OKF v0.3 Core vs. Envoltorio `x-odkn:`

### Tabla de separación de responsabilidades

| Dimensión | Vive en OKF v0.3 Core (reutilizado) | Vive en `x-odkn:` / `.odkn/` (extensión ODKN v0.3) |
| :--- | :--- | :--- |
| **Identidad y catálogo base** | `type`, `title`, `description`, `resource`, `tags`; y en `index.md` raíz: `okf_version`, `title`, `description`, `license` | `x-odkn.metadata[]` (`datapackage/2.0`, `dcat/3.0`, `ckan/3.0`, `croissant/1.1`, `skos/2009`), `x-odkn.in_series`, `x-odkn.distributions[]` y configuración de red en `index.md` (`base_uri`, `prefixes`, `type_map`, `did`, `trust_policy`) |
| **Contratos técnicos** | Campos de `Attested Computation` (§10: `runtime`, `parameters`, `computation`, `executor`, `attester`) | `x-odkn.contracts[]` (`odcs/*`, `tableschema/*`, `jsonschema/*`, `avro/*`, `parquet/*`, `ossie/*`, `iceberg-rest/*`, `openapi/*`, `asyncapi/*`, `graphql/*`, `protobuf/*`) |
| **Procedencia y linaje** | `sources[]` (procedencia documental + señales de credibilidad + citas `[^id]`) y enlaces Markdown | `x-odkn.lineage[]` (linaje técnico declarativo: `prov:wasDerivedFrom`, `prov:wasGeneratedBy`, `prov:used`, `engine`, `job`, `repository`, o `ref:` externo a endpoints de linaje) |
| **Semántica y taxonomías** | `tags[]` (etiquetas planas) y enlaces Markdown entre conceptos | `x-odkn.relations[]` (relaciones tipadas SKOS) y `x-odkn.labels` (`pref_label`, `alt_label` multilingües para OG-RAG) |
| **Confianza, firmas y monitoreo CI** | `generated`, `verified`, `status`, `superseded_by`, `stale_after` | Sobres criptográficos en `.odkn/attestations/`, pruebas de origen en `.odkn/origins/`, caché W3C CID/Bitstring en `.odkn/trust/` y estado de monitoreo CI aislado en `refs/heads/odkn-drift` (materializado en `.odkn/drift/`). **Nunca** muta `.md`, `verified[]` ni `stale_after`. |

### Justificación del envoltorio `x-odkn:`

1. **Conformidad estricta con OKF §4.1:** [`SPEC.md`](../../SPEC.md#L168) garantiza que futuras versiones de OKF no definirán claves que inicien con `x-`.
2. **Inmunidad frente a OKF v0.4+ (§12.2):** [`SPEC.md`](../../SPEC.md#L721-L722) pospone explícitamente *"Typed relationships between concepts"* y *"source drift signals"*, y §5.1 ([`SPEC.md`](../../SPEC.md#L285)) excluye el linaje de datos en v0.3. Encapsular bajo `x-odkn:` evita colisiones al actualizar de OKF v0.3 a v0.4+.
3. **Cero ruido `I203` en el validador oficial:** En [`validate.py`](../../skills/okf-generate/scripts/validate.py#L361-L363), `check_markdown` emite `I203` por cada clave desconocida en conceptos que no empiece por `x-`. Al usar `x-odkn:`, ningún concepto ODKN genera hallazgos `I203`.

### Reglas de no-duplicación

- **`resource` vs. `x-odkn.metadata`:** `resource` es la URI canónica del activo físico/lógico subyacente; `x-odkn.metadata` referencia descriptores estructurados externos (`datapackage.json`, ficha DCAT, `croissant.json`).
- **`sources[]` vs. `x-odkn.lineage[]`:** `sources[]` registra la procedencia documental de las afirmaciones Markdown citadas con `[^id]` (OKF §5.1). `x-odkn.lineage[]` registra la procedencia operativa de los datos (`engine`/`job`). Un mismo activo upstream no debe repetirse como copia redundante salvo que actúe simultáneamente como documento fuente citado en `[^id]` (en `sources[]`) y dependencia técnica de datos (en `x-odkn.lineage[]`).
- **SLAs dentro de `odcs.yaml` vs. frontmatter:** Si `x-odkn.contracts[]` apunta a un archivo `odcs.yaml` local que ya declara `slaProperties` (p. ej. `freshness: P7D`), **no se debe duplicar** `sla.freshness` en la entrada YAML de `x-odkn.contracts[]`; dicho campo queda reservado para contratos sin archivo ODCS local (`tableschema/*`, `jsonschema/*` o solo `ref:`).

---

## 4. Metadatos de Bundle en `index.md` Raíz

El archivo `index.md` en la raíz del bundle declara la configuración compartida bajo `x-odkn:`:

```yaml
---
okf_version: "0.3"
title: Movilidad Municipal La Paz
description: Catálogo federado ODKN de datasets, servicios, conceptos y métricas de transporte urbano.
license: CC-BY-4.0
x-odkn:
  base_uri: https://datos.lapaz.bo/okf/
  prefixes:
    lapaz: https://datos.lapaz.bo/okf/
    ine: https://datos.ine.gob.bo/okf/
    global: https://odkn.org/vocab/
    eurovoc: http://eurovoc.europa.eu/
    dcat: http://www.w3.org/ns/dcat#
  type_map:
    "Tabla Municipal": data
  did: did:webvh:QmEjemplo:datos.lapaz.bo
  trust_policy: gradual   # gradual | signed-required
---
```

*Reglas normativas del bundle raíz:*
- Todo bundle ODKN **debe** declarar `okf_version: "0.3"` en `index.md` raíz; no se admite el fallback de rutas de OKF v0.2 (`validate.py#L232`).
- Los campos opcionales `x-odkn.did` (patrón `^did:[a-z0-9]+:[A-Za-z0-9._:%-]+$`) y `x-odkn.trust_policy` (`gradual | signed-required`) son exclusivos de `index.md` raíz (prohibidos en conceptos `.md`).
- Todo bundle ODKN v0.3 **debe** incluir `.gitattributes` en la raíz fijando saltos de línea LF (`*.md text eol=lf`, `*.yaml text eol=lf`, `*.json text eol=lf`) para preservar la integridad de firmas sobre bytes crudos entre sistemas operativos.
- Los archivos `index.md` en subdirectorios **no llevan frontmatter** (OKF §8, error `E004`).
- El consumidor **no debe seguir enlaces simbólicos** que escapen de la raíz del bundle (`validate.py#L265`, OKF §3.2).

### Gramática de CURIEs y regla de expansión RFC 3986

`ref:` acepta una IRI/URI `http://` o `https://` completa o un **CURIE compacto**:

```text
<prefix>:<path_o_concepto>[#<fragmento>]
```

Reglas normativas de resolución:

1. **Esquemas reservados prohibidos en `prefixes`:** Un prefijo **no puede** coincidir con `http`, `https`, `urn`, `mailto`, `file`, `data`, `javascript` ni `ftp`. Patrón válido compatible con RE2: `^[a-z][a-z0-9_-]*$` junto con exclusión explícita de la lista reservada.
2. **Detección URI vs. CURIE:** Toda cadena `http://...` o `https://...` válida con autoridad no vacía se usa literalmente. En `<prefix>:<rest>`, `<rest>` **no puede** contener espacios, caracteres de control ni segmentos `..` (`(:|/)\\.\\.($|/)`), y `<prefix>` debe existir en `x-odkn.prefixes` (`ODKN-E004` si falta).
3. **Expansión determinista compatible con `#` y `/`:**
   - Si `base` termina en `#` o `/`: `base + rest.lstrip("/")` (ejemplo: `dcat:Theme` $\rightarrow$ `http://www.w3.org/ns/dcat#Theme`; `lapaz:datasets/rutas-puma` $\rightarrow$ `https://datos.lapaz.bo/okf/datasets/rutas-puma`).
   - En otro caso: `base + "/" + rest.lstrip("/")`.
4. **Separación normativa entre IRI lógica (`http://`) y descarga en red (`https://`):**
   - `http://` **únicamente es válido como identificador lógico RDF/CURIE** (p. ej. `http://www.w3.org/ns/dcat#`, `http://eurovoc.europa.eu/`).
   - Ningún componente ODKN (`check-drift` ni `--allow-remote-fetch`) desreferencia en red una URL `http://`. Toda descarga activa exige **`https://` estricto**.

### Justificación de URIs HTTPS + `prefixes` frente a `urn:odkn:*`

Un URN opaco (`urn:odkn:...`) requiere un servicio de resolución o registro central para mapear el namespace a un servidor físico, rompiendo la descentralización sin intermediarios. Combinar URIs HTTPS con `x-odkn.prefixes` preserva la legibilidad compacta en YAML mientras mantiene desreferenciabilidad Web nativa.

---

## 5. Esquema Detallado de los Bloques `x-odkn`

Dentro de un concepto `.md`, `x-odkn:` admite `class`, `labels`, `in_series`, `distributions`, `metadata`, `contracts`, `lineage` y `relations` (el estado mutable `drift` fue externalizado en v0.3 hacia `refs/heads/odkn-drift` / `.odkn/drift/`; su presencia heredada en frontmatter emite `ODKN-W007`). Conforme a OKF §11.2, el validador normaliza `null`, `""` y `[]` como clave ausente, y acepta un objeto único donde se espera lista.

Cada entrada localizadora debe incluir `path:`, `ref:`, o **ambos**:

- `path`: ruta local dentro del bundle conforme a OKF §6.2 (relativa o `/`-enraizada desde la raíz del bundle), **percent-encoded** (`SPEC.md#L385`), sin espacios, caracteres de control ni segmentos `..` fuera de la raíz, y validada contra symlinks externos.
- `ref`: URI `http(s)://` válida o CURIE declarado en `x-odkn.prefixes`.
- `sha256` *(64 dígitos hex)*: digest SHA-256 del artefacto local en `path:`. **Obligatorio** cuando coexisten `path:` y `ref:` en `metadata[]` o `contracts[]` (`ODKN-E005`).
- `etag`, `title` *(opcionales)*.

### 5.1 `x-odkn.metadata[]`, `in_series` y `distributions[]`

- **`metadata[]`**: `standard` requerido (`datapackage/2.0`, `dcat/3.0`, `ckan/3.0`, `croissant/1.1`, `skos/2009`), más opcionales `format`, `publisher` (`{ name, ref }`), `license`, `source_adapter`. La inclusión de `croissant/1.1` habilita el descubrimiento directo en registros ML/IA (Google Dataset Search, Hugging Face, Kaggle).
- **`in_series`** *(DCAT v3 `dcat:DatasetSeries`)*: localizador (o lista) hacia la serie temporal/colección a la que pertenece el dataset, con campo opcional `position` (p. ej. `"2026-W48"`).
- **`distributions[]`** *(relación 1:N `Dataset -> Distribution`)*: lista de distribuciones físicas descargables con `media_type` (IANA), `format` y `byte_size` opcional.

### 5.2 `x-odkn.contracts[]`

- `standard` requerido:
  - Categoría `data`: `odcs/*` (p. ej. `odcs/3.2.0`), `tableschema/*`, `jsonschema/*`, `avro/*`, `parquet/*`, `iceberg-rest/*`.
  - Categoría `service`: `openapi/*` (p. ej. `openapi/3.1.0`), `asyncapi/*`, `graphql/*`, `protobuf/*`.
  - Categoría `metric`: opcional `ossie/*` únicamente si se extiende el perfil hacia capas semánticas Apache Ossie (por defecto `Metric` enlaza a `Attested Computation` según OKF §10.4).
- `format` y `sla` opcionales (`sla` omitido si ya existe en el `odcs.yaml` local).

### 5.3 `x-odkn.lineage[]` (Linaje Declarativo, sin `RunEvent` Congelados)

- Campos: `standard`, `relation` (recomendado `prov:wasDerivedFrom`, `prov:wasGeneratedBy`, `prov:used`), `engine` (`dbt`, `airflow`, `spark`, `sql`, `python`), `job`, `repository` (`https://...`). Al menos `standard` o `relation` debe estar presente.
- **Justificación contra congelar `RunEvent` de OpenLineage en Git:** Un `RunEvent` con `eventType: COMPLETE` y `runId` describe una ejecución efímera pasada, no la definición declarativa estable del dataset. Congelar un `RunEvent` puntual en un repositorio Git crea datos muertos que caducan al siguiente run del ETL. En ODKN v0.3, el linaje dentro de Git se expresa declarativamente (`prov:wasDerivedFrom` + `engine`/`job`/`repository`), reservando `standard: openlineage/2.0` únicamente como `ref:` hacia un endpoint vivo de linaje o artefacto de definición de job.

### 5.4 `x-odkn.relations[]` y `x-odkn.labels` (OG-RAG Multilingüe)

- **`relations[]`**: `predicate` requerido (sintaxis CURIE/URI; recomendados los 8 predicados W3C SKOS `skos:broader`, `skos:narrower`, `skos:related`, `skos:exactMatch`, `skos:closeMatch`, `skos:broadMatch`, `skos:narrowMatch`, `skos:relatedMatch`; otros predicados emiten warning `ODKN-W004` conforme a OKF §11.2 regla 4), `concept_scheme` opcional y `labels` opcional.
- **`labels`**: `{ pref_label, alt_label }` (escalar, lista o mapa por código de idioma ISO `es`/`en`/`ay`/`qu`), aportando la capa léxica (`skos:prefLabel`, `skos:altLabel`) indispensable para desambiguación de sinónimos y **Ontology-Grounded RAG (OG-RAG)** sin desplegar triplestores.

### 5.5 Monitoreo CI Externalizado (`refs/heads/odkn-drift` y `.odkn/drift/`)

Para mantener inmutables los bytes crudos de los `.md` firmados y conservar `main` libre de commits automáticos de CI, el estado de verificación sintáctica se escribe exclusivamente en la rama huérfana `refs/heads/odkn-drift` (`_run.json` + `<concept_id>.json`, esquema [`odkn-drift.schema.json`](./schema/odkn-drift.schema.json)) y se materializa en `.odkn/drift/` mediante `odkn pack` o `odkn trust sync`:

```json
{
  "concept_id": "datasets/rutas-puma",
  "checked_at": "2026-11-30T12:15:00Z",
  "status": "ok",
  "evidence_class": "observed_attestation",
  "distributions": [
    {
      "target_ref": "https://datos.lapaz.bo/dataset/rutas-transporte/rutas-frecuencias.parquet",
      "target_sha256": null,
      "probe_sha256": "6d793ddae3465b2cfd4e64b011d1e9760cc81dd632c01d550ff6f2ed61aaaa16",
      "etag": "\"abc123\""
    }
  ]
}
```

---

## 6. Resolución Dual `path:` + `ref:`, Anti Trust-Washing, Seguridad y Firmas Criptográficas

### 6.1 Tabla de Precedencia por Plano Operativo y Ciclo de Vida

| Plano Operativo | `status: stable` / `draft` / desconocido | `status: deprecated` |
| :--- | :--- | :--- |
| **Lectura / Consumo (`validate`, `mcp`, `jsonld`, `openmetadata`)** | **1.° `path:` (local-primero)**. Si solo existe `ref:`, devuelve metadatos + URI expandida sin descarga implícita (fetch remoto solo bajo flag opt-in `--allow-remote-fetch` con marca `unverified-remote`). | **Solo `path:` (instantánea histórica autoritativa)**. Si `metadata` o `contracts` declara `ref:` sin `path:` + `sha256`, falla con **`ODKN-E006`**. Archivar distribuciones de datos crudas es opt-in y solo se permite si cumple: licencia en lista blanca SPDX redistribuible (`CC0-1.0`, `CC-BY-4.0`, `CC-BY-SA-4.0`, `ODbL-1.0`, `PDDL-1.0`, `MIT`, `Apache-2.0`), tamaño `<= 10 MiB`, y escaneo limpio de PII/IPI. Si `relations` o `lineage` declara solo `ref:`, emite **`ODKN-W005`**. |
| **Sincronización / Deriva (`odkn check-drift`, CI)** | **1.° `ref:` (`https://` obligatorio)** contrastado contra `path:` y `sha256`. Escribe exclusivamente en `refs/heads/odkn-drift` (`status: drifted` solo ante ruptura de contrato/esquema). | **Omitido (`skipped_deprecated`)**. No realiza tráfico remoto; verifica integridad `path:` (`ODKN-E005`) y `superseded_by`. |

### 6.2 Prevención de *Trust-Washing* (Integridad OKF §5.3 y §5.5)

En OKF v0.3 ([`validate.py#L405-L420`](../../skills/okf-generate/scripts/validate.py#L405-L420), [`scan.py#L157-L185`](../../skills/okf-consume/scripts/scan.py#L157-L185), [`document.py#L180-L257`](../../src/reference_agent/bundle/document.py#L180-L257)), `trust_tier` devuelve `machine-confirmed` si existe cualquier evento en `verified[]` con `at >= generated.at` y `human-reviewed` si algún evento `human:*` cumple `at >= generated.at`. Mutar `verified[]` o `stale_after` desde CI generaba dos fallos graves:
1. Un edit agéntico que actualizara `generated.at` (dejando el concepto `unverified`) era promovido automáticamente a `machine-confirmed` en la siguiente corrida del cron si las cabeceras CSV coincidían.
2. Renovar automáticamente `stale_after` perpetuaba `human-reviewed` indefinidamente aunque cambiara el significado semántico de una columna.

**Regla normativa v0.3:**
- `odkn check-drift` tiene **prohibido** escribir o modificar archivos `.md`, `verified[]`, `generated.at` o `stale_after`. Toda telemetría de deriva vive exclusivamente en `refs/heads/odkn-drift` (materializada en `.odkn/drift/`).
- Toda edición a un asset hermano (`odcs.yaml`, `openapi.yaml`, `datapackage.json`) sin actualizar su `sha256` en el `.md` dispara **`ODKN-E005`**. Si cambia el `sha256` del asset sin una revisión humana posterior (`verified[human:*].at >= generated.at`), el validador emite **`ODKN-W006`**.

### 6.3 Controles de Seguridad SSRF, IPI y Parsers

1. **SSRF y *DNS Rebinding* (TOCTOU):** El cliente HTTP de `odkn check-drift`, `odkn trust sync` y `--allow-remote-fetch` (`usecases/odkn/go/pkg/httpclient`) **no debe** confiar en una resolución DNS previa al `connect()`. Debe validar la IP resuelta **dentro de `net.Dialer.Control` antes de conectar** (`IsBlockedIP`, normalizando `::ffff:` vía `netip.Addr.Unmap()`), bloqueando todos los rangos especiales IANA IPv4/IPv6 (privados, loopback, link-local, `0.0.0.0/8`, `::/128`, CGNAT, NAT64, ULA `fc00::/7`, multicast, broadcast, Teredo/6to4), con `Proxy: nil`, `https://:443` sin *downgrade* (máx. 3 saltos) y tope `io.LimitReader`. *(Excepción acotada: `odkn trust sync` habilita `http://:80` únicamente para CRLs X.509 autofirmadas verificadas contra una CA fijada localmente.)*
2. **Inyección Indirecta de Prompts (IPI) en ingestas:** Al generar o actualizar bundles/PRs desde portales CKAN o specs OpenAPI/ODCS externas, `odkn validate` y los extractores deben ejecutar un escáner que rechace o sanee etiquetas Unicode invisibles (`U+E0000–U+E007F`), caracteres bidireccionales (`U+202A–U+202E`, `U+2066–U+2069`), caracteres *zero-width* anómalos y comentarios HTML ocultos en descripciones.
3. **Parsers endurecidos:** Los parsers YAML/JSON para `odcs.yaml`, `openapi.yaml` y `datapackage.json` deben desactivar resolución de `$ref` externos vía red/filesystem y limitar la profundidad de expansión de alias YAML para prevenir bombas *billion-laughs*.

### 6.4 Capa Criptográfica Offline (`.odkn/`, Proveedores W3C CID v1.0 y Bitstring Status List v1.0)

Conforme a OKF §3.2 ([`SPEC.md#L115`](../../SPEC.md#L115)), todos los artefactos criptográficos y volátiles residen bajo `.odkn/` en la raíz del bundle (excluidos del árbol de conceptos y de la ventana de contexto LLM):

- **Sobres individuales multi-firma (`.odkn/attestations/concepts/<concept_id>.sig.json`):** Contenedor `attestations[]` discriminado por MIME `mediaType` (`application/vnd.dsse.envelope.v1+json`, `application/vnd.dev.sigstore.bundle.v0.3+json`, `application/vc+jwt`) sobre `in-toto Statement v1` (`predicateType: "https://odkn.org/attestation/v0.3"`), cubriendo exclusivamente el `.md` y **todos** sus assets `path:` locales (rutas relativas POSIX sin `/` inicial; nunca `urn:odkn:*`). `odkn sign --pr` firma en paralelo sin tocar `index.sig.json`.
- **Política raíz (`index.sig.json`) y anti-rollback de release (`snapshot.sig.json`):** `index.sig.json` (`odkn sign --index`, rol `bundle_maintainer`) autentica `index.md` (`did`, `prefixes`, `trust_policy`). `snapshot.sig.json` se emite exclusivamente en `odkn pack` / pipeline de release (nunca como auto-commit CI en `main`), anclando `{ "<concept_id>": { "file_sha256": "..." } }` + `expires_at` para bloquear rollback en tarballs sin `.git/`.
- **Frontera de confianza y proveedores W3C CID v1.0:** `.odkn/trust/` dentro de un bundle es caché offline no confiable (*hint*); `trusted_by_node: true` y los roles (`concept_signer`, `bundle_maintainer`) provienen únicamente de `~/.config/odkn/trust_providers.yaml` (inicializado vía `odkn trust init` con `root.json` TUF M-de-N mínimo, `--registry-url` + `--root-file`/`--root-sha256`, o `--local-only`). La frescura de revocación se verifica exclusivamente mediante timestamps firmados (**W3C Bitstring Status List v1.0**, CRL `nextUpdate`, TUF `timestamp.json`, `policy.lock.dsse.json`).
- **Pruebas de origen offline (`.odkn/origins/<concept_id>.origin.json`):** Separadas de `.odkn/drift/`, acreditan `origin_verified: true` para publicadores cooperativos (OCI v1.1.1 / ORAS Referrers, RFC 9421 + `Repr-Digest`, CIDv1, Iceberg).
- **Ortogonalidad con OKF §5.3:** `trust_tier` permanece fiel a OKF §5.3 (`unverified | machine-confirmed | human-reviewed` + `is_stale`), acompañado de `crypto_tier` (`unsigned | automation-signed | human-signed | institution-signed`), `crypto_verified`, `origin_verified` y `verified_attributions[]`. Ver especificación completa en [`docs/designs/odkn-cryptographic-signing-design.md`](../../docs/designs/odkn-cryptographic-signing-design.md).

---

## 7. Matriz de Elegibilidad, Precedencia de `type` y Códigos ODKN

### Precedencia determinista de clasificación de `type`

1. Override explícito en el concepto: `x-odkn.class` (`generic | data | service | metric | computation`).
2. Mapeo del bundle en `index.md` raíz: `x-odkn.type_map[<type>]` (*case-insensitive*).
3. Tabla por defecto (*case-insensitive*).
4. Fallback seguro: `generic` (cumple OKF §4.1 y §11.2 para tipos desconocidos).

*Nota de compatibilidad con `validate.py`:* [`validate.py#L359`](../../skills/okf-generate/scripts/validate.py#L359) activa las reglas de §10 únicamente cuando `type == "Attested Computation"` con coincidencia exacta de mayúsculas. Para tipos de cómputo atestado, los autores deben escribir `"Attested Computation"` exactamente.

### Matriz por categoría

| Categoría | Valores por defecto (case-insensitive) | `relations` / `metadata` | `contracts` (estándares permitidos) | `lineage` | Estrategia en `check-drift` |
| :--- | :--- | :---: | :--- | :---: | :--- |
| **`generic`** | `Concept`, `Reference`, `Policy`, `Glossary Term`, `Taxonomy`, `Playbook`, *(y no mapeados)* | Sí | **No** (`ODKN-W001`) | **No** (`ODKN-W002`) | **`links_only`**: verifica existencia `path:` y sintaxis `ref:`. |
| **`data`** | `Dataset`, `Data`, `Table`, `BigQuery Table`, `BigQuery Dataset`, `Data Product`, `Distribution`, `File` | Sí | **Sí** (`odcs/*`, `tableschema/*`, `jsonschema/*`, `avro/*`, `parquet/*`, `iceberg-rest/*`) | Sí | **`tabular_contract`**: `HEAD` opcional + lectura acotada por `Range`/streaming con manejo de fallback `200`/`405` y codificación Latin-1/UTF-8. |
| **`service`** | `Service`, `API`, `API Endpoint`, `Stream`, `Topic` | Sí | **Sí** (`openapi/*`, `asyncapi/*`, `graphql/*`, `protobuf/*`) | Sí | **`service_contract`**: solo `GET`/`HEAD` sobre la spec OpenAPI/AsyncAPI; nunca invoca endpoints operativos. |
| **`metric`** | `Metric`, `Indicator` | Sí | **No** (`ODKN-W001`; enlazar a `Attested Computation` por OKF §10.4) | Sí | **`lineage_only`**: verifica existencia/frescura de conceptos upstream en `lineage`. |
| **`computation`** | `Attested Computation`, `Pipeline`, `Transformation`, `Job` | Sí | **No** (`ODKN-W001`; usa OKF §10) | Sí | **`attested`**: verifica OKF §10.2 + §10.3 y referencias en `lineage`. |

### Códigos de validación ODKN v0.3

- **Errores estructurales y criptográficos (`odkn validate` retorna código `1`):**
  - `ODKN-E001`: bloque (`metadata`, `contracts`, `lineage`, `relations`, `distributions`, `in_series`) con forma inválida tras normalización OKF §11.2.
  - `ODKN-E002`: entrada sin `path` ni `ref`, o violación del esquema JSON Draft 2020-12.
  - `ODKN-E003`: `path:` inexistente, no percent-encoded, con `..` fuera de raíz o symlink externo.
  - `ODKN-E004`: `ref:` con esquema no permitido o prefijo CURIE no declarado en `index.md` `x-odkn.prefixes`.
  - `ODKN-E005`: discrepancia entre `sha256` declarado y el digest real del archivo en `path:`, o falta de `sha256` cuando coexisten `path:` y `ref:` en `metadata` o `contracts`.
  - `ODKN-E006`: concepto `status: deprecated` que declara `ref:` en `metadata` o `contracts` sin instantánea local `path:` (+ `sha256`), o archivado opt-in de datos crudos que incumple lista blanca SPDX / tope `10 MiB` / escaneo PII-IPI.
  - `ODKN-E007` *(invariante en todos los perfiles)*: fallo criptográfico o de integridad en sobres (subcódigos: `SIG_INVALID_CRYPTO`, `SIG_MD_MISMATCH`, `SIG_ASSET_MISMATCH`, `SIG_ASSET_OMITTED`, `SIG_REVOKED_OR_SUSPENDED`, `SIG_EXPIRED`, `SIG_DUPLICATE_ENVELOPE`, `SIG_ROLLBACK_DETECTED`, `INDEX_SIG_INVALID`, `AUTHORITY_CLAIM_UNAUTHORIZED`; también en `production`/`regulated`/`--require-signed` ante `SNAPSHOT_EXPIRED`, `TRUST_ROOT_STALE_OR_MISSING` o `SIGNER_UNAUTHORIZED`).
  - `ODKN-E008` *(estricto: `trust_policy: signed-required` o `--require-signed`)*: ausencia de sobre `.sig.json` para un concepto `.md` o ausencia de `snapshot.sig.json` en tarball estricto (`ATTESTATION_MISSING_STRICT`).
  - `ODKN-E009`: `.odkn/policy/<concept_id>.policy.json` incumple `odkn-governance-hint.schema.json` o no declara `"authoritative": false` (`POLICY_SCHEMA_INVALID`, `POLICY_AUTHORITATIVE_TRUE`).
  - `ODKN-E010`: `.odkn/access/<concept_id>.access.json` incumple `odkn-access-descriptor.schema.json` o contiene claves prohibidas (`env_allowlist`, `secret_ref`, `env`, `binary_sha256`, shells o `argv_template[]` sin `--` antes de placeholders) (`ACCESS_SCHEMA_INVALID`, `CLI_FORBIDDEN_FIELD`).
  - `ODKN-E011`: violación de clasificación FIRST TLP 2.0 o frontera de visibilidad en `index.md` (`x-odkn.tlp_ceiling`) o conceptos `.md` (`tags[]`): etiqueta `TLP:*` inválida/obsoleta (`TLP_TAG_INVALID`), múltiples etiquetas `TLP:*` en un concepto (`TLP_MULTIPLE_TAGS`), concepto que supera `x-odkn.tlp_ceiling` (`TLP_CEILING_EXCEEDED`), uso de `"TLP:RED"` en repositorio Git (`TLP_RED_IN_GIT`), o ruta local estructurada del frontmatter (`x-odkn.*[].path` / `superseded_by`) desde un concepto de menor TLP hacia uno de mayor TLP (`TLP_UPWARD_REFERENCE`).
  - `ODKN-E012`: incoherencia entre clasificación TLP efectiva y Capa 3 (`.odkn/policy/<concept_id>.policy.json`): `client_guardrails.allow_external_llm_context: true` con `access_tier_hint` en `L2`/`L3` o TLP efectivo `>= TLP:GREEN` (`POLICY_LLM_CONTEXT_VIOLATION`); o contradicción entre `access_tier_hint` (`L0`/`L1` vs. `L2`/`L3`) y TLP efectivo (`TLP:CLEAR` vs. `>= TLP:AMBER`) (`POLICY_TIER_TLP_MISMATCH`).
- **Warnings de perfil y frescura (nunca rompen conformidad OKF v0.3 en modo `discovery`):**
  - `ODKN-W001`: `contracts` presente en categoría `generic`, `metric` o `computation`.
  - `ODKN-W002`: `lineage` presente en categoría `generic`.
  - `ODKN-W003`: `standard` de `contracts` incompatible con la categoría del concepto.
  - `ODKN-W004`: `predicate` en `relations` (o `relation` en `lineage`) fuera del vocabulario recomendado SKOS / PROV-O.
  - `ODKN-W005`: concepto `status: deprecated` con `ref:` en `relations` o `lineage` sin `path:` local.
  - `ODKN-W006`: cambio de `sha256` en un asset local sin renovación de verificación humana (`verified[human:*]`), o presencia de texto sospechoso de IPI Unicode/HTML.
  - `ODKN-W007`: presencia heredada de `x-odkn.drift` en frontmatter `.md` (`LEGACY_INLINE_DRIFT`).
  - `ODKN-W008`: lista de revocación/raíz/snapshot offline vencida o ausente en `discovery` (`TRUST_ROOT_STALE_OR_MISSING`, `SNAPSHOT_EXPIRED`; escala a `ODKN-E007` en perfiles estrictos).
  - `ODKN-W009`: `drift.target_sha256` difiere de `.origin.json` (`ORIGIN_DIGEST_DRIFTED`, degradando `origin_verified` a `false`; error duro en `regulated`).
  - `ODKN-W010`: firma criptográficamente válida emitida por una llave no autorizada por el nodo en `discovery` (`SIGNER_UNAUTHORIZED`, `trusted_by_node: false`; escala a `ODKN-E007` en perfiles estrictos).
  - `ODKN-W011`: `tabular-descriptor` en `.odkn/access/` omite `max_bytes_hint` (`TABULAR_UNBOUNDED_HINT`).
  - `ODKN-W012`: concepto con `server-sql`, `cli-sandbox`, o `data-service` con `read_only: false` carece de `.odkn/policy/<concept_id>.policy.json` (`PROTECTED_ACCESS_NO_POLICY`).
  - `ODKN-W013`: frontmatter `.md` declara `hidden: true` o `visibility` distinto de `"public"` (`INLINE_HIDDEN_FLAG`); Git es una frontera de confianza indivisible y dichos flags no proveen control de acceso.
  - `ODKN-W014`: fallo en validación/sanitización de `.odkn/drift/<concept_id>.json` (`observed_profile` > 16 KiB `DRIFT_TOO_LARGE`, IPI detectada en `rule_ref` `DRIFT_IPI_REJECTED`, esquema o invariante inválido `DRIFT_SCHEMA_INVALID`, o `_run.json` corrupto `DRIFT_HEARTBEAT_INVALID`).
- **Glosario normativo (DDD):** Ver [`GLOSSARY.md`](./GLOSSARY.md) para el lenguaje ubicuo de actores, entidades, niveles de acceso, clases de evidencia y diagnósticos de ODKN v0.4.
- **Metodología operativa (v1):** Ver [`METHODOLOGY.md`](./METHODOLOGY.md) para la guía de curación Contract-First DRY, tablas `Classification`/`Crosswalk` longitudinales, flujo asistido por agentes y releases offline.
- **Códigos de rechazo en tiempo de ejecución del consumidor (fuera de `odkn validate`):**
  - `ODKN-RT001`: intento de ejecutar `cli-sandbox` en `discovery`, o `third-party-adapter` en `regulated` sin override explícito del operador.
  - `ODKN-RT002`: `cli-sandbox` sin firma válida de `cli_executor_signer` o par `(binary_id, signer_id)` no autorizado en el registro local del operador.
  - `ODKN-RT003`: fallo de digest OCI/`sha256` local del operador, violación de `argv_template[]` o origen no confiable en `pdp_uri`/`remediation_uri`.

---

## 8. Madurez Ortogonal Derivada

ODKN deriva un vector booleano de capacidades reales (`{discovery, contract, lineage, semantics}`), más un estado de frescura independiente derivado de `stale_after` y `.odkn/drift/<concept_id>.json` (`status`):

| Capacidad | Condición de activación automática |
| :--- | :--- |
| **`discovery`** | `resource` válido en OKF core **o** al menos una entrada válida en `x-odkn.metadata` / `x-odkn.distributions`. |
| **`contract`** | Categoría `data`/`service` con al menos una entrada válida en `x-odkn.contracts` (y `path:` existente con `ODKN-E005` limpio si es local), **o** categoría `computation` conforme con **OKF §10.2 y §10.3** (`runtime` + `attester` + campo `computation:` o bloque fenced `# Computation`). |
| **`lineage`** | Al menos una entrada válida en `x-odkn.lineage`, **o** `sources[]` trazables en OKF core cuando el concepto deriva de otro concepto del bundle (OKF §5.1). |
| **`semantics`** | Al menos una entrada válida en `x-odkn.relations` (y opcionalmente `x-odkn.labels`). |

---

## 9. Arquitectura de Implementación de Referencia en Python (`usecases/odkn/python/`) y Hoja de Ruta

### Decisión D9 actualizada: SDK y CLI nativo en Python limpio separado de `src/reference_agent/`

La implementación de referencia `odkn` vive como paquete Python limpio e independiente en [`usecases/odkn/python/`](./python/) (`pyproject.toml`, Python 3.11+, únicamente `pyyaml`, `jsonschema`, `cryptography` y `click`), desacoplado de las dependencias GCP de `src/reference_agent/` (conservando intactos los parches de higiene en `okf-v0.3`):

1. **Un solo ecosistema nativo para formato, validación y SDKs de datos:** Elimina la duplicación Go/Python y la fricción de C-ABI/WASM, permitiendo importar `odkn` directamente desde notebooks, pipelines de ciencia de datos, servidores MCP y SDKs ejecutores externos (`datamesh-sdk` / DuckDB AST).
2. **Única Fuente de Verdad sobre `usecases/odkn/schema/`:** `odkn.schemas` carga directamente los JSON Schemas Draft 2020-12 (incluyendo `odkn-verify-result.schema.json` y `locatorRef` endurecido contra `file://`/`http://`) sin copias embebidas duplicadas.
3. **Motor *fail-closed* unificado (`BundleVerifier`):** `odkn.verifier.BundleVerifier` centraliza la verificación DSSE v1.0 Ed25519 en una sola lectura (`verified_hashes` anti-TOCTOU, `resolved_local_paths`, FIRST TLP 2.0, `INDEX_SIG_INVALID`, política corrupta), compartido tanto por `odkn verify` (`--concept` / `--all` / `--stdin` NDJSON) como por `odkn mcp serve` (`odkn.mcp_server.MCPServer`).

### Hoja de ruta incremental (Hitos A–C)

| Hito | Alcance Verificable |
| :--- | :--- |
| **Hito A (`v0.2`) — Higiene, Esquemas, Core Go y `refs/heads/odkn-drift`** | Parches Python en `src/reference_agent/` (`document.py`, `index.py`, `viewer/generator.py`), actualización `odkn-frontmatter.schema.json` + `odkn-drift.schema.json`, `usecases/odkn/go/` core (`pkg/okf`, `pkg/odkn`, `pkg/httpclient` SSRF `net.Dialer.Control`, `pkg/validator`, `pkg/drift` en `refs/heads/odkn-drift`, `cmd/odkn`) y corpus *golden* YAML 1.1 ∩ 1.2. |
| **Hito B (`v0.3 Core`) — Sobres Multi-Firma, W3C CID/Bitstring, 2 Proveedores Base, MCP y `packager`** | Esquemas `odkn-attestation` y `odkn-provider-cid`, `odkn trust init` (TUF M-de-N mínimo + `--root-file`/`--root-sha256` + `--local-only`), `W3C Bitstring Status List v1.0`, proveedores `localpubkey` y `github` (`sigstore-go`), `pkg/attestation` (`odkn sign --pr`, `index.sig.json`, `snapshot.sig.json`), `pkg/mcp` (`<10 ms` en caliente), `pkg/packager` (`PackBundle` + `OpenBundleFS`) y `skills/odkn-consume/SKILL.md`. |
| **Hito C (`Perfiles de Extensión Institucional v0.3`)** | Esquemas `odkn-origin` y `odkn-policy-lock`, `pkg/origins` (OCI v1.1.1 / RFC 9421 + `Repr-Digest`), proveedores `firmadigital.bo` (ADSIB X.509 + RFC 3161 + CRL/CRLite), `oidcsession` (`ciudadaniadigital.bo`/Keycloak `vc+jwt` o llave efímera `cnf.jwk` + TSA), `did-webvh` (JCS), `gittuflock` y submódulo CI `tools/gittuf-compiler`. |

---

## 10. Registro Consolidado de Decisiones (ADR v0.3)

| ID | Decisión | Alternativa descartada | Contrafactual / Riesgo mitigado | Justificación |
| :--- | :--- | :--- | :--- | :--- |
| **D1** | Perfil/use-case bajo `usecases/odkn/` sobre OKF v0.3 | Formato YAML monolítico propio o fork de `SPEC.md` | Colisión con el estándar OKF v0.3 y duplicación de herramientas | Reutiliza `type`, `sources`, `verified`, `stale_after` y `validate.py`/`scan.py` sin romper bundles actuales. |
| **D2** | Flujo unidireccional (`CKAN -> Git -> OM JSON-Patch + MCP`) | Sincronización bidireccional `CKAN <-> OM` o `PUT` completo | Pérdida de campos, falta de permisos admin en CKAN y *split-brain* en OM v2.0 | Git actúa como SoT del enriquecimiento cívico/externo; `JSON-Patch` preserva ediciones en UI de catálogo. |
| **D3** | Envoltorio único `x-odkn:` discriminado en schema por `required: [type]` | Claves top-level sin prefijo o `oneOf` ambiguo (`SCH-01`) | Ruido `I203`, colisión con OKF v0.4 (§12.2) y fallo sistemático de `oneOf` | Cumple OKF §4.1 (`x-`) y valida inequívocamente `index.md` vs concepto en Draft 2020-12. |
| **D4** | Local-primero en lectura (`path:`); remoto-primero solo en `odkn check-drift`/`trust sync` (`https://:443` + `net.Dialer.Control`, con excepción acotada `http://:80` para CRLs X.509); `deprecated` exige `path:`+`sha256` en `metadata`/`contracts` (`ODKN-E006`) | Remoto-primero en MCP o `ODKN-W005` permisivo para contratos deprecados | SSRF por DNS rebinding/`::ffff:`, bloqueo de CDPs X.509 estándar, IPI en MCP y pérdida de instantáneas retiradas | Garantiza lecturas offline `<10 ms`, auditoría por Git y preservación histórica verificable. |
| **D5** | URIs `https://` + `x-odkn.prefixes` (CURIE RFC 3986); `http://` solo como IRI lógica RDF | `urn:odkn:*` o concatenación simple `rstrip("/") + "/"` | URNs sin resolver central, rotura de namespaces `#` (`dcat#`) y descargas sin TLS | Desreferenciabilidad Web nativa compatible con vocabularios `#` y sin servidor central. |
| **D6** | Assets nativos intactos con `sha256` (`ODKN-E005`) + linaje declarativo (sin congelar `RunEvent` OpenLineage) + `DatasetSeries` / `croissant/1.1` | Embeber esquemas, omitir hash de assets o congelar `RunEvent` `COMPLETE` en Git | Desacople silencioso de revisión humana y datos de ejecución obsoletos en Git | Mantiene compatibilidad con linters ODCS/OpenAPI, integridad criptográfica y canales ML/FAIR. |
| **D7** | Elegibilidad por `type` con warnings + precedencia `class > type_map > built-in > generic` | Errores duros, `enum` cerrados en JSON Schema o lista inglesa fija | Violación de OKF §4.1 y §11.2 regla 4 | Permite tipos localizados y predicados extendidos sin perder guías en CI (`--strict`). |
| **D8** | Madurez ortogonal derivada alineada con OKF §10.2 + §10.3 | Niveles manuales lineales `L0..L3` | Etiquetas obsoletas y falsos positivos en `Attested Computation` sin bloque ejecutable | Refleja capacidades reales verificables por pilar. |
| **D9** | Paquete y SDK nativo independiente en Python limpio (`usecases/odkn/python/`, `pyyaml` + `jsonschema` + `cryptography` + `click`), separado de `src/reference_agent/` (que conserva solo 3 parches de higiene en `okf-v0.3`), con `BundleVerifier` compartido por CLI (`--concept`/`--all`/`--stdin`) y `MCPServer` | Mantener doble stack Go + Python o acoplar ODKN a las dependencias GCP de `src/reference_agent/` | Deriva entre dos implementaciones mantenidas por el mismo equipo y contaminación de la rama upstream `okf-v0.3` | Unifica formato, validación `conformance/suite.json`, verificación DSSE v1.0 y servidor MCP en un único SDK Python limpio reutilizable directamente por runtimes analíticos (p. ej. DuckDB AST). |
| **D10** | Estado CI externalizado en `refs/heads/odkn-drift` (materializado en `.odkn/drift/`, prohibido mutar `.md`, `verified[]` o `stale_after`) | `x-odkn.drift` dentro del frontmatter `.md` o commits automáticos de CI en `main` | Ruptura de firmas sobre bytes crudos, colisión con protección de rama y *trust-washing* | Preserva inmutabilidad de `.md` firmados y la semántica de confianza de OKF §5.3 y §5.5. |
| **D11** | Escáner IPI Unicode/HTML + parsers YAML/JSON sin `$ref` externos ni alias DoS | Confianza implícita en texto remoto CKAN/OpenAPI | Inyección de prompts esteganográfica (`U+E0000–U+E007F`) en contextos MCP | Protege pipelines automatizados y consumidores IA desde `odkn validate`. |
| **D12** | Sobres individuales multi-firma en `.odkn/attestations/concepts/<concept_id>.sig.json` + `index.sig.json` + `snapshot.sig.json` en `odkn pack`/release (sin `batches/`) | `batches/` mutables o `covered_concepts[]` actualizado por PR en `index.sig.json` | Conflictos de merge en PRs paralelos, búsqueda $O(B)$ y rollback en tarballs sin `.git/` | Permite PRs concurrentes sin conflictos y cierra rollback offline al empaquetar. |
| **D13** | Motor `VerificationProvider` normalizado a W3C CID v1.0 + W3C Bitstring Status List v1.0 sin proveedores embebidos (`.odkn/trust/` como *hint*; confianza solo en `~/.config/odkn/trust_providers.yaml`) | Raíces fijas embebidas en el binario o confianza implícita en `.odkn/trust/` del tarball | Inyección de CAs maliciosas en tarballs y lock-in a un único proveedor de identidad | Permite coexistencia de `localpubkey`, `github`, `firmadigital.bo`, `oidcsession`, `did-webvh` y `gittuf` bajo soberanía del nodo. |
| **D14** | Confianza ortogonal: `trust_tier` fiel a OKF §5.3 + `crypto_tier` + `origin_verified` (`.odkn/origins/`) + `observed_attestation` (`.odkn/drift/`) | Mezclar firmas de curación, firma de origen y observación CI en un solo campo | *Trust-washing* y ruptura de compatibilidad con consumidores OKF v0.3 (§11.2) | Separa inequívocamente quién curó el concepto, quién firmó los datos y qué observó CI. |
| **D15** | Arquitectura en 3 capas desacopladas (`.odkn/access/`, `.odkn/policy/` con `"authoritative": false` + ODRL 2.2 JSON-LD intacto, `.odkn/manifest.json` + alias web opcional `.well-known/odkn.json`, sobres DSSE independientes con `attestation_role: custodian \| curator \| observer`, `wrapper_provenance`, degradación graciosa por capa y contrato HTTP RFC 9457 `401`/`403`/`428`) | Incrustar claves `x-okf-*` con `sha256` en `.md`, índices posicionales o pseudo-ODRL propietario | Ruptura de firmas humanas ante rotación operacional, suplantación institucional por terceros y gobernanza sin PEP | Permite habilitar Protocolo y Gobernanza declarativa sobre bundles OKF/ODKN v0.3 sin tocar `.md` ni `SPEC.md` ([`docs/designs/odkn-three-layer-dataspace-design.md`](../../docs/designs/odkn-three-layer-dataspace-design.md)). |
| **D16** | Frontera de confianza indivisible por repositorio Git: separación física por audiencia (**Patrón D** + **Patrón A** en máx. 3 niveles lineales con referencias descendentes vía `https://`/CURIEs, **Patrón B-Verbatim** opcional *fail-closed*, **Patrón E** PEP/DSP online para ABAC), clasificación **FIRST TLP 2.0** en `tags[]` + `x-odkn.tlp_ceiling` en `index.md` (`ODKN-E011`/`E012`/`W013`) y hardening *fail-closed*/anti-oráculo en `pkg/mcp` | Flags inline `hidden: true` en un único repo Git, redacción dinámica en proxy, overlays sidecar parciales (`--base-bundle`) o SD-JWT/BBS sobre Markdown | Fuga permanente de metadatos en historial Git, ruptura de firmas DSSE (`ODKN-E007`), bypass *fail-open* y oráculos de existencia en MCP | Mantiene 100% intacta la verificabilidad criptográfica offline y compatibilidad OKF v0.3 §8.1/§11.2 ([`docs/designs/odkn-standards-and-git-visibility-design.md`](../../docs/designs/odkn-standards-and-git-visibility-design.md)). |
| **D17** | Extensión aditiva ODKN `v0.4`: cobertura declarada mínima en frontmatter (`x-odkn.coverage` + `dct:spatial`/`dct:conformsTo`/`dcat:theme`), `observed_profile` + `checks[]` (`rule_ref` local) en `.odkn/drift/` con aislamiento por distribución (`ODKN-W014`) y `_run.json` heartbeat, `capabilities[]` + `access_kind: "data-service"` en Capa 2 (`schema_version: "0.4"`), y Glosario DDD normativo ([`GLOSSARY.md`](./GLOSSARY.md)) | Incluir métricas volátiles en frontmatter `.md`, introducir taxonomías/herencia de perfiles o nuevos sidecars fuera de `.odkn/drift/` | Ruptura de firmas humanas `.md` ante actualizaciones diarias, explosión de conectores propietarios y falsos positivos `ODKN-W003` en conceptos híbridos | Separa semántica declarada de evidencia observada sin tocar `SPEC.md` ni romper bundles `v0.3` ([`docs/designs/odkn-v04-coverage-dataservice-profiles-design.md`](../../docs/designs/odkn-v04-coverage-dataservice-profiles-design.md)). |

---

## 10.1 Consideraciones de Seguridad y Privacidad (*Security & Privacy Considerations*)

1. **Frontera de confianza indivisible de Git (`ADR D16`):** El protocolo Git replica el grafo completo de objetos alcanzables. Un bundle Git ODKN `MUST NOT` depender de atributos inline (`hidden: true`, `visibility: restricted`) ni de redacción dinámica en proxy para ocultar columnas o conceptos: la separación de audiencias `MUST` aplicarse separando repositorios físicos (Patrón D / Patrón A con referencias descendentes vía `https://`/CURIEs) o delegando el acceso fino a un PEP/PDP online (Patrón E).
2. **Clasificación FIRST TLP 2.0 en `tags[]` y `x-odkn.tlp_ceiling`:**
   - El techo de distribución del bundle se declara opcionalmente en `index.md` bajo `x-odkn.tlp_ceiling` (`"TLP:CLEAR"`, `"TLP:GREEN"`, `"TLP:AMBER"`, `"TLP:AMBER+STRICT"`).
   - `"TLP:RED"` `MUST NOT` publicarse en ningún repositorio Git ODKN (`ODKN-E011` / `TLP_RED_IN_GIT`).
   - Todo concepto con TLP efectivo `>= TLP:GREEN` o `access_tier_hint` en `L2`/`L3` `MUST` declarar `client_guardrails.allow_external_llm_context: false` en `.odkn/policy/<concept_id>.policy.json` (`ODKN-E012` / `POLICY_LLM_CONTEXT_VIOLATION`).
3. **Hardening *fail-closed*, anti-oráculo y *high-water-mark* en `odkn mcp`:**
   - Ante `INDEX_SIG_INVALID` en `index.sig.json`, el servidor MCP `MUST` rechazar el bundle en modo *fail-closed*.
   - Un concepto con capa `policy` degradada (`ODKN-E007`) o `.policy.json` ilegible `MUST` fallar cerrado en `GetConcept`, `ListConcepts` y `get_trust_report` cuando `MinTrust != "discovery"` o el techo verificado sea `>= TLP:AMBER`, sin confiar en el contenido del `.policy.json` degradado.
   - En perfiles `MinTrust != "discovery"` o techo `>= TLP:AMBER`, las cuatro herramientas por `concept_id` (`get_concept`, `get_trust_report`, `get_access_descriptor`, `get_governance_hint`) `MUST` devolver un error JSON-RPC `-32000` uniforme (`"resource unavailable or unauthorized"`) para evitar oráculos de existencia o degradación.
   - El servidor MCP `SHOULD` señalizar `capabilities.experimental.odkn` (incluyendo `drift_heartbeat_at` y `drift_git_main_sha` cuando `.odkn/drift/_run.json` es válido) en `initialize` y `{ tlp, restricted, allow_external_llm_context }` en `get_concept` para que el *host* MCP aplique aislamiento de sesión (*high-water-mark*) y recorte de perfiles observados (`observed_profiles_truncated: true` sobre copia local cuando el agregado supera 32 KiB).
4. **Contrato de seguridad normativo para `data-service` (Tier 2 — `ADR D17`):**
   - Toda petición de red contra un endpoint `data-service` (`ogc-wfs`, `ogc-wms`, `ogc-api-features`, `ckan-datastore`, `stac-api`, `openapi-rest`, `odata`) `MUST` cumplir las reglas anti-SSRF de §6.3 (`https://:443` únicamente, bloqueo de redes privadas/loopback/link-local y verificación post-DNS).
   - Los parseadores XML/GML/Capabilities para servicios OGC `MUST` deshabilitar entidades externas y expansión de DTD (*anti-XXE* y *anti-Billion Laughs*).
   - Todo `data-service` con `read_only: false` `MUST` ser bloqueado en perfil `discovery` (`BundleVerifier`), exigir `.odkn/policy/<concept_id>.policy.json` (`ODKN-W012`) y requerir autorización humana o institucional (`require_human_or_inst`) en `production`/`regulated`.

---

## 11. Referencias

1. **OKF v0.3 Specification:** [`SPEC.md`](../../SPEC.md)
2. **Diseño Normativo ODKN v0.3 (Firmas Criptográficas y Módulo Go):** [`docs/designs/odkn-cryptographic-signing-design.md`](../../docs/designs/odkn-cryptographic-signing-design.md)
3. **W3C DCAT v3 (2024):** <https://www.w3.org/TR/vocab-dcat-3/>
4. **SEMIC DCAT-AP 3.0.1 (2025):** <https://semiceu.github.io/DCAT-AP/releases/3.0.1/>
5. **Frictionless Data Package v2 (2024):** <https://datapackage.org/>
6. **MLCommons Croissant 1.1 (2026):** <https://docs.mlcommons.org/croissant/>
7. **Bitol / LF AI & Data — ODCS v3.2.0 (2026):** <https://bitol-io.github.io/open-data-contract-standard/>
8. **OpenAPI Specification v3.1.0:** <https://spec.openapis.org/oas/v3.1.0.html>
9. **W3C PROV-O (2013) & W3C SKOS (2009):** <https://www.w3.org/TR/prov-o/> · <https://www.w3.org/2004/02/skos/>
10. **W3C Controlled Identifiers (CID) v1.0 (Rec. 15 de mayo de 2025):** <https://www.w3.org/TR/cid-1.0/>
11. **W3C Bitstring Status List v1.0 (Rec. 15 de mayo de 2025):** <https://www.w3.org/TR/vc-bitstring-status-list/>
12. **W3C Securing Verifiable Credentials using JOSE and COSE (`vc+jwt`):** <https://www.w3.org/TR/vc-jose-cose/>
13. **in-toto Attestation Framework v1 & DSSE v1.0:** <https://github.com/in-toto/attestation> · <https://github.com/secure-systems-lab/dsse>
14. **Sigstore Bundle v0.3, `tlog-tiles`, DIF `did:webvh` v1.0 & OpenSSF `gittuf`:** <https://sigstore.dev/> · <https://c2sp.org/tlog-tiles> · <https://didwebvh.info/> · <https://gittuf.dev/>
15. **IETF RFC 3161 (TSA), RFC 9421 (HTTP Signatures), RFC 9530 (`Repr-Digest`) & RFC 9727 (`api-catalog`):** <https://www.rfc-editor.org/>
16. **Mozilla CRLite:** <https://wiki.mozilla.org/Security/CRLite>
17. **MCP, A2A v1.0 & Agent Skills (AAIF):** <https://modelcontextprotocol.io/specification/> · <https://a2a-protocol.org/> · <https://agentskills.io/>
18. **IETF BCP 14 (RFC 2119 + RFC 8174) & RFC 2360:** <https://www.rfc-editor.org/info/rfc2119/> · <https://www.rfc-editor.org/info/rfc8174/> · <https://www.rfc-editor.org/info/rfc2360/>
19. **FIRST Traffic Light Protocol (TLP) 2.0:** <https://www.first.org/tlp/>

---

## Subdirectories & Boundaries

- `python`: [./python/README.md](./python/README.md) - Native Python 3.11+ ODKN v0.3 package (`odkn`), Draft 2020-12 validator, offline Ed25519 DSSE verifier, packager, MCP stdio server, and Click CLI.
- `schema`: Draft 2020-12 JSON Schemas for ODKN v0.3 frontmatter, attestations, access descriptors, governance hints, manifests, origins, drift, policy locks, provider CIDs, and verification results (non-code schema assets).
- `conformance`: Offline conformance fixture suite (`suite.json` and `cases/`) exercising valid and negative ODKN v0.3 scenarios (non-code fixture assets).
- `samples`: Worked `lapaz_movilidad` (ODKN v0.3) and `presupuesto_longitudinal` (ODKN v0.4 self-explaining longitudinal methodology) sample bundles over OKF v0.3 (non-code bundle assets).
