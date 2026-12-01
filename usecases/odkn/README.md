# Open Data Knowledge Network (ODKN v0.2) — Perfil sobre OKF v0.3

Especificación normativa del perfil **ODKN v0.2** como caso de uso (*use case*) sobre el estándar **Open Knowledge Format (OKF v0.3)** definido en [`SPEC.md`](../../SPEC.md).

ODKN habilita un puente declarativo, descentralizado y verificable entre portales tradicionales de datos abiertos (p. ej. CKAN), catálogos de ingeniería de datos (p. ej. OpenMetadata) y agentes de IA (vía lectura directa, OG-RAG y MCP), **sin modificar el núcleo de OKF v0.3** ni exigir permisos de escritura o migración en los portales origen.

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
    Bundle -->|"CI periódico (drift)"| Drift["Actualiza x-odkn.drift\no abre PR de deriva (sin tocar verified)"]
    Bundle -->|"JSON-Patch RFC 6902"| OM["OpenMetadata v2.0"]
    Bundle -->|"Lectura local-primero"| MCP["Servidor MCP\n(solo lectura)"]
    Bundle -->|"Proyección bajo demanda"| RDF["JSON-LD / Croissant 1.1\n(DCAT v3 + PROV-O + SKOS)"]
```

### Justificación de la unidireccionalidad y ámbito en catálogos empresariales

- **Sin escritura de vuelta a CKAN:** Los equipos que curan contratos y vocabularios externos raramente poseen credenciales administrativas en portales gubernamentales.
- **Mitigación de *split-brain* en OpenMetadata v2.0:** Dado que OpenMetadata v2.0 permite editar contratos y glosarios desde su UI y MCP nativo, un `PUT` completo sobrescribiría curación manual. El conector de salida (M4) debe operar vía `GET` $\rightarrow$ diff $\rightarrow$ **RFC 6902 `JSON-Patch`** (`application/json-patch+json`) únicamente sobre propiedades gestionadas por ODKN (`customProperties` `odkn_*` y campos derivados), evitando conflictos cuando no exista un catálogo empresarial como maestro único.

---

## 3. Frontera OKF v0.3 Core vs. Envoltorio `x-odkn:`

### Tabla de separación de responsabilidades

| Dimensión | Vive en OKF v0.3 Core (reutilizado) | Vive en `x-odkn:` (extensión ODKN v0.2) |
| :--- | :--- | :--- |
| **Identidad y catálogo base** | `type`, `title`, `description`, `resource`, `tags`; y en `index.md` raíz: `okf_version`, `title`, `description`, `license` | `x-odkn.metadata[]` (`datapackage/2.0`, `dcat/3.0`, `ckan/3.0`, `croissant/1.1`, `skos/2009`), `x-odkn.in_series`, `x-odkn.distributions[]` y configuración de red en `index.md` (`base_uri`, `prefixes`, `type_map`) |
| **Contratos técnicos** | Campos de `Attested Computation` (§10: `runtime`, `parameters`, `computation`, `executor`, `attester`) | `x-odkn.contracts[]` (`odcs/*`, `tableschema/*`, `jsonschema/*`, `avro/*`, `parquet/*`, `ossie/*`, `iceberg-rest/*`, `openapi/*`, `asyncapi/*`, `graphql/*`, `protobuf/*`) |
| **Procedencia y linaje** | `sources[]` (procedencia documental + señales de credibilidad + citas `[^id]`) y enlaces Markdown | `x-odkn.lineage[]` (linaje técnico declarativo: `prov:wasDerivedFrom`, `prov:wasGeneratedBy`, `prov:used`, `engine`, `job`, `repository`, o `ref:` externo a endpoints de linaje) |
| **Semántica y taxonomías** | `tags[]` (etiquetas planas) y enlaces Markdown entre conceptos | `x-odkn.relations[]` (relaciones tipadas SKOS) y `x-odkn.labels` (`pref_label`, `alt_label` multilingües para OG-RAG) |
| **Confianza, frescura y CI** | `generated`, `verified`, `status`, `superseded_by`, `stale_after` | `x-odkn.drift` (`checked_at`, `status`, `target_sha256`, `etag`, `summary`). **Nunca** muta `verified[]` ni `stale_after`. |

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
---
```

*Reglas normativas del bundle raíz:*
- Todo bundle ODKN **debe** declarar `okf_version: "0.3"` en `index.md` raíz; no se admite el fallback de rutas de OKF v0.2 (`validate.py#L232`).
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

Dentro de un concepto `.md`, `x-odkn:` admite `class`, `labels`, `in_series`, `distributions`, `metadata`, `contracts`, `lineage`, `relations` y `drift`. Conforme a OKF §11.2, el validador normaliza `null`, `""` y `[]` como clave ausente, y acepta un objeto único donde se espera lista.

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
- **Justificación contra congelar `RunEvent` de OpenLineage en Git:** Un `RunEvent` con `eventType: COMPLETE` y `runId` describe una ejecución efímera pasada, no la definición declarativa estable del dataset. Congelar un `RunEvent` puntual en un repositorio Git crea datos muertos que caducan al siguiente run del ETL. En ODKN v0.2, el linaje dentro de Git se expresa declarativamente (`prov:wasDerivedFrom` + `engine`/`job`/`repository`), reservando `standard: openlineage/2.0` únicamente como `ref:` hacia un endpoint vivo de linaje o artefacto de definición de job.

### 5.4 `x-odkn.relations[]` y `x-odkn.labels` (OG-RAG Multilingüe)

- **`relations[]`**: `predicate` requerido (sintaxis CURIE/URI; recomendados los 8 predicados W3C SKOS `skos:broader`, `skos:narrower`, `skos:related`, `skos:exactMatch`, `skos:closeMatch`, `skos:broadMatch`, `skos:narrowMatch`, `skos:relatedMatch`; otros predicados emiten warning `ODKN-W004` conforme a OKF §11.2 regla 4), `concept_scheme` opcional y `labels` opcional.
- **`labels`**: `{ pref_label, alt_label }` (escalar, lista o mapa por código de idioma ISO `es`/`en`/`ay`/`qu`), aportando la capa léxica (`skos:prefLabel`, `skos:altLabel`) indispensable para desambiguación de sinónimos y **Ontology-Grounded RAG (OG-RAG)** sin desplegar triplestores.

### 5.5 `x-odkn.drift` (Estado de Verificación Sintáctica CI)

```yaml
x-odkn:
  drift:
    checked_at: "2026-11-30T12:15:00Z"
    status: ok   # ok | drifted | network_error | skipped_deprecated
    target_sha256: 6d793ddae3465b2cfd4e64b011d1e9760cc81dd632c01d550ff6f2ed61aaaa16
    etag: "\"abc123\""
```

---

## 6. Resolución Dual `path:` + `ref:`, Anti Trust-Washing y Seguridad

### 6.1 Tabla de Precedencia por Plano Operativo y Ciclo de Vida

| Plano Operativo | `status: stable` / `draft` / desconocido | `status: deprecated` |
| :--- | :--- | :--- |
| **Lectura / Consumo (`validate`, `mcp`, `jsonld`, `openmetadata`)** | **1.° `path:` (local-primero)**. Si solo existe `ref:`, devuelve metadatos + URI expandida sin descarga implícita (fetch remoto solo bajo flag opt-in `--allow-remote-fetch` con marca `unverified-remote`). | **Solo `path:` (instantánea histórica autoritativa)**. Si `metadata` o `contracts` declara `ref:` sin `path:` + `sha256`, falla con **`ODKN-E006`**. Si `relations` o `lineage` declara solo `ref:`, emite **`ODKN-W005`**. |
| **Sincronización / Deriva (`check-drift`, CI)** | **1.° `ref:` (`https://` obligatorio)** contrastado contra `path:` y `sha256`. Actualiza únicamente `x-odkn.drift` o abre PR ante deriva. | **Omitido (`skipped_deprecated`)**. No realiza tráfico remoto; verifica integridad `path:` (`ODKN-E005`) y `superseded_by`. |

### 6.2 Prevención de *Trust-Washing* (Integridad OKF §5.3 y §5.5)

En OKF v0.3 ([`validate.py#L405-L420`](../../skills/okf-generate/scripts/validate.py#L405-L420), [`scan.py#L157-L185`](../../skills/okf-consume/scripts/scan.py#L157-L185), [`document.py#L180-L257`](../../src/reference_agent/bundle/document.py#L180-L257)), `trust_tier` devuelve `machine-confirmed` si existe cualquier evento en `verified[]` con `at >= generated.at` y `human-reviewed` si algún evento `human:*` cumple `at >= generated.at`. Mutar `verified[]` o `stale_after` desde CI generaba dos fallos graves:
1. Un edit agéntico que actualizara `generated.at` (dejando el concepto `unverified`) era promovido automáticamente a `machine-confirmed` en la siguiente corrida del cron si las cabeceras CSV coincidían.
2. Renovar automáticamente `stale_after` perpetuaba `human-reviewed` indefinidamente aunque cambiara el significado semántico de una columna.

**Regla normativa v0.2:**
- `check-drift` tiene **prohibido** escribir o modificar `verified[]`, `generated.at` o `stale_after`. Toda telemetría de deriva vive exclusivamente en `x-odkn.drift`.
- Toda edición a un asset hermano (`odcs.yaml`, `openapi.yaml`, `datapackage.json`) sin actualizar su `sha256` en el `.md` dispara **`ODKN-E005`**. Si cambia el `sha256` del asset sin una firma humana posterior (`verified[human:*].at >= generated.at`), el validador emite **`ODKN-W006`** alertando que la revisión humana previa requiere revalidación.

### 6.3 Controles de Seguridad SSRF, IPI y Parsers

1. **SSRF y *DNS Rebinding* (TOCTOU):** El cliente HTTP de `check-drift` (y `--allow-remote-fetch`) **no debe** confiar en una resolución DNS previa al `connect()`. Debe validar la IP resuelta **dentro del hook de socket antes de conectar** (p. ej. `net.Dialer.Control` o socket wrapper en Python), normalizando direcciones IPv4-mapped IPv6 (`::ffff:169.254.169.254` $\rightarrow$ `169.254.169.254`), bloqueando `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `100.64.0.0/10` (CGNAT), `0.0.0.0/8`, `::1`, `fc00::/7`, `fe80::/10` y `64:ff9b::/96` (NAT64). Exigir `https://` estricto sin *downgrade* a `http://` en redirecciones (máx. 3 saltos), timeout corto y tope de tamaño (5–10 MiB).
2. **Inyección Indirecta de Prompts (IPI) en ingestas:** Al generar o actualizar bundles/PRs desde portales CKAN o specs OpenAPI/ODCS externas, `odkn validate` y `ckan extract` deben ejecutar un escáner que rechace o sanee etiquetas Unicode invisibles (`U+E0000–U+E007F`), caracteres bidireccionales (`U+202A–U+202E`, `U+2066–U+2069`), caracteres *zero-width* anómalos y comentarios HTML ocultos en descripciones.
3. **Parsers endurecidos:** Los parsers YAML/JSON para `odcs.yaml`, `openapi.yaml` y `datapackage.json` deben desactivar resolución de `$ref` externos vía red/filesystem y limitar la profundidad de expansión de alias YAML para prevenir bombas *billion-laughs*.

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

### Códigos de validación ODKN v0.2

- **Errores estructurales (`odkn validate` retorna código no cero):**
  - `ODKN-E001`: bloque (`metadata`, `contracts`, `lineage`, `relations`, `distributions`, `in_series`) con forma inválida tras normalización OKF §11.2.
  - `ODKN-E002`: entrada sin `path` ni `ref`, o violación del esquema JSON Draft 2020-12.
  - `ODKN-E003`: `path:` inexistente, no percent-encoded, con `..` fuera de raíz o symlink externo.
  - `ODKN-E004`: `ref:` con esquema no permitido o prefijo CURIE no declarado en `index.md` `x-odkn.prefixes`.
  - `ODKN-E005`: discrepancia entre `sha256` declarado y el digest real del archivo en `path:`, o falta de `sha256` cuando coexisten `path:` y `ref:` en `metadata` o `contracts`.
  - `ODKN-E006`: concepto `status: deprecated` que declara `ref:` en `metadata` o `contracts` sin instantánea local `path:` (+ `sha256`).
- **Warnings de perfil y tipo (nunca rompen conformidad OKF v0.3):**
  - `ODKN-W001`: `contracts` presente en categoría `generic`, `metric` o `computation`.
  - `ODKN-W002`: `lineage` presente en categoría `generic`.
  - `ODKN-W003`: `standard` de `contracts` incompatible con la categoría del concepto.
  - `ODKN-W004`: `predicate` en `relations` (o `relation` en `lineage`) fuera del vocabulario recomendado SKOS / PROV-O.
  - `ODKN-W005`: concepto `status: deprecated` con `ref:` en `relations` o `lineage` sin `path:` local.
  - `ODKN-W006`: cambio de `sha256` en un asset local sin renovación de verificación humana (`verified[human:*]`), o presencia de texto sospechoso de IPI Unicode/HTML.

---

## 8. Madurez Ortogonal Derivada

ODKN deriva un vector booleano de capacidades reales (`{discovery, contract, lineage, semantics}`), más un estado de frescura independiente derivado de `stale_after` y `x-odkn.drift.status`:

| Capacidad | Condición de activación automática |
| :--- | :--- |
| **`discovery`** | `resource` válido en OKF core **o** al menos una entrada válida en `x-odkn.metadata` / `x-odkn.distributions`. |
| **`contract`** | Categoría `data`/`service` con al menos una entrada válida en `x-odkn.contracts` (y `path:` existente con `ODKN-E005` limpio si es local), **o** categoría `computation` conforme con **OKF §10.2 y §10.3** (`runtime` + `attester` + campo `computation:` o bloque fenced `# Computation`). |
| **`lineage`** | Al menos una entrada válida en `x-odkn.lineage`, **o** `sources[]` trazables en OKF core cuando el concepto deriva de otro concepto del bundle (OKF §5.1). |
| **`semantics`** | Al menos una entrada válida en `x-odkn.relations` (y opcionalmente `x-odkn.labels`). |

---

## 9. Arquitectura de Implementación de Referencia en Python y Hoja de Ruta

### Justificación del pivote a Python (Decisión D9 revisada)

El repositorio principal es **100% Python $\ge$ 3.11** ([`pyproject.toml`](../../pyproject.toml): `pyyaml>=6.0`, `pydantic>=2.0`, `pytest>=7.0`). Una auditoría Pre-M1 detectó tres impedimentos técnicos en la implementación inicial propuesta en Go:

1. **Paradoja YAML 1.1 vs. YAML 1.2:** [`validate.py`](../../skills/okf-generate/scripts/validate.py#L76-L97) usa `PyYAML SafeLoader` (YAML 1.1 con el resolver `timestamp` desactivado), mientras `gopkg.in/yaml.v3` (además archivado en abril de 2025) usa YAML 1.2. Además, [`document.py`](../../src/reference_agent/bundle/document.py#L48-L155) no rechaza claves duplicadas y re-serializa frontmatter completo mediante `yaml.dump` (lo que elimina comentarios y estilos *flow*). Mantener un segundo parser en Go impediría paridad exacta con `validate.py` sin reimplementar sus 605 líneas y ~30 códigos.
2. **Incompatibilidad de lookaheads RE2:** El JSON Schema debe mantenerse 100% libre de lookaheads `(?!...)` (como en [`odkn-frontmatter.schema.json`](./schema/odkn-frontmatter.schema.json)) para que sea portable entre validadores Python/JS y futuros consumidores en Go RE2.
3. **Ecosistema semántico y tabular:** Python permite reutilizar directamente `validate.py`/`scan.py`, editar YAML preservando comentarios/orden mediante `ruamel.yaml`, validar Draft 2020-12 con `jsonschema`, procesar JSON-LD/SHACL (`pyld`, `pyshacl`) e inspeccionar Parquet/CSV (`pyarrow`) sin reescribir infraestructura básica.

### Layout modular propuesto (M1–M4)

El perfil se implementa como módulo/paquete desacoplado dentro de `src/odkn/` (o paquete hermano en el entorno Python) siguiendo la hoja de ruta ajustada:

| Hito | Alcance Verificable |
| :--- | :--- |
| **M1 — Núcleo & Validador Seguro** | Pre-normalización OKF §11.2 + validación JSON Schema RE2-safe + `ODKN-E001..E006` / `W001..W006` + verificación `sha256` + escáner IPI Unicode/HTML + verificación OKF §10.3 + corpus *golden* compartido con `validate.py`. |
| **M2 — Consumo Local, MCP & Exportadores SOTA** | Servidor MCP `stdio` local-primero (`<10 ms` en caliente) exponiendo *trust tiers*, `stale_after`, citas `[^id]` y `Attested Computation`; skill `skills/odkn-consume/SKILL.md`; exportadores JSON-LD (DCAT-AP 3.0.1 con validación SHACL) + `croissant/1.1` + `/llms.txt`. |
| **M3 — Ingesta CKAN, Signposting & CI Drift** | Extractor CKAN no destructivo con soporte FAIR Signposting (RFC 8288), `check-drift` escribiendo exclusivamente `x-odkn.drift` (sin mutar `verified[]`/`stale_after`) y validación SSRF a nivel de socket post-DNS. |
| **M4 — Catálogo Empresarial & Federación Verificable (v0.3)** | Conector OpenMetadata v2.0 vía `JSON-Patch` RFC 6902 (previa evaluación de ingesta directa ODCS), descubrimiento `/.well-known/odkn` (RFC 9727), identidad `did:webvh` y atestación SLSA v1.2 + Sigstore Cosign v3 + W3C VC v2.0. |

---

## 10. Registro Consolidado de Decisiones (ADR v0.2)

| ID | Decisión | Alternativa descartada | Contrafactual / Riesgo mitigado | Justificación |
| :--- | :--- | :--- | :--- | :--- |
| **D1** | Perfil/use-case bajo `usecases/odkn/` sobre OKF v0.3 | Formato YAML monolítico propio o fork de `SPEC.md` | Colisión con el estándar OKF v0.3 y duplicación de herramientas | Reutiliza `type`, `sources`, `verified`, `stale_after` y `validate.py`/`scan.py` sin romper bundles actuales. |
| **D2** | Flujo unidireccional (`CKAN -> Git -> OM JSON-Patch + MCP`) | Sincronización bidireccional `CKAN <-> OM` o `PUT` completo | Pérdida de campos, falta de permisos admin en CKAN y *split-brain* en OM v2.0 | Git actúa como SoT del enriquecimiento cívico/externo; `JSON-Patch` preserva ediciones en UI de catálogo. |
| **D3** | Envoltorio único `x-odkn:` discriminado en schema por `required: [type]` | Claves top-level sin prefijo o `oneOf` ambiguo (`SCH-01`) | Ruido `I203`, colisión con OKF v0.4 (§12.2) y fallo sistemático de `oneOf` | Cumple OKF §4.1 (`x-`) y valida inequívocamente `index.md` vs concepto en Draft 2020-12. |
| **D4** | Local-primero en lectura (`path:`); remoto-primero solo en `check-drift` (`https://` + socket IP check); `deprecated` exige `path:`+`sha256` en `metadata`/`contracts` (`ODKN-E006`) | Remoto-primero en MCP o `ODKN-W005` permisivo para contratos deprecados | SSRF por DNS rebinding/`::ffff:`, IPI en MCP, trust inversion y pérdida de instantáneas retiradas | Garantiza lecturas offline <10 ms, auditoría por Git y preservación histórica verificable. |
| **D5** | URIs `https://` + `x-odkn.prefixes` (CURIE RFC 3986); `http://` solo como IRI lógica RDF | `urn:odkn:*` o concatenación simple `rstrip("/") + "/"` | URNs sin resolver central, rotura de namespaces `#` (`dcat#`) y descargas sin TLS | Desreferenciabilidad Web nativa compatible con vocabularios `#` y sin servidor central. |
| **D6** | Assets nativos intactos con `sha256` (`ODKN-E005`) + linaje declarativo (sin congelar `RunEvent` OpenLineage) + `DatasetSeries` / `croissant/1.1` | Embeber esquemas, omitir hash de assets o congelar `RunEvent` `COMPLETE` en Git | Desacople silencioso de revisión humana y datos de ejecución obsoletos en Git | Mantiene compatibilidad con linters ODCS/OpenAPI, integridad criptográfica y canales ML/FAIR. |
| **D7** | Elegibilidad por `type` con warnings + precedencia `class > type_map > built-in > generic` | Errores duros, `enum` cerrados en JSON Schema o lista inglesa fija | Violación de OKF §4.1 y §11.2 regla 4 | Permite tipos localizados y predicados extendidos sin perder guías en CI (`--strict`). |
| **D8** | Madurez ortogonal derivada alineada con OKF §10.2 + §10.3 | Niveles manuales lineales `L0..L3` | Etiquetas obsoletas y falsos positivos en `Attested Computation` sin bloque ejecutable | Refleja capacidades reales verificables por pilar. |
| **D9** | Pivote de M1–M3 a Python + JSON Schema 100% RE2-safe | Go con `gopkg.in/yaml.v3` archivado y paridad imposible YAML 1.1/1.2 | Doble implementación costosa, quirks YAML 1.1 y fallo de lookaheads en RE2 | Reutiliza directamente `validate.py`/`scan.py`/`ruamel.yaml`/`pyld`/`pyshacl` manteniendo portabilidad del esquema. |
| **D10** | Estado CI aislado en `x-odkn.drift` (prohibido mutar `verified[]` / `stale_after`) | Actualización *in-place* de `process:odkn-ci` y `stale_after` | *Trust-washing* (`unverified -> machine-confirmed`) y renovación perpetua de `human-reviewed` | Preserva intacta la semántica de confianza humana y frescura de OKF §5.3 y §5.5. |
| **D11** | Escáner IPI Unicode/HTML + parsers YAML/JSON sin `$ref` externos ni alias DoS | Confianza implícita en texto remoto CKAN/OpenAPI | Inyección de prompts esteganográfica (`U+E0000–U+E007F`) en contextos MCP | Protege pipelines automatizados y consumidores IA desde el paso `odkn validate`. |

---

## 11. Referencias

1. **OKF v0.3 Specification:** [`SPEC.md`](../../SPEC.md)
2. **W3C DCAT v3 (2024):** <https://www.w3.org/TR/vocab-dcat-3/>
3. **SEMIC DCAT-AP 3.0.1 (2025):** <https://semiceu.github.io/DCAT-AP/releases/3.0.1/>
4. **Frictionless Data Package v2 (2024):** <https://datapackage.org/>
5. **MLCommons Croissant 1.1 (2026):** <https://docs.mlcommons.org/croissant/>
6. **Bitol / LF AI & Data — ODCS v3.2.0 (2026):** <https://bitol-io.github.io/open-data-contract-standard/>
7. **OpenAPI Specification v3.1.0:** <https://spec.openapis.org/oas/v3.1.0.html>
8. **W3C PROV-O (2013):** <https://www.w3.org/TR/prov-o/>
9. **LF AI & Data — OpenLineage:** <https://openlineage.io/spec/2-0-2/OpenLineage.json>
10. **W3C SKOS (2009):** <https://www.w3.org/2004/02/skos/>
11. **Apache Ossie (OSI) & Apache Iceberg REST:** <https://ossie.apache.org/> · <https://iceberg.apache.org/>
12. **MCP, A2A v1.0 & Agent Skills (AAIF):** <https://modelcontextprotocol.io/specification/> · <https://a2a-protocol.org/> · <https://agentskills.io/>
