# Open Data Knowledge Network (ODKN v0.1) — Perfil sobre OKF v0.3

Especificación normativa del perfil **ODKN v0.1** como caso de uso (*use case*) sobre el estándar **Open Knowledge Format (OKF v0.3)** definido en [`SPEC.md`](../../SPEC.md).

ODKN habilita un puente declarativo, descentralizado y verificable entre portales tradicionales de datos abiertos (p. ej. CKAN), catálogos de ingeniería de datos (p. ej. OpenMetadata) y agentes de IA (vía lectura directa y MCP), **sin modificar el núcleo de OKF v0.3** ni exigir la migración de la infraestructura existente.

---

## 1. Resumen Ejecutivo y Tesis

El ecosistema de datos abiertos enfrenta una brecha operativa entre los portales públicos orientados a descubrimiento humano (CKAN, DKAN, DCAT básico) y los consumidores modernos (catálogos técnicos, pipelines de calidad y agentes de IA) que exigen contratos de esquema, linaje técnico y semántica navegable.

### Por qué un perfil sobre OKF v0.3 y no un formato monolítico independiente

La propuesta original concebía "OKF v0.1" como un manifiesto YAML/JSON-LD autónomo que incrustaba subconjuntos de seis estándares (DCAT v3, Data Package v2, ODCS v3.2, OpenAPI v3.1, PROV-O/OpenLineage y SKOS). Contrastada contra [`SPEC.md`](../../SPEC.md) y la práctica real de datos abiertos, esa arquitectura falla por tres contrafactuales:

1. **Colisión y duplicación de formato:** OKF v0.3 ya existe como formato universal en Markdown + YAML frontmatter que **referencia** artefactos externos en lugar de absorberlos ([`README.md`](../../README.md)). Crear un segundo formato incompatible bajo el mismo nombre fragmentaría las herramientas existentes (`validate.py`, `scan.py`).
2. **Pérdida semántica en ida y vuelta ($N \times M$ encubierto):** Traducir bidireccionalmente entre modelos no isomorfos (CKAN $\leftrightarrow$ IR monolítico $\leftrightarrow$ OpenMetadata) obliga a perder campos en cada vuelta o a convertir el IR en la unión inmanejable de todos los esquemas.
3. **Cuello de botella de incentivos:** Los portales públicos no carecen de esquemas por falta de otro formato YAML; los portales carecen de incentivos operativos para mantener SLAs técnicos. La capa de enriquecimiento (contratos, linaje, relaciones SKOS) debe poder vivir en un repositorio Git independiente del portal origen sin permisos de escritura sobre el mismo.

**Decisión:** ODKN adopta OKF v0.3 como soporte nativo en Git, reutiliza sus primitivas de identidad, confianza, procedencia y ciclo de vida, y encapsula sus extensiones de catálogo, contrato, linaje y semántica bajo el espacio de nombres `x-odkn:`.

---

## 2. Arquitectura de Flujo Unidireccional

ODKN opera como un **pipeline unidireccional de enriquecimiento** con Git como fuente de verdad de las capas agregadas:

```mermaid
flowchart LR
    CKAN["Portal CKAN / API Abierta\n(solo lectura)"] -->|"Extract / Infer"| Bundle["Bundle OKF v0.3 + x-odkn\n(Repositorio Git = SoT)"]
    subgraph Bundle
        MD["Conceptos .md\n(core OKF + x-odkn)"]
        Assets["Assets nativos intactos\n(datapackage.json, odcs.yaml,\nopenapi.yaml, openlineage.json)"]
        Idx["index.md raíz\n(okf_version, license, x-odkn)"]
        MD -->|"path:"| Assets
    end
    Bundle -->|"CI periódico (drift)"| Drift["Renueva verified/stale_after\no abre PR de deriva"]
    Bundle -->|"REST upsert idempotente"| OM["OpenMetadata"]
    Bundle -->|"Lectura local-primero"| MCP["Servidor MCP\n(solo lectura)"]
    Bundle -->|"Proyección bajo demanda"| RDF["JSON-LD\n(DCAT v3 + PROV-O + SKOS)"]
```

### Justificación de la unidireccionalidad

- **Sin escritura de vuelta a CKAN:** En la mayoría de implementaciones cívicas, académicas o interinstitucionales, los equipos que curan contratos y mapeos semánticos no tienen credenciales administrativas sobre el portal gubernamental origen.
- **Sin conflictos de estado multi-maestro:** La sincronización bidireccional completa (`CKAN <-> Bundle <-> OpenMetadata`) exige reglas complejas de resolución de conflictos y bloqueos distribuidos. Un flujo unidireccional con repositorio Git como fuente de verdad del enriquecimiento permite auditoría vía Pull Requests, historial en `git blame` y exportación determinista hacia múltiples destinos.
- **Idempotencia en OpenMetadata:** El adaptador de salida aplica actualizaciones REST sobre campos propiedad de ODKN (esquema del contrato, aristas de linaje, enlaces de glosario, propiedades `odkn_*`) preservando descripciones o etiquetas curadas manualmente en OpenMetadata.

---

## 3. Frontera OKF v0.3 Core vs. Envoltorio `x-odkn:`

### Tabla de separación de responsabilidades

| Dimensión | Vive en OKF v0.3 Core (reutilizado) | Vive en `x-odkn:` (extensión ODKN) |
| :--- | :--- | :--- |
| **Identidad y catálogo base** | `type`, `title`, `description`, `resource`, `tags`; y en `index.md` raíz: `okf_version`, `title`, `description`, `license` | `x-odkn.metadata[]` (descriptores externos: `datapackage/2.0`, `dcat/3.0`, `ckan`, publicador externo) y configuración de red en `index.md` (`base_uri`, `prefixes`, `type_map`) |
| **Contratos técnicos** | Campos de `Attested Computation` (§10: `runtime`, `parameters`, `executor`, `attester`) | `x-odkn.contracts[]` (`odcs/*`, `openapi/*`, `asyncapi/*`, `tableschema/*`, `jsonschema/*`, `avro/*`, `parquet/*`, `graphql/*`, `protobuf/*`) |
| **Procedencia y linaje** | `sources[]` (procedencia documental + señales de credibilidad + citas `[^id]`) y enlaces Markdown | `x-odkn.lineage[]` (linaje técnico de datos/pipelines: `openlineage/*`, `prov:wasDerivedFrom`, `prov:wasGeneratedBy`, `prov:used`, `engine`, `job`) |
| **Semántica y taxonomías** | `tags[]` (etiquetas planas) y enlaces Markdown entre conceptos | `x-odkn.relations[]` (relaciones tipadas SKOS locales o federadas) |
| **Confianza y frescura** | `generated`, `verified`, `status`, `superseded_by`, `stale_after` | Reutilizado al 100%; el CI de deriva actualiza `verified` y `stale_after` siguiendo OKF §5.3 y §5.5 |

### Justificación del envoltorio `x-odkn:`

1. **Conformidad estricta con OKF §4.1:** [`SPEC.md`](../../SPEC.md#L168) establece explícitamente que las versiones futuras de OKF no definirán claves que empiecen por `x-` y recomienda nombrar extensiones con prefijo `x-`.
2. **Inmunidad frente a OKF v0.4+ (§12.2):** [`SPEC.md`](../../SPEC.md#L721-L722) pospone explícitamente *"Typed relationships between concepts"* y *"source drift signals"*, y §5.1 excluye el linaje de datos en v0.3. Definir `relations` o `lineage` como claves de primer nivel sin prefijo provocaría colisiones semánticas directas en cuanto OKF v0.4 estandarice esas claves.
3. **Cero ruido en el validador oficial:** [`validate.py`](../../skills/okf-generate/scripts/validate.py#L361-L363) emite un hallazgo `I203` por cada clave desconocida sin prefijo `x-`. Encapsular todas las extensiones bajo una sola clave `x-odkn:` garantiza salida limpia (`0 errors, 0 warnings, 0 info`) al validar cualquier bundle ODKN con las herramientas oficiales de OKF v0.3.

### Distinción semántica para evitar duplicación

- **`resource` vs. `x-odkn.metadata`:** `resource` es la URI única del activo físico o lógico subyacente (p. ej., la URL del dataset en CKAN o el endpoint base). `x-odkn.metadata` apunta a **artefactos descriptivos estructurados** en estándares externos (`datapackage.json`, ficha DCAT JSON-LD) que describen ese activo.
- **`sources` vs. `x-odkn.lineage`:** `sources` registra la **procedencia documental del conocimiento** (de dónde salieron las afirmaciones del texto Markdown, atribuibles por nota al pie `[^id]` según OKF §5.1). `x-odkn.lineage` registra la **procedencia operativa de los datos** (qué job `dbt`/`Airflow`/`Spark` o qué dataset upstream generó o alimenta el activo de datos).

---

## 4. Metadatos de Bundle en `index.md` Raíz

El archivo `index.md` en la raíz del bundle declara la configuración compartida de la red bajo `x-odkn:`:

```yaml
---
okf_version: "0.3"
title: Movilidad Municipal La Paz
description: Catálogo federado ODKN de transporte urbano municipal.
license: CC-BY-4.0
x-odkn:
  base_uri: https://datos.lapaz.bo/okf/
  prefixes:
    lapaz: https://datos.lapaz.bo/okf/
    ine: https://datos.ine.gob.bo/okf/
    global: https://odkn.org/vocab/
    eurovoc: http://eurovoc.europa.eu/
  type_map:
    "Tabla Municipal": data
---
```

*Nota: De acuerdo con OKF §8, los archivos `index.md` en subdirectorios NO llevan bloque frontmatter; únicamente el `index.md` raíz puede declararlo.*

### Gramática de CURIEs y regla de expansión

Para simplificar el enlace entre organizaciones sin perder desreferenciabilidad Web, `ref:` acepta una URI `http://` o `https://` completa o un **CURIE compacto**:

```text
<prefix>:<path_o_concepto>[#<fragmento>]
```

Reglas normativas de resolución:

1. **Esquemas reservados prohibidos en `prefixes`:** Un prefijo NO puede llamarse `http`, `https`, `urn`, `mailto`, `file` ni `data`. Patrón válido: `^[a-z][a-z0-9_-]*$`.
2. **Detección de URI vs. CURIE:** Si el valor de `ref` comienza por `https://` o `http://`, se interpreta literalmente como URI absoluta. En cualquier otro caso `<prefix>:<rest>`, se busca `<prefix>` en `x-odkn.prefixes` del `index.md` raíz. Si no existe, el validador ODKN emite error `ODKN-E004`.
3. **Expansión determinista:** Se construye `base.rstrip("/") + "/" + rest.lstrip("/")`.
   - Ejemplo: `lapaz:datasets/rutas-puma#frecuencia_min` $\rightarrow$ `https://datos.lapaz.bo/okf/datasets/rutas-puma#frecuencia_min`.
   - Ejemplo: `eurovoc:4514` $\rightarrow$ `http://eurovoc.europa.eu/4514`.
4. **Convención de extensión `.md` en CURIEs entre bundles:** Los CURIEs siguen la convención de IDs de concepto de OKF (`scan.py`: ruta relativa al bundle sin `.md`), o rutas explícitas si apuntan a un asset (`.yaml`/`.json`). Si un consumidor HTTP/Web resuelve un ID de concepto sin extensión frente a un repositorio estático, puede probar `<uri>`, `<uri>.md` o `<uri>/index.md`.

### Justificación de URIs HTTPS + `prefixes` frente a `urn:odkn:*`

La propuesta inicial usaba identificadores opacos como `urn:odkn:bo:lapaz:transporte:rutas-puma:v1`. Un URN no es desreferenciable vía DNS/HTTP sin un **servicio de resolución o registro central** que traduzca cada prefijo hacia un servidor físico. Reintroducir ese registro violaría el principio de descentralización sin servidor central. Las URIs HTTPS combinadas con `x-odkn.prefixes` ofrecen ergonomía equivalente al escribir YAML mientras conservan desreferenciabilidad Web nativa y cero infraestructura central.

---

## 5. Esquema Detallado de los Cuatro Bloques (`x-odkn`)

Dentro de un concepto `.md`, `x-odkn:` admite una clave opcional `class` (override manual de categoría de tipo) y cuatro listas opcionales: `metadata`, `contracts`, `lineage` y `relations`. Siguiendo OKF §11.2, los consumidores deben aceptar un único objeto donde se espera una lista y normalizarlo a lista de longitud 1.

Cada entrada dentro de las cuatro listas es un **localizador** que debe incluir `path:`, `ref:`, o **ambos** (`path:` + `ref:`):

- `path` *(string, opcional si existe `ref`)*: ruta local dentro del bundle según las reglas de OKF §6.2 (relativa al archivo `.md` o enraizada con `/` desde la raíz del bundle; prohibido escapar de la raíz del bundle).
- `ref` *(string, opcional si existe `path`)*: URI `http(s)://` o CURIE válido declarado en `x-odkn.prefixes`.
- `sha256` *(string, opcional)*: digest SHA-256 hex (64 caracteres) de la instantánea local o esperada.
- `etag` *(string, opcional)*: ETag HTTP observado en la última sincronización contra `ref`.
- `title` *(string, opcional)*: etiqueta legible para humanos.

### 5.1 `x-odkn.metadata[]` (Empaquetado y Catálogo Externo)

Campos específicos adicionales:
- `standard` *(string, requerido)*: p. ej. `datapackage/2.0`, `dcat/3.0`, `ckan/3.0`, `schema-org`.
- `format` *(string, opcional)*: `json`, `jsonld`, `yaml`, `parquet`, `csv`.
- `publisher` *(objeto `{ name, ref }`, opcional)*.
- `license` *(string SPDX o ruta, opcional)*.
- `source_adapter` *(string, opcional)*: p. ej. `ckan-v3`.

### 5.2 `x-odkn.contracts[]` (Contratos de Datos y Servicios)

Campos específicos adicionales:
- `standard` *(string, requerido)*:
  - Para categoría `data`: `odcs/3.2.0` (o `odcs/*`), `tableschema/*`, `jsonschema/*`, `avro/*`, `parquet/*`.
  - Para categoría `service`: `openapi/3.1.0` (o `openapi/*`), `asyncapi/*`, `graphql/*`, `protobuf/*`.
- `format` *(string, opcional)*: formato físico subyacente (`parquet`, `csv`, `json`, `http`).
- `sla` *(objeto opcional, p. ej. `{ freshness: "P7D" }`)*.

### 5.3 `x-odkn.lineage[]` (Linaje Operativo y Procedencia de Datos)

Campos específicos adicionales (soporta proyección dual OpenLineage / PROV-O):
- `standard` *(string, opcional)*: p. ej. `openlineage/2.0`.
- `relation` *(string, opcional)*: predicado PROV-O recomendado (`prov:wasDerivedFrom`, `prov:wasGeneratedBy`, `prov:used`). Al menos uno de `standard` o `relation` debe estar presente.
- `engine` *(string, opcional)*: motor de ejecución (`dbt`, `airflow`, `spark`, `sql`, `python`).
- `job` *(string, opcional)*: identificador del job o modelo en `engine`.
- `repository` *(string URI, opcional)*: URL al código fuente de la transformación.

### 5.4 `x-odkn.relations[]` (Relaciones Semánticas SKOS)

Campos específicos adicionales:
- `predicate` *(string, requerido)*: estrictamente uno de los 8 predicados estándar W3C SKOS:
  - Intra-esquema: `skos:broader`, `skos:narrower`, `skos:related`.
  - Alineación federada: `skos:exactMatch`, `skos:closeMatch`, `skos:broadMatch`, `skos:narrowMatch`, `skos:relatedMatch`.
- `concept_scheme` *(string URI o CURIE, opcional)*: esquema conceptual (`skos:inScheme`) al que pertenece la relación.

### Justificación de almacenamiento nativo en assets + JSON-LD bajo demanda

Los estándares técnicos complejos (`datapackage.json`, `odcs.yaml`, `openapi.yaml`, `openlineage.json`) evolucionan con sus propias reglas de validación y herramientas (Bitol ODCS CLI, OpenAPI linters, Frictionless). Guardarlos intactos como assets hermanos (§3.2.3) dentro del bundle permite:
1. Usar validadores nativos sin pérdida de propiedades.
2. Evitar inflar el frontmatter YAML del concepto `.md` (manteniendo legibilidad para humanos y ventana de contexto limpia para LLMs).
3. Eliminar la dependencia obligatoria de una pila RDF para leer o editar un bundle; la proyección RDF/JSON-LD (DCAT v3 + PROV-O + SKOS) se genera de manera determinista bajo demanda a partir del frontmatter expandido y las rutas locales.

---

## 6. Resolución Dual `path:` + `ref:` (Local-Primero) y Seguridad

Cuando una entrada declara **simultáneamente** `path:` y `ref:`, la precedencia depende del **plano operativo** y del **`status`** del concepto (OKF §5.4):

| Plano Operativo | `status: stable` / `draft` / desconocido | `status: deprecated` |
| :--- | :--- | :--- |
| **Lectura / Consumo (`validate`, `mcp`, `jsonld`, `openmetadata export`)** | **1.° `path:` (local-primero)**. Si no existe `path:`, devuelve metadatos + URI `ref:` sin descarga implícita. *(Solo bajo flag explícito opt-in `--allow-remote-fetch` consulta `ref:` y marca el resultado como `unverified-remote`).* | **Solo `path:` (local autoritativo)**. Ignora `ref:` para preservar la instantánea histórica del concepto retirado; si falta `path:`, emite warning `ODKN-W005`. |
| **Sincronización / Deriva (`check-drift`, CI)** | **1.° `ref:` (remoto-primero)** para comparar el estado vivo externo contra la copia local `path:` (y `sha256`/`etag`). Si falla la red, cae a `path:` con warning al operador y sin renovar `stale_after`. | **Omitido (local bloqueado)**. No consulta `ref:` remoto en conceptos deprecados; solo verifica integridad local de `path:` y `superseded_by`. |

### Notas por ciclo de vida (OKF §5.4)

- **`stable`:** Listo para consumo; su copia `path:` representa el estado validado en Git.
- **`draft` y estados desconocidos:** En OKF §5.4 no son conocimiento vigente (*not current*). En el plano de lectura siguen siendo **local-primero** pero conservan su estado `draft`/no vigente en la respuesta MCP/exportación para que ningún agente los tome como producción aprobada.
- **`deprecated`:** Representa conocimiento histórico congelado. Si el recurso remoto cambia o desaparece tras la deprecación, el bundle debe preservar intacta la fotografía local `path:` que existía cuando el recurso estaba activo.

### Justificación de seguridad, confianza y latencia

1. **Mitigación de SSRF y agotamiento de recursos:** Si un servidor MCP o validador descargara automáticamente cualquier `ref:` HTTPS arbitraria leída de un archivo `.md`, un contribuidor malicioso o un paquete comprometido podría forzar peticiones hacia redes internas o endpoints de metadatos cloud (`169.254.169.254`), cadenas de redirección o respuestas de cientos de megabytes. Con lectura **local-primero**, el plano de consumo nunca realiza tráfico de red implícito. En el plano CI (`check-drift`) o en fetch opt-in, las peticiones remotas deben exigir:
   - Esquema estricto `https://` (rechazar `http://` salvo excepción explícita de desarrollo, y siempre rechazar `file://`, `ftp://`, `gopher://`).
   - Resolución DNS previa con bloqueo de rangos privados, loopback, link-local y reservados (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `::1`, `fc00::/7`, `fe80::/10`), validada también tras cada redirección.
   - Límite máximo de redirecciones (p. ej. 3), timeout corto de conexión/lectura y tope de tamaño de respuesta (p. ej. 5–10 MiB para contratos/muestras).
2. **Prevención de inyección indirecta de prompts en MCP:** En un flujo local-primero, un servidor MCP solo entrega al modelo de IA contratos y descripciones que pasaron por un commit/PR en Git. Si el MCP trajera texto remoto en vivo desde `ref:`, un atacante que modifique un servidor externo podría inyectar instrucciones ocultas en el campo `description` de un `openapi.yaml` remoto.
3. **Preservación de OKF §5.3 (`human-reviewed`):** En OKF v0.3, una verificación humana (`verified: [{ by: "human:...", at: "..." }]`) certifica el contenido almacenado en el bundle en `generated.at`. Servir bytes remotos mutables bajo un concepto etiquetado `human-reviewed` falsificaría esa garantía.
4. **Latencia determinista y operación offline:** Los portales municipales sufren intermitencias y latencias altas. Leer únicamente archivos del bundle local mantiene las consultas MCP y la validación por debajo de milisegundos y permite trabajar 100% offline.

---

## 7. Matriz de Elegibilidad y Reglas de Cambio/Deriva por `type`

ODKN clasifica el campo `type` de cada concepto (comparación *case-insensitive*) en cinco categorías funcionales. Esta clasificación es extensible mediante `x-odkn.type_map` en `index.md` raíz o `x-odkn.class` en el propio concepto.

| Categoría | Valores por defecto (case-insensitive) | `relations` | `metadata` | `contracts` (estándares permitidos) | `lineage` | Estrategia de deriva en CI (`check-drift`) |
| :--- | :--- | :---: | :---: | :--- | :---: | :--- |
| **`generic`** | `Concept`, `Reference`, `Policy`, `Glossary Term`, `Taxonomy`, `Playbook`, *(y cualquier `type` no mapeado)* | Sí | Sí | **No** *(warning `ODKN-W001`)* | **No** *(warning `ODKN-W002`)* | **`links_only`**: verifica existencia local de `path:` y validez sintáctica de `ref:`; no valida esquemas remotos. |
| **`data`** | `Dataset`, `Data`, `Table`, `BigQuery Table`, `BigQuery Dataset`, `Data Product`, `Distribution`, `File` | Sí | Sí | **Sí** (`odcs/*`, `tableschema/*`, `jsonschema/*`, `avro/*`, `parquet/*`) | Sí | **`tabular_contract`**: primero `HEAD` (`ETag`/`Last-Modified`) contra `ref:`/`resource`; si cambió o no hay caché, descarga muestra acotada (primeras filas/cabecera CSV o metadatos Parquet) y compara columnas/tipos contra `odcs.yaml` o `datapackage.json`. |
| **`service`** | `Service`, `API`, `API Endpoint`, `Stream`, `Topic` | Sí | Sí | **Sí** (`openapi/*`, `asyncapi/*`, `graphql/*`, `protobuf/*`) | Sí | **`service_contract`**: únicamente `GET`/`HEAD` seguro sobre la URL de la especificación (`ref:` de OpenAPI/AsyncAPI) comparando hash/endpoints/esquemas contra el `path:` local; **prohibido invocar endpoints mutantes o con efectos secundarios**. |
| **`metric`** | `Metric`, `Indicator` | Sí | Sí | **No** *(warning `ODKN-W001`; enlazar a `Attested Computation` por OKF §10.4)* | Sí | **`lineage_only`**: verifica frescura y existencia de conceptos upstream referenciados en `lineage` y enlaces a cómputos atestados. |
| **`computation`** | `Attested Computation`, `Pipeline`, `Transformation`, `Job` | Sí | Sí | **No** *(warning `ODKN-W001`; usa campos nativos OKF §10)* | Sí | **`attested`**: delega la verificación de ejecución al contrato OKF §10 (`runtime`, `executor`, `attester`) y valida las referencias `lineage` (`openlineage/*`). |

### Códigos de validación ODKN

- **Errores estructurales del perfil (`odkn validate` falla):**
  - `ODKN-E001`: el bloque (`metadata`, `contracts`, `lineage`, `relations`) no es lista ni mapping unitario normalizable.
  - `ODKN-E002`: una entrada no define `path` ni `ref` (al menos uno es obligatorio).
  - `ODKN-E003`: `path:` no existe dentro del bundle o intenta escapar fuera de la raíz (OKF §6.2).
  - `ODKN-E004`: `ref:` no es una URI `http(s)://` válida ni usa un prefijo declarado en `index.md` `x-odkn.prefixes`.
- **Warnings de perfil y tipo (nunca rompen conformidad OKF v0.3):**
  - `ODKN-W001`: `contracts` presente en categoría `generic`, `metric` o `computation`.
  - `ODKN-W002`: `lineage` presente en categoría `generic`.
  - `ODKN-W003`: `standard` de `contracts` incompatible con la categoría del concepto (p. ej. `openapi/*` en `Dataset`, o `odcs/*` en `API Endpoint`).
  - `ODKN-W004`: `predicate` en `relations` fuera de los 8 predicados SKOS permitidos.
  - `ODKN-W005`: concepto `status: deprecated` con entrada `ref:` sin instantánea local `path:` preservada.

### Justificaciones de diseño de reglas por `type` y CI

1. **Por qué las reglas por `type` emiten *warnings* y no *errors*:** [`SPEC.md`](../../SPEC.md#L685-L691) (§11.2) prohíbe a los consumidores rechazar un concepto por valores `type` desconocidos o extensiones. Tratar las violaciones de elegibilidad como warnings preserva la interoperabilidad con OKF v0.3 mientras guía a los autores en CI (`--strict`).
2. **Por qué el mapa es extensible (`type_map` / `x-odkn.class`):** OKF §4.1 fomenta tipos propios de cada dominio o idioma (p. ej., `Tabla Municipal`, `Mapa GeoJSON`). Sin extensibilidad, todo tipo no inglés caería en `generic` y dispararía falsos warnings sobre `contracts`.
3. **Por qué el CI actualiza in-place el slot `process:odkn-ci` en `verified[]`:** Si un cron diario o semanal hiciera `append` de un nuevo objeto a `verified[]` cada vez que el recurso pasa la validación, cada archivo `.md` crecería decenas o cientos de líneas al año generando ruido constante en `git diff`. Actualizar in-place el campo `at` de la única entrada `by: "process:odkn-ci"` (y renovar `stale_after` solo cuando resta menos de una ventana configurable de vigencia, sin tocar jamás eventos `human:*` ni `generated.at`) mantiene el historial limpio en Git mientras preserva intacto el cálculo de trust tier de OKF §5.3.
4. **Por qué muestreo acotado en `tabular_contract` y solo `GET`/`HEAD` en `service_contract`:** Los portales abiertos publican CSVs mal codificados (Latin-1, separador `;`), archivos comprimidos o archivos de cientos de MB. Un verificador ligero debe usar `HEAD` (`ETag`/`Last-Modified`) y lectura parcial acotada por bytes/filas antes de declarar deriva de esquema.

---

## 8. Madurez Ortogonal Derivada

ODKN **no usa** un campo manual `maturityLevel: L0..L3` ni exige que la madurez sea lineal. Un dataset primario abierto (por ejemplo, un censo municipal publicado directamente por la entidad recolectora) puede tener un contrato ODCS estricto y alineación SKOS sin tener ningún pipeline ETL upstream que lo origine.

Un consumidor o validador **deriva automáticamente** un vector booleano de capacidades ortogonales a partir de los bloques válidos presentes:

| Capacidad | Condición de activación automática |
| :--- | :--- |
| **`discovery`** | El concepto define `resource` válido en OKF core **o** al menos una entrada válida en `x-odkn.metadata` (`dcat/*`, `datapackage/*`, `ckan/*`). |
| **`contract`** | Categoría `data`/`service` con al menos una entrada válida en `x-odkn.contracts`, **o** categoría `computation` con `runtime` y `attester` válidos según OKF §10.2. |
| **`lineage`** | Al menos una entrada válida en `x-odkn.lineage`, **o** `sources[]` trazables en OKF core cuando el concepto es `metric` o deriva de otro concepto del bundle (OKF §5.1). |
| **`semantics`** | Al menos una entrada válida en `x-odkn.relations` con predicado SKOS reconocido. |

### Justificación frente a niveles L0–L3 declarados manualmente

1. En OKF v0.3, el *trust tier* se deriva de señales (`generated` + `verified`) para impedir etiquetas obsoletas ([`SPEC.md`](../../SPEC.md#L323-L335)). Aplicar el mismo principio a las capacidades evita que un archivo declare `L3` cuando alguien borró o rompió su contrato.
2. El modelo ortogonal permite filtrar y puntuar por capacidad real (p. ej., "datasets con `contract && semantics`") sin bloquear la adopción de contratos o vocabularios por falta de telemetría OpenLineage.

---

## 9. Arquitectura de Implementación de Referencia en Go (`usecases/odkn/go/`)

La implementación de dominio, CLI, adaptadores y servidor MCP se aísla en un módulo Go independiente bajo `usecases/odkn/go/` (`go.mod` propio), manteniendo limpio el repositorio Python principal (`pyproject.toml`, `src/reference_agent/`, `skills/`).

### Layout hexagonal propuesto

```text
usecases/odkn/go/
├── go.mod
├── cmd/odkn/main.go             # CLI unificado (validate, extract, export, check-drift, mcp serve)
└── pkg/
    ├── okf/                     # Parser/patcher YAML 1.2 sobre AST yaml.Node + reglas SPEC.md
    ├── odkn/                    # Modelos metadata/contracts/lineage/relations, TypePolicy, capacidades
    ├── resolver/                # Resolución path: (OKF §6.2), expansión CURIE, guardias SSRF
    ├── exporters/jsonld/        # Proyección DCAT v3 + PROV-O + SKOS bajo demanda
    ├── adapters/
    │   ├── ckan/                # Extractor CKAN v3 -> bundle OKF + datapackage.json + odcs.yaml
    │   └── openmetadata/        # Cliente REST upsert idempotente (respeta ediciones manuales)
    ├── drift/                   # Motor check-drift por categoría + patch AST de verified/stale_after
    └── mcp/                     # Servidor MCP stdio JSON-RPC 2.0 de solo lectura
```

### Requisito crítico de paridad YAML 1.2 (`yaml.Node`)

[`validate.py`](../../skills/okf-generate/scripts/validate.py#L76-L97) y [`document.py`](../../src/reference_agent/bundle/document.py#L48-L100) aplican reglas estrictas que una deserialización estándar en Go (`yaml.Unmarshal` a `struct`) rompería:
- **Rechazo de claves duplicadas** (`E007` en `validate.py`, obligatorio por OKF §4).
- **Preservación de timestamps como texto crudo** (para distinguir `"2026-11-30"` de `"2026-11-30T00:00:00Z"` en `W122`).
- **Preservación de claves desconocidas, orden de claves, estilo y comentarios** al reescribir `verified` o `stale_after` en CI (OKF §4 y §4.1).

Por ello, `pkg/okf` debe operar directamente sobre el árbol **`yaml.Node`** (`gopkg.in/yaml.v3`) para validar y parchear quirúrgicamente solo los nodos modificados, acompañado de una suite de pruebas de paridad contra el comportamiento de [`validate.py`](../../skills/okf-generate/scripts/validate.py).

### Hoja de ruta incremental en 4 hitos verticales

| Hito | Entregables verificables | Criterio de cierre |
| :--- | :--- | :--- |
| **M1 — Núcleo OKF/ODKN + Validador** | `pkg/okf` (`yaml.Node`), `pkg/odkn`, `pkg/resolver`, `odkn validate` | Paridad 100% con `validate.py` + validación de `lapaz_movilidad` con 0 errores. |
| **M2 — Consumo Local Seguro** | `pkg/mcp` (`stdio` solo lectura) + `pkg/exporters/jsonld` | Consultas MCP <10 ms offline, trazado SKOS/PROV y salida JSON-LD válida. |
| **M3 — Ingesta y Deriva CI** | `pkg/adapters/ckan` + `pkg/drift` + workflow GitHub Actions | Extracción CKAN reproducible y renovación/PR idempotente sin mutar `generated.at`. |
| **M4 — Catálogo Empresarial** | `pkg/adapters/openmetadata` | Upsert idempotente probado contra fixtures HTTP reales preservando campos manuales. |

---

## 10. Registro Consolidado de Decisiones (Contrafactuales Resueltos)

| ID | Decisión | Alternativa descartada | Contrafactual / Riesgo mitigado | Justificación |
| :--- | :--- | :--- | :--- | :--- |
| **D1** | Perfil/use-case bajo `usecases/odkn/` sobre OKF v0.3 | Formato YAML monolítico propio o fork de `SPEC.md` | Colisión con el estándar OKF v0.3 existente y duplicación de herramientas | Reutiliza `type`, `sources`, `verified`, `stale_after` y `validate.py`/`scan.py` sin romper bundles actuales. |
| **D2** | Flujo unidireccional (`CKAN -> Git -> OpenMetadata + MCP`) | Sincronización bidireccional completa `CKAN <-> OM` | Pérdida de campos en round-trip y falta de permisos de escritura en portales públicos | Git actúa como única fuente de verdad del enriquecimiento; evita conflictos multi-maestro. |
| **D3** | Envoltorio único `x-odkn:` en frontmatter e `index.md` | Claves top-level sin prefijo (`relations`, `lineage`, `prefixes`) | Emisión constante de `I203` en `validate.py` y colisión futura con OKF v0.4 (§12.2) | Respeta la garantía `x-` de OKF §4.1 y mantiene 0 hallazgos en `validate.py --strict`. |
| **D4** | Local-primero en lectura (`path:`) y remoto-primero en CI (`ref:`); `deprecated` bloqueado en `path:` | Remoto-primero en lecturas activas (MCP/validador) | SSRF, inyección indirecta de prompts en MCP, latencia de portales e inversión de trust tier `human-reviewed` | Garantiza lecturas deterministas, offline y auditadas por Git; aísla el riesgo de red en CI con guardias SSRF. |
| **D5** | URIs `https://` + `x-odkn.prefixes` (CURIEs) | `urn:odkn:*` | URNs opacos no desreferenciables sin registro central | Mantiene identidad federada Web-native sin servidor central obligatorio. |
| **D6** | Assets nativos intactos + JSON-LD bajo demanda | Embeber esquemas ODCS/OpenAPI o exigir archivos `.ttl`/`.jsonld` por concepto | Bloat del frontmatter o barrera de adopción por pila RDF obligatoria | Permite usar linters nativos (ODCS, OpenAPI, Frictionless) y exportar grafos solo cuando se necesiten. |
| **D7** | Elegibilidad por `type` con warnings + `type_map` extensible | Errores duros o lista cerrada en inglés | Rechazo de tipos de dominio/localizados (viola OKF §4.1 y §11.2) | Mantiene compatibilidad universal mientras orienta el modelado correcto. |
| **D8** | Madurez ortogonal derivada (`discovery`, `contract`, `lineage`, `semantics`) | Niveles manuales lineales `L0..L3` | Etiquetas obsoletas y bloqueo de datasets primarios sin ETL upstream | Refleja el estado verificable real de cada pilar por separado. |
| **D9** | Módulo Go aislado en `usecases/odkn/go/` con AST `yaml.Node` | Go en raíz del repo o `yaml.Unmarshal` a structs | Contaminación de toolchain Python/Go y destrucción de claves/timestamps OKF | Preserva higiene del repo y paridad estricta con OKF §4 y `validate.py`. |

---

## 11. Referencias

1. **OKF v0.3 Specification:** [`SPEC.md`](../../SPEC.md)
2. **W3C DCAT v3 (2024):** <https://www.w3.org/TR/vocab-dcat-3/>
3. **Frictionless Data Package v2 (2024):** <https://datapackage.org/>
4. **Bitol / LF AI & Data — ODCS v3.2.0:** <https://bitol.io/odcs/>
5. **OpenAPI Specification v3.1.0:** <https://spec.openapis.org/oas/v3.1.0.html>
6. **W3C PROV-O (2013):** <https://www.w3.org/TR/prov-o/>
7. **LF AI & Data — OpenLineage:** <https://lfaidata.foundation/projects/openlineage/>
8. **W3C SKOS (2009):** <https://www.w3.org/2004/02/skos/>
