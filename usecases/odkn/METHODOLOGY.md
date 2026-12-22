---
type: Reference
title: "Metodología Operativa OKF/ODKN de Paquetes de Datos Autoexplicativos (v1)"
description: "Guía operativa no normativa para publicar, curar y consumir paquetes de datos longitudinales autoexplicativos sobre OKF v0.3 y ODKN v0.4 sin añadir esquemas core ni código CLI nuevo."
tags:
  - odkn
  - okf
  - methodology
  - crosswalk
  - longitudinal
  - "TLP:CLEAR"
---

# Metodología Operativa OKF/ODKN de Paquetes de Datos Autoexplicativos (v1)

Esta guía define un perfil operativo no normativo sobre **Open Knowledge Format (OKF v0.3)** ([`SPEC.md`](../../SPEC.md)) y **Open Data Knowledge Network (ODKN v0.4)** ([`README.md`](./README.md)) para construir repositorios y releases de datos públicos, administrativos y estadísticos que se expliquen a sí mismos a lo largo del tiempo.

Principios rectores de v1:
1. **Conocimiento multi-formato, autodescriptivo e interconectado:** ODKN existe para compartir conocimiento—no solo archivos tabulares. Los contratos y descriptores de Plano 0 pueden referenciar tablas (`tableschema/*`, `odcs/*`, `parquet/*`), APIs/eventos (`openapi/*`, `asyncapi/*`, `graphql/*`, `protobuf/*`), datos semiestructurados (`jsonschema/*`, `avro/*`), capas geoespaciales, documentos no estructurados (PDFs), medios o URLs oficiales. Cada paquete (preferentemente bajo `knowledge/` en su repositorio independiente, aunque `odkn/` también es válido) debe ser **autodescriptivo** sin contexto externo y **relacionable** entre bundles hermanos vía CURIEs, `x-odkn.relations[]`, `x-odkn.lineage[]` y `Crosswalk`s independientes.
2. **Contract-First DRY:** Los esquemas físicos (nombres de columnas, tipos primitivos, restricciones, interfaces API) viven únicamente en contratos legibles por máquina (`datapackage.yaml`, Frictionless Table Schema, ODCS `odcs.yaml`, OpenAPI, JSON Schema). Markdown se reserva para semántica, justificación, citas a fuentes primarias, categorías y puentes longitudinales.
3. **Separación de ejes de confianza (`ADR D10` / `ADR D14`):** `trust_tier` (`verified[]` en frontmatter `.md`) y `crypto_tier` (`odkn sign` en `.odkn/attestations/*.sig.json`) son estrictamente ortogonales. Las validaciones mecánicas de CI nunca mutan `verified[]` ni archivos `.md` firmados.
4. **Empaquetado offline determinístico:** `odkn pack` se mantiene 100% offline. Las dependencias externas ODKN se distribuyen como bundles hermanos fijados con `SHA256SUMS`, o mediante punteros duales (`path:` + `ref:` + `sha256:`) congelados antes de firmar.

---

## 1. Modelo Mental en Cuatro Planos (Alineado con `GLOSSARY.md` y `ADR D15`)

Para evitar colisiones con las Capas normativas de ODKN en [`GLOSSARY.md`](./GLOSSARY.md) (donde Capa 1 = `.md`, Capa 2 = `.odkn/access/`, Capa 3 = `.odkn/policy/`), esta metodología organiza los artefactos en cuatro **Planos**:

```text
+-----------------------------------------------------------------------------+
| Plano 3: Empaquetado de Releases Offline (v1)                               |
|   odkn pack -> .tar.gz determinístico + snapshot.sig.json                   |
|   Repos ODKN externos: bundles hermanos .tar.gz + SHA256SUMS                |
|   Activos externos puntuales: puntero dual (path + ref + sha256) pre-firma  |
|   IRIs no-ODKN (Wikidata, GeoNames): solo ref (nunca descargados)           |
+-----------------------------------------------------------------------------+
                                      ^
+-----------------------------------------------------------------------------+
| Plano 2: Sidecars ODKN v0.4 (.odkn/)                                        |
|   Capa 2: .odkn/access/       (tabular-descriptor, data-service, caps)      |
|   Capa 3: .odkn/policy/       (hints ODRL 2.2 / guardrails TLP no autorit.) |
|   Estado: .odkn/drift/        (observed_profile, checks[] -> rule_ref)      |
|   Cripto: .odkn/attestations/ (sobres DSSE Ed25519 .sig.json, crypto_tier)  |
+-----------------------------------------------------------------------------+
                                      ^
+-----------------------------------------------------------------------------+
| Plano 1: Grafo Semántico OKF v0.3 (ODKN Capa 1: *.md)                       |
|   Dataset | Classification | Crosswalk | Variable | Attested Computation    |
|   Rule  (mapeados vía x-odkn.type_map mínimo: {Classification, Crosswalk})  |
|   (Significado, contexto, redacción/universo, relaciones SKOS/DCAT, citas)  |
+-----------------------------------------------------------------------------+
                                      ^ enlaza campos/recursos vía resource:
+-----------------------------------------------------------------------------+
| Plano 0: Contratos Legibles por Máquina y Recursos Multi-Formato            |
|   datapackage.yaml / *.schema.json / odcs.yaml / openapi / jsonschema       |
|   CSV / Parquet (incl. Classification y Crosswalk), APIs, PDFs, GeoJSON,    |
|   medios o URLs oficiales con media_type y sha256                           |
+-----------------------------------------------------------------------------+
```

---

## 2. Estructura de Directorios y `x-odkn.type_map` Mínimo

En `validator.py` (`DEFAULT_TYPE_CATEGORY`), `Dataset` ya se clasifica como `data`, `Attested Computation` como `computation`, y los tipos no mapeados (`Variable`, `Rule`) como `generic`. Solo `Classification` y `Crosswalk` requieren declaración en `x-odkn.type_map` para evitar `ODKN-W001` y `ODKN-W002`.

Frontmatter canónico para el `index.md` raíz:

```yaml
---
okf_version: "0.3"
title: "Presupuesto Público Longitudinal"
description: "Catálogo autoexplicativo de ejecución presupuestaria con clasificador y crosswalk temporal."
license: "CC-BY-4.0"
x-odkn:
  base_uri: https://example.org/presupuesto/
  tlp_ceiling: TLP:CLEAR
  prefixes:
    dct: http://purl.org/dc/terms/
    dcat: http://www.w3.org/ns/dcat#
    skos: http://www.w3.org/2004/02/skos/core#
  type_map:
    Classification: data
    Crosswalk: data
---
```

| Directorio | `type` OKF | Categoría `x-odkn` | Responsabilidad |
| :--- | :--- | :--- | :--- |
| `datasets/` | `Dataset` | `data` (incorporado) | Narrativa del dataset, `x-odkn.coverage`, `metadata[]`, `contracts[]`, `distributions[]`, `lineage[]`, `in_series`. |
| `classifications/` | `Classification` | `data` (`type_map`) | Listas de códigos controladas (DPA, CAEB, clasificador presupuestario) respaldadas por CSV/Parquet + Table Schema. |
| `crosswalks/` | `Crosswalk` | `data` (`type_map`) | Tablas independientes de correspondencia longitudinal (`1:1`, `1:N`, `N:1`, `M:N`, `1:0`, `0:1`) respaldadas por CSV/Parquet + Table Schema. |
| `variables/` | `Variable` | `generic` (por defecto) | Definición semántica de una columna clave o pregunta de encuesta (contexto, redacción/universo opcional, `dct:conformsTo`, puentes SKOS). |
| `computations/` | `Attested Computation` | `computation` (incorporado) | Lógica sancionada de extracción, armonización o validación conforme a OKF §10 (`runtime`, `parameters`, `# Computation`). |
| `rules/` | `Rule` | `generic` (por defecto) | Reglas normativas o metodológicas referenciadas desde `Crosswalk.rule_ref` y `.odkn/drift/` `observed_profile.checks[].rule_ref`. |

Todo bundle ODKN DEBE incluir un archivo raíz `.gitattributes` forzando finales de línea LF (`* text=auto eol=lf`). Los `index.md` de subdirectorios NO llevan frontmatter YAML (OKF `E004`).

---

## 3. Enlace Contract-First DRY para Conceptos `Variable`

1. **Cero duplicación de tipos físicos:** Nunca copiar tablas de tipos (`string`, `integer`, `date`) o restricciones regex desde `datapackage.yaml` o `odcs.yaml` hacia Markdown.
2. **Cobertura selectiva y presupuesto de archivo:** Crear conceptos `Variable` únicamente para columnas con semántica de dominio, catálogos controlados o sensibilidad longitudinal. Como `open_bundle()` (`packager.py`) impone un techo de **50 MiB y 2,000 archivos** (y cada concepto firmado ocupa 2 archivos: `.md` + `.sig.json`), los datasets anchos con cientos de columnas DEBEN documentar variables selectivamente o dividirse en bundles hermanos.
3. **Puntero determinístico a columna mediante `resource:`:** Cada `Variable` vive preferentemente dentro del propio dataset (`nodes/<dataset>/variables/<campo>.md`) y apunta al campo exacto del contrato de Plano 0 usando el campo nativo `resource:` de OKF con fragmento:
   * Frictionless Data Package: `resource: /nodes/<dataset>/datapackage.yaml#<resource_name>/<field_name>`
   * ODCS / OpenAPI: `resource: /nodes/<dataset>/odcs.yaml#/schema/<table_name>/properties/<column_name>`
4. **Fidelidad y relaciones semánticas por dataset (sin warnings):**
   * Citar el contrato (`/nodes/<dataset>/datapackage.yaml`) y el documento normativo/cuestionario en `sources[]` (siempre con `/` inicial para rutas entre directorios en OKF v0.3) y notas al pie `[^id]`.
   * Enlazar cada variable local hacia el nivel exacto de su `Classification` compartida (un `.md` por nivel jerárquico, p. ej. `/classifications/ine_dpa/departamentos.md`, `provincias.md`, `municipios.md`) usando predicados según la fidelidad real de la columna:
     * **Código oficial limpio:** `dct:conformsTo` + `skos:exactMatch` (habilita cruces en modo `strict`).
     * **Texto categórico sin código oficial:** `skos:closeMatch` + nota de normalización (bloqueado en `strict` salvo `Crosswalk` verificado).
     * **Código oficial sucio o histórico:** `skos:closeMatch` + referencia a un `Crosswalk` correctivo local y una `Rule` que documente el error.
   * Para preguntas de encuestas (alineación **DDI-Lifecycle**), incluir tres subsecciones opcionales dentro de `type: Variable`: `## Question Wording` (cita literal + `[^id]`), `## Universe / Filter` (población objetivo) y `## Rationale / Caveats`.

---

## 4. Contratos Tabulares para `Classification` y `Crosswalk` (Alineados con W3C XKOS)

Las listas de códigos y tablas de correspondencia DEBEN almacenarse en activos CSV o Parquet — nunca incrustados en YAML ni Markdown. Se soportan dos formas válidas de declarar el contrato tabular sin fricción:
* **Contrato único embebido (recomendado para Frictionless):** `datapackage.yaml` con `resources[].schema.fields[]` embebido en `x-odkn.contracts[]` con `standard: tableschema/datapackage` (cero warnings `ODKN-W003`).
* **Esquema separado (opcional cuando varios paquetes reutilizan el mismo esquema):** `datapackage.yaml` en `x-odkn.metadata[]` (`standard: datapackage/2.0`) y `*.schema.json` en `x-odkn.contracts[]` (`standard: tableschema/2.0` o `odcs/3.2`).
* En ambos casos, `x-odkn.distributions[]` apunta al archivo `.csv` o `.parquet` con su `sha256` calculado.

### Esquema mínimo de `Classification` (`*.schema.json`)
* `code` (`string`, obligatorio): código canónico (ej. `25210`).
* `label` (`string`, obligatorio): denominación oficial.
* `parent_code` (`string`, opcional): código padre jerárquico.
* `valid_from`, `valid_to` (`date` `YYYY-MM-DD`, intervalo semiabierto `[valid_from, valid_to)`, `valid_to` nulo si está vigente).
* `notes` (`string`, opcional): alcance o resolución normativa.

### Esquema mínimo de `Crosswalk` (`*.schema.json`, alineado con XKOS `ConceptAssociation`)
* **Dirección explícita:** El concepto `Crosswalk` DEBE enlazar sus clasificaciones origen y destino mediante `x-odkn.lineage[]` (`relation: prov:used`, con `/` inicial en `path:`) y documentar la dirección (`source -> target`).
* **Columnas obligatorias:**
  * `source_code` (`string`, nulo solo cuando `cardinality == "0:1"`).
  * `target_code` (`string`, nulo solo cuando `cardinality == "1:0"`).
  * `valid_from`, `valid_to` (`date` `YYYY-MM-DD`, intervalo semiabierto `[valid_from, valid_to)`, sin solapamientos para un mismo `source_code`).
  * `cardinality` (`string` enum, obligatorio): `1:1`, `1:N`, `N:1`, `M:N`, `1:0` (código retirado/extinto), `0:1` (código nuevo).
  * `weight` (`number` en `(0, 1]`, opcional): factor explícito de asignación para divisiones `1:N` o `M:N`. Cuando existe, para cada `(source_code, valid_from)` DEBE cumplirse `ABS(SUM(weight) - 1.0) <= 1e-6`.
  * `rule_ref` (`string`, opcional): ruta relativa a la raíz del bundle hacia un concepto `type: Rule` (`/rules/<id>.md`, con `/` inicial, sin `..`, sin esquemas URL y libre de Unicode invisible IPI).

Mantener los `Crosswalk` como conceptos independientes evita editar archivos `Dataset` o `Variable` ya verificados en gestiones anteriores, impidiendo invalidaciones en cascada de `verified[]` (OKF §5.3).

---

## 5. Política de Cruces Longitudinales (`strict` vs. `exploratory`)

En v1, la seguridad longitudinal se aplica en dos capas:
1. **Validación determinística en v1:** Restricciones de dominio (`cardinality` enum, cotas de `weight`) en el Table Schema de Plano 0 y consultas sancionadas **OKF §10 `Attested Computation`** (que validan ventanas `[valid_from, valid_to)`, rechazan `weight IS NULL` en `1:N`/`M:N` y verifican `ABS(SUM(weight) - 1.0) <= 1e-6`).
2. **Disciplina de consumo en `skills/odkn-consume/SKILL.md`:** Para consultas ad-hoc.

En la tabla siguiente, **Verificado** significa `trust_tier == "human-reviewed"` Y `crypto_tier in {"human-signed", "institution-signed"}` Y `crypto_verified == true` (en perfiles `production`/`regulated`; en `discovery`, los conceptos no firmados se reportan explícitamente como no verificados).

| Mecanismo de puente | Modo `strict` (Por defecto) | Modo `exploratory` (Opt-in explícito) |
| :--- | :--- | :--- |
| `skos:exactMatch` verificado | **Permitido** (equivalencia transitiva). | **Permitido**. |
| `Crosswalk` verificado (`1:1` o `N:1` dentro de `[valid_from, valid_to)`) | **Permitido** (remapeo / agregación determinística). | **Permitido**. |
| `Crosswalk` verificado (`1:N` o `M:N` con `weight` sumando `1.0 ± 1e-6`) **solo en medidas aditivas/extensivas** | **Permitido** (asignación ponderada según `rule_ref`). | **Permitido**. |
| `Crosswalk` (`1:N` / `M:N`) **en medidas no aditivas** (tasas, medianas, porcentajes, categorías) o **sin `weight`** | **Bloqueado** (detener y mostrar `rule_ref` y códigos afectados). | **Permitido con aviso** (Comparability & Taint Notice obligatorio). |
| `Crosswalk` (`1:0` retirado o `0:1` nuevo) | **Manejo explícito** (preservar en cubo `unmapped`/`NULL`; nunca descartar en `INNER JOIN` silencioso). | **Permitido con aviso**. |
| `skos:closeMatch`, `skos:relatedMatch`, enlace Markdown sin tipo (equivale a `relatedMatch`), o `Crosswalk`/enlace no verificado | **Bloqueado** (detener y mostrar advertencia del concepto `Variable`). | **Permitido con aviso** + bloque `curation_task_payload` copiable. |

En modo `exploratory`, el consumidor (estrictamente de solo lectura) DEBE incluir un **Comparability & Taint Notice** visible y un bloque `curation_task_payload` (`source_concept`, `target_concept`, `predicate`, `period_pair`, `suggested_action: "author_crosswalk"`), sin mutar archivos del bundle.

---

## 6. Ciclo de Curación Asistido por Agentes y Firma Escalonada

| Rol de flujo | Rol DDD en `GLOSSARY.md` | Identificador de actor | Responsabilidades y límites |
| :--- | :--- | :--- | :--- |
| **Agente Autor** | `curator` sin privilegios (autor de PR) | `<tool>/<model>` en `generated.by` (OKF §7) | Lee contratos de Plano 0 y PDFs primarios indexados por sección; redacta borradores con `sources[]`, `[^id]` y `status: draft`. Ejecuta enlace entre datasets incrementalmente sobre `git diff` (o cambio de versión en bundle hermano) usando bloqueo determinístico (`in_series`, `dct:conformsTo`, solapamiento léxico) acotado a `K <= 10` candidatos. Nunca escribe `verified[]`. |
| **CI Determinístico** | `observer` (verificador automatizado) | Job de CI / entrada en `log.md` (nunca muta `verified[]`) | Ejecuta `skills/okf-generate/scripts/validate.py --strict`, `odkn validate --json` (exigiendo salida `[]`), validación Table Schema, presencia de `sha256` en `distributions[]` vendoreados y `scan_ipi()` sobre `rule_ref`. Reporta en checks de PR o `.odkn/drift/`. |
| **Revisor / Firmante Humano** | `concept_signer` / `bundle_maintainer` (`NodeTrustConfig`) | `human:<id>` en `verified[]` + llave Ed25519 en `odkn sign` | Revisa diffs con citas primarias, agrega `verified: [{by: "human:<id>", at: ...}]` (`human-reviewed`) y ejecuta `odkn sign` (`human-signed` / `institution-signed`). |

### Firma Escalonada por Radio de Impacto y Compatibilidad `--min-trust`

| Nivel | Alcance | Compuerta de revisión y firma |
| :--- | :--- | :--- |
| **Tier 1 (Mecánico / Bajo impacto)** | Conceptos `Variable` enlazados a contrato *sin* `skos:exactMatch`, y actualizaciones de `log.md`. | Aprobación de CI determinístico. En releases `production`, `bundle_maintainer` firma en lote los conceptos Tier 1 tras pasar CI. En releases `regulated`, `BundleVerifier` exige `human-reviewed` + `institution-signed` en todos los conceptos (elevando todo el bundle a Tier 2). |
| **Tier 2 (Compuerta semántica de alto impacto)** | `Classification`, `Crosswalk`, cualquier `Variable` con `skos:exactMatch`, `Rule`, `Attested Computation` y `snapshot.sig.json`. | **Firma humana dual individual:** `verified: [{by: "human:<id>", at: ...}]` en frontmatter **Y** firma offline mediante `odkn sign` verificada contra `NodeTrustConfig`. |

---

## 7. Ciclo de Vida de Releases Offline (v1)

```text
1. PR de Agente Autor
   -> 2. CI Determinístico:
         python3 skills/okf-generate/scripts/validate.py --strict <bundle>
         odkn validate <bundle> --json   # exigir salida exacta: []
   -> 3. Revisión Humana:
         Agregar verified: [{by: "human:<id>", at: ...}] en conceptos Tier 2
   -> 4. Firma Criptográfica Offline:
         odkn sign <bundle> --key <key.pem> --concept <id>
         odkn sign <bundle> --key <key.pem> --index
         odkn sign <bundle> --key <key.pem> --snapshot
   -> 5. Verificación Post-Firma y Empaquetado Offline:
         odkn validate <bundle> --verify --min-trust <discovery|production|regulated>
         odkn pack <bundle> -o <release.tar.gz>
```

* **Repositorios ODKN externos (bundles hermanos fijados):** Se distribuyen como archivos `.tar.gz` hermanos junto a un manifiesto `SHA256SUMS` (listando `{tarball, sha256, base_uri, snapshot_generation}`). Cada bundle conserva su propia firma `custodian`, licencia y techo FIRST TLP 2.0 (`ADR D16`). Los consumidores offline resuelven CURIEs expandidos contra el prefijo `x-odkn.base_uri` más largo entre los bundles hermanos cargados localmente.
* **Activos externos puntuales (puntero dual local):** Se copian localmente antes del paso 4 con `path:` + `ref:` + `sha256:` en `x-odkn.distributions[]` o `x-odkn.metadata[]`:
  ```yaml
  x-odkn:
    distributions:
      - path: /classifications/dpa_2024.csv
        ref: https://datos.bo/dpa/releases/2024/dpa_2024.csv
        sha256: "<64-hex-sha256>"
        media_type: text/csv
  ```
  *(Nota: `validator.py` verifica el `sha256` vía `ODKN-E005` cuando está presente, pero usa `require_hash_on_dual=False` en `distributions[]`; CI DEBE rechazar activos vendoreados sin `sha256`.)*
* **IRIs no-ODKN (Wikidata, GeoNames, vocabularios RDF):** Permanecen solo como `ref:` con citas en `sources[]`, nunca descargados.
* **Ejemplo piloto validado:** Ver [`samples/presupuesto_longitudinal/`](./samples/presupuesto_longitudinal/).
