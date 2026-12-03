# Arquitectura en 3 Capas para un Dataspace Ligero sobre OKF v0.3 y ODKN v0.3

* **Autor:** andreschirinos
* **Estado:** Implemented
* **Fecha:** 2026-12-03

---

## Overview

Open Knowledge Format (OKF v0.3, [`SPEC.md`](../../SPEC.md)) y el perfil Open Data Knowledge Network (ODKN v0.3, [`usecases/odkn/README.md`](../../usecases/odkn/README.md)) permiten documentar datasets y APIs en repositorios Git con verificación criptográfica offline en reposo mediante Dead Simple Signing Envelope (DSSE v1.0), W3C Controlled Identifiers (CID v1.0) y W3C Bitstring Status List v1.0, sin exigir cooperación ni cambios en los servidores de origen. Sin embargo, OKF v0.3 cubre únicamente el intercambio de *contexto* humano y semántico: no define un perfil para describir cómo consumir los datos referenciados (archivos Parquet/CSV/Iceberg, APIs o herramientas CLI institucionales) ni cómo informar antes de consultar qué permisos y requisitos de acceso aplican.

Este documento especifica una arquitectura en **tres capas desacopladas** dentro de `open-knowledge-format-1`, reutilizando conceptos de separación de acceso y gobernanza del repositorio hermano `open-knowledge-format` (`v0.4.1`, que implementa un runtime/gateway online con perfil `RFC-0002`) sin modificar [`SPEC.md`](../../SPEC.md) ni alterar [`odkn-frontmatter.schema.json`](../../usecases/odkn/schema/odkn-frontmatter.schema.json):

1. **Capa 1 — Formato y Autenticidad en Reposo (OKF v0.3 + ODKN v0.3):** `SPEC.md` queda congelado en v0.3 y los archivos `.md` no incorporan claves nuevas ni estado operacional mutable. Los perfiles de Capa 2 y Capa 3 se descubren por **convención jerárquica de ruta** bajo `.odkn/` (mismo patrón que `.odkn/attestations/` y `.odkn/origins/`) y mediante el índice `.odkn/manifest.json` (con `.well-known/odkn.json` como alias HTTP opcional en publicación web). Cada artefacto se firma con **sobres DSSE v1.0 independientes** con rol de autoridad explícito (`attestation_role: custodian | curator | observer`), anclados conjuntamente en `snapshot.sig.json` durante `odkn pack`.
2. **Capa 2 — Perfil de Protocolo de Acceso (`.odkn/access/` + Contrato de Consumidores):** Define descriptores JSON inmutables que complementan (sin duplicar) `x-odkn.distributions[]` y `x-odkn.contracts[]` referenciándolos por localizador canónico (`distribution_ref`/`contract_ref`). Delega SQL sobre datos abiertos (`L0`/`L1`) al lado consumidor, reserva SQL en servidor (`arrow-flight-sql`) a custodios `L2` opcionales, habilita adaptadores extensibles por formato para APIs (`openapi-3.1`, `mcp-streamable-http`), y fija un modelo de amenazas y doble proveniencia (`wrapper_provenance`) para descriptores `cli-sandbox`.
3. **Capa 3 — Perfil de Gobernanza Declarativa (`.odkn/policy/` + Contrato HTTP con PEP Externo):** Define un envoltorio minimalista firmado y explícitamente no autoritativo (`"authoritative": false`) con controles locales del cliente (`client_guardrails`), puntero opcional a una política **W3C ODRL 2.2 + W3C DPV 2.1 JSON-LD** estándar intacta (ADR D6), precedencia federada (`custodian > curator > observer`), y un contrato estándar de respuestas HTTP `401`/`403`/`428` en formato **RFC 9457 `application/problem+json`** delegado a un Policy Enforcement Point (PEP) externo.

## The Problem

Al extender un repositorio OKF hacia el consumo estandarizado de datos y la comprensión previa de permisos, surgen seis fallas estructurales verificadas en el repositorio hermano `open-knowledge-format` (`v0.4.1`) y en arquitecturas de agentes MCP (2025–2026):

1. **Ruptura de firmas humanas y violación de OKF v0.3:** Incrustar contratos de ejecución, políticas y endpoints mutables en el frontmatter de `.md` (o incrustar sus hashes `sha256` dentro del `.md`) viola las invariantes agnósticas al runtime de [`SPEC.md`](../../SPEC.md), dispara alertas `I203` en validadores estrictos y destruye las firmas humanas sobre bytes crudos cada vez que rota un endpoint, un binario o una política.
2. **Ejecución arbitraria de comandos y exfiltración de entorno en `okf-cli`:** En `open-knowledge-format` (`src/usecases/interact_and_translate.go`), los contratos previos `okf-cli` resuelven binarios mediante `exec.LookPath` y leen `env_allowlist`/`secret_ref` desde frontmatter no verificado. Además, ataques documentados de *MCP Tool Poisoning* y el OWASP Agentic Top 10 muestran que mezclar prosa y ejecución sin aislamiento de entorno, fijación de ejecutable y validación de salida expone al consumidor a ejecución arbitraria e inyección indirecta de prompts (IPI).
3. **Paradoja del SQL genérico y límite `CGO_ENABLED=0`:** Soportar SQL analítico real (Parquet, `JOIN`, `GROUP BY`) dentro del binario Go estático `odkn` (`CGO_ENABLED=0`) exigiría incrustar o acoplar un motor externo (DuckDB/Trino). Al mismo tiempo, envolver APIs REST paginadas o JSON anidado bajo SQL relacional genera consultas N+1 y bloqueo de dialecto; y leer archivos remotos desde portales CKAN sin soporte HTTP `Range` provoca descargas completas multi-GB y agotamiento de memoria (OOM).
4. **Políticas declarativas sin enforcement autoritativo y duplicación de estándares:** Declarar permisos en YAML propietario dentro de Markdown sin un PEP autoritativo en servidor produce deriva frente a las listas de control de acceso (ACL) activas, impide interoperabilidad legal con W3C Open Digital Rights Language (ODRL 2.2) y Data Privacy Vocabulary (DPV 2.1), y no cubre negociación bilateral ni control de uso post-transferencia (Eclipse Dataspace Connector / Dataspace Protocol, EDC / DSP 2025-1). Incluso el enforcement online en `open-knowledge-format` (`src/domain/layers.go:292`) contiene un error de cortocircuito que omite `AllowExternalLLMContext` en recursos `L2`.
5. **Colisión de modelos criptográficos entre repositorios:** `open-knowledge-format` (`v0.4.1`) emplea firma JCS inline (RFC 8785) + Ed25519 + escala lineal `L0..L3`, mientras `open-knowledge-format-1` ([`odkn-cryptographic-signing-design.md`](./odkn-cryptographic-signing-design.md), ADRs `D8/D12/D13/D14`) emplea sobres DSSE v1.0 desacoplados sobre bytes LF crudos + W3C CID v1.0 + Bitstring Status List + matriz ortogonal (`trust_tier × crypto_tier × origin_verified × drift_status`).
6. **Confusión entre firma institucional y autoridad del custodio (y wrappers de terceros):** Que una institución externa (p. ej. una empresa privada con firma válida en `trust_providers.yaml`) firme un descriptor o un wrapper CLI sobre una aplicación antigua de un ministerio no convierte esa firma en publicación oficial del ministerio. Sin separar `attestation_role` (`custodian | curator | observer`) ni `wrapper_provenance`, un tercero podría suplantar autoridad oficial o atribuir fallos de un adaptador comunitario al custodio del dato.

## Goals

* **Mantener intactos `SPEC.md` (OKF v0.3) y `odkn-frontmatter.schema.json`:** No añadir claves nuevas al frontmatter `.md`; descubrir `.odkn/access/<concept_id>.access.json` y `.odkn/policy/<concept_id>.policy.json` por convención jerárquica de ruta e inventario `.odkn/manifest.json` (con `.well-known/odkn.json` como alias HTTP opcional).
* **Desacoplar ciclos de vida y autoridad sobre un único estándar (ODKN v0.3):** Firmar descriptores de acceso y políticas con sobres DSSE v1.0 independientes, rol de autoridad explícito (`attestation_role: custodian | curator | observer` validado contra `publisher -> custodian_id`), degradación graciosa por capa ante revocaciones parciales, y anclaje en `snapshot.sig.json`.
* **Evitar duplicación con `x-odkn` y `.odkn/drift/`:** Referenciar entradas canónicas de `x-odkn.distributions[]` y `x-odkn.contracts[]` mediante localizadores estables (`distribution_ref`/`contract_ref`, sin índices posicionales) y consumir `range_probe` dinámicamente desde `.odkn/drift/<concept_id>.json`.
* **Preservar el binario verificador `odkn` (`CGO_ENABLED=0`, offline, `<10 ms` en caché caliente Nivel 1):** Mantener toda ejecución de red, SQL local y sandboxes fuera del módulo `usecases/odkn/go/`, definiendo únicamente contratos normativos de frontera para consumidores y runtimes externos.
* **Fijar controles obligatorios de seguridad y doble proveniencia para `cli-sandbox`:** Exigir rol `cli_executor_signer`, `wrapper_provenance` explícito (`official-custodian | third-party-adapter`), gramática tipada de `argv_template[]`, digest OCI multi-arquitectura o fijación local por el operador (`fexecve`/fd), prohibición de `env_allowlist`/`secret_ref`, y controles anti-SSRF/LFI/IPI.
* **Proveer interoperabilidad legal real, precedencia federada y contrato HTTP estándar:** Usar un envoltorio de verificación previa mínimo (`authoritative: false`) con puntero opcional a ODRL 2.2 + DPV 2.1 JSON-LD intacto (ADR D6), precedencia `custodian > curator > observer` con *most-restrictive-wins* en `client_guardrails`, y respuestas `401`/`403`/`428` conformes a RFC 9110, RFC 6585, RFC 9449 y RFC 9457 (`application/problem+json`).

## Non-Goals

* **No implementar un runtime consumidor ni un sandbox OS dentro de `open-knowledge-format-1`:** Motores DuckDB, clientes HTTP/OpenAPI y ejecutores `oci-ro`/`nsjail`/`bubblewrap` viven en módulos o repositorios consumidores separados (como `open-knowledge-format`), no dentro de `usecases/odkn/go/`.
* **No competir con Eclipse EDC / DSP 2025-1 ni Iceberg REST:** Este diseño no implementa negociación bilateral asíncrona, Clearing Houses, control de uso post-transferencia ni catálogos ACID de tablas; interopera con ellos mediante punteros declarativos.
* **No convertir Markdown ni `.odkn/policy/` en un PEP autoritativo:** Las pistas de gobernanza nunca otorgan ni revocan acceso en servidor; el PEP externo decide siempre en tiempo de consulta.
* **No soportar doble esquema de firma en reposo:** Se descarta soportar JCS inline (`v0.4.1`) en paralelo con DSSE v1.0 de ODKN v0.3.
* **No permitir que un descriptor nomine variables de entorno o secretos del host:** Toda credencial se gestiona fuera de banda en la configuración local del operador.
* **No prescribir ediciones internas del repositorio hermano `open-knowledge-format` en el plan de implementación de este repositorio:** Este documento define únicamente el contrato de frontera; los parches internos de `open-knowledge-format` se gestionan en su propio repositorio.

## Normative Glossary

| Término / Sigla | Definición operativa en esta arquitectura |
| :--- | :--- |
| **OKF v0.3 Core** | Especificación congelada en [`SPEC.md`](../../SPEC.md) para bundles de conocimiento en Markdown + YAML, agnóstica al runtime y sin estado ejecutable ni mutable. |
| **ODKN v0.3** | Perfil de autenticidad criptográfica offline en reposo ([`usecases/odkn/README.md`](../../usecases/odkn/README.md)): DSSE v1.0, W3C CID v1.0, W3C Bitstring Status List v1.0 y matriz ortogonal de 4 ejes. |
| **Matriz Ortogonal de Confianza (ODKN v0.3)** | Cuatro señales independientes: `trust_tier` (`unverified \| machine-confirmed \| human-reviewed` + `is_stale`), `crypto_tier` (`unsigned \| automation-signed \| human-signed \| institution-signed` + `crypto_verified`), `origin_verified` (prueba criptográfica del publicador origen en `.odkn/origins/`) y `drift_status` (observación externa CI en `.odkn/drift/`). |
| **`attestation_role`** | Rol de autoridad declarado en el predicado DSSE: `custodian` (publicador/custodio oficial del dato, validado contra mapeo `publisher -> custodian_id` en `trust_providers.yaml`/TUF), `curator` (tercero que documenta o envuelve el recurso) u `observer` (monitoreo/observación externa). |
| **`wrapper_provenance`** | Proveniencia de un descriptor `cli-sandbox`: `official-custodian` (CLI publicada y firmada por el custodio oficial) o `third-party-adapter` (wrapper comunitario/tercero sobre un sistema legado no cooperativo). |
| **Perfiles `--min-trust`** | Reglas de admisión offline en `odkn`: `discovery` (permite conceptos sin firma, rechaza firmas corruptas `ODKN-E007`), `production` (exige `crypto_verified: true` y `human-signed \| institution-signed`), `regulated` (exige `human-reviewed`, `!is_stale`, `institution-signed`; la exigencia adicional de `origin_verified: true` cuando hay `distributions[].ref` corresponde al Hito C y todavía no se evalúa en `passesMinTrust` de `mcp/server.go`). |
| **Niveles de Sensibilidad de Acceso (`L0`–`L3`)** | Eje de **restricción de acceso del recurso** (ortogonal a la matriz de confianza ODKN): `L0` público abierto (sin autenticación), `L1` autenticado (API key/OIDC/DPoP sobre datos no personales o agregados), `L2` custodio restringido (microdatos o consultas mediadas por PEP/motor del custodio), `L3` regulado con auditoría/escrow criptográfico (`AuditEscrow`). |
| **`concept_id`** | Identificador jerárquico POSIX relativo a la raíz del bundle sin extensión `.md` (p. ej. `datasets/rutas-puma`), definido en OKF v0.3 §2 y usado de forma consistente en `.odkn/attestations/`, `.odkn/access/` y `.odkn/policy/`. |
| **`.odkn/manifest.json` y `.well-known/odkn.json`** | `.odkn/manifest.json` es el índice interno del bundle (generado por `odkn pack` y cubierto por `snapshot.sig.json`) que enumera todos los artefactos `.odkn/`. `.well-known/odkn.json` (RFC 8615) es un alias HTTP opcional en publicación web que sirve o apunta al mismo manifiesto. |
| **Access Descriptor (`.odkn/access/`)** | Artefacto JSON inmutable ubicado en `.odkn/access/<concept_id>.access.json`, firmado por sobre DSSE independiente, que describe cómo un consumidor accede a distribuciones/contratos de `x-odkn` o a un `cli-sandbox`. |
| **Governance Hint (`.odkn/policy/`)** | Artefacto JSON firmado ubicado en `.odkn/policy/<concept_id>.policy.json` con `"authoritative": false`, controles locales del cliente (`client_guardrails`), datos de enlace al PEP y puntero opcional a un archivo W3C ODRL 2.2 + DPV 2.1 JSON-LD intacto. |
| **`okf-cli` vs `cli-sandbox`** | `okf-cli` es el contrato CLI heredado de `open-knowledge-format` (`v0.4.1`). `cli-sandbox` es el `access_kind` endurecido definido en este diseño para sustituirlo bajo controles obligatorios de firma, sandbox, doble proveniencia y aislamiento de entorno. |
| **ODCS / ODRL / DPV / DPoP / RE2-safe** | **ODCS**: Open Data Contract Standard; **W3C ODRL 2.2**: estándar de expresión de permisos/prohibiciones/deberes; **W3C DPV 2.1**: vocabulario legal/privacidad (GDPR, EU AI Act); **DPoP (RFC 9449)**: Demonstration of Proof-of-Possession para tokens OAuth; **RE2-safe**: expresiones regulares sin backtracking compatibles con el motor regex `regexp` de Go usado por el validador de JSON Schema. |
| **PEP / PDP (Externo)** | Policy Enforcement Point / Policy Decision Point autoritativo operado fuera de `open-knowledge-format-1` (p. ej. `open-knowledge-format` RFC-0002 o conector Eclipse EDC / DSP 2025-1) que emite decisiones vinculantes `200`/`401`/`403`/`428`. |

## Technical Plan

### 1. Arquitectura General y Fronteras de las 3 Capas

La arquitectura mantiene correspondencia exacta entre la especificación de capas y la ubicación de artefactos:

```mermaid
flowchart LR
    subgraph L1["Capa 1: Formato y Autenticidad en Reposo (open-knowledge-format-1)"]
        MD["datasets/rutas-puma.md\n(OKF v0.3 + x-odkn inmutable)"]
        SIGC[".odkn/attestations/concepts/<concept_id>.sig.json\n(DSSE v1.0 firma humana)"]
        DRIFT[".odkn/drift/<concept_id>.json\n(range_probe, etag, status)"]
        MAN[".odkn/manifest.json\n(alias web opcional: .well-known/odkn.json)"]
        SNAP[".odkn/attestations/snapshot.sig.json\n(anclaje anti-rollback en SignSnapshotEd25519)"]
        MD --- SIGC
    end

    subgraph L2["Capa 2: Perfil de Protocolo de Acceso (.odkn/access/)"]
        ACC[".odkn/access/<concept_id>.access.json\n(distribution_ref / contract_ref / cli-sandbox)"]
        SIGA[".odkn/attestations/access/<concept_id>.sig.json\n(DSSE v1.0 + attestation_role)"]
        ACC --- SIGA
    end

    subgraph L3["Capa 3: Perfil de Gobernanza Declarativa (.odkn/policy/)"]
        POL[".odkn/policy/<concept_id>.policy.json\n(authoritative: false + client_guardrails + pdp_uri)"]
        ODRL[".odkn/policy/<concept_id>.odrl.jsonld\n(W3C ODRL 2.2 + DPV 2.1 intacto, opcional)"]
        SIGP[".odkn/attestations/policy/<concept_id>.sig.json\n(DSSE v1.0 + attestation_role)"]
        POL --- ODRL
        POL --- SIGP
    end

    subgraph VER["Verificador Offline (usecases/odkn/go/, CGO_ENABLED=0, 0 red)"]
        ODKN["pkg/attestation + pkg/validator + odkn mcp + odkn verify"]
    end

    subgraph EXT["Runtime Consumidor y PEP Externos (fuera de este repo)"]
        CONS["Consumidor (importa pkg/attestation o IPC odkn verify)\nDuckDB L0/L1 | OpenAPI | Flight SQL L2 | cli-sandbox"]
        PEP["PEP / PDP Autoritativo Externo\n(401 DPoP / 403 / 428 RFC 9457)"]
        DATA["Fuentes (CKAN/Parquet L0, APIs L1, Custodios L2)"]
    end

    L1 --> ODKN
    L2 --> ODKN
    L3 --> ODKN
    SNAP -. "cubre digests de L1+L2+L3+manifest" .-> ODKN
    ODKN -->|"librería Go en proceso o IPC directo\n(nunca veredicto mediado por LLM)"| CONS
    CONS -->|"L0 lectura directa acotada"| DATA
    CONS -->|"L1/L2 HTTP / DPoP -> 200 / 401 / 403 / 428"| PEP
    PEP --> DATA
```

### 2. Capa 1 — Descubrimiento por Convención, Manifiesto y Autoridad en DSSE

Para evitar romper firmas humanas sobre `.md` cuando rotan endpoints, digests de contenedores o políticas, **no se añaden claves `x-okf-*` al frontmatter `.md`**. Tanto [`SPEC.md`](../../SPEC.md) como [`usecases/odkn/schema/odkn-frontmatter.schema.json`](../../usecases/odkn/schema/odkn-frontmatter.schema.json) permanecen sin cambios.

Reglas normativas de Capa 1:

* **Convención jerárquica de rutas:** Dado un concepto con `concept_id` (p. ej. `datasets/rutas-puma`, correspondiente a `datasets/rutas-puma.md`), sus artefactos opcionales de Capa 2 y Capa 3 residen en:
  * `.odkn/access/<concept_id>.access.json` (p. ej. `.odkn/access/datasets/rutas-puma.access.json`)
  * `.odkn/policy/<concept_id>.policy.json` (p. ej. `.odkn/policy/datasets/rutas-puma.policy.json`)
  * `.odkn/policy/<concept_id>.odrl.jsonld` (opcional, referenciado por `path` + `sha256` desde `.policy.json`)
* **Índice de descubrimiento `.odkn/manifest.json` y alias `.well-known/odkn.json`:** La función pura `GenerateManifest(bundleFS, now)` genera `.odkn/manifest.json` listando cada `concept_id` con las rutas relativas, `sha256` y `attestation_roles[]` de sus artefactos `.odkn/{access,policy,origins,attestations}`:

```json
{
  "schema_version": "0.3",
  "generated_at": "2026-12-03T00:00:00Z",
  "concepts": [
    {
      "concept_id": "datasets/rutas-puma",
      "access": { "path": ".odkn/access/datasets/rutas-puma.access.json", "sha256": "..." },
      "policy": { "path": ".odkn/policy/datasets/rutas-puma.policy.json", "sha256": "..." },
      "origins": null,
      "attestations": [
        { "kind": "concept", "path": ".odkn/attestations/concepts/datasets/rutas-puma.sig.json", "sha256": "...", "attestation_roles": ["curator"] },
        { "kind": "access", "path": ".odkn/attestations/access/datasets/rutas-puma.sig.json", "sha256": "...", "attestation_roles": ["curator"] },
        { "kind": "policy", "path": ".odkn/attestations/policy/datasets/rutas-puma.sig.json", "sha256": "...", "attestation_roles": ["curator"] }
      ]
    }
  ]
}
```

  En publicación web (GitHub Pages/S3/servidor estático), el publicador puede exponer opcionalmente `/.well-known/odkn.json` (RFC 8615) como alias HTTP del mismo manifiesto. En desarrollo local sin empaquetado previo, `odkn` descubre los artefactos recorriendo `.odkn/`.
* **Sobres DSSE v1.0 independientes y `attestation_role`:** Cada artefacto se firma con su propio sobre DSSE v1.0 reutilizando el contenedor multi-firma `odkn.ConceptAttestationFile` (`attestations[]`):
  * `.odkn/attestations/access/<concept_id>.sig.json` con `predicateType: "https://odkn.org/attestation/access/v0.3"` (`providers.PredicateAccessV03`), cuyo `subject[]` raíz cubre `.odkn/access/<concept_id>.access.json`.
  * `.odkn/attestations/policy/<concept_id>.sig.json` con `predicateType: "https://odkn.org/attestation/policy/v0.3"` (`providers.PredicatePolicyV03`), cuyo `subject[]` raíz cubre `.odkn/policy/<concept_id>.policy.json` y, si existe, `.odkn/policy/<concept_id>.odrl.jsonld`.
  * El predicado incluye `concept_id`, `artifact_kind` (`access-descriptor | governance-hint`) y `attestation_role` (`custodian | curator | observer`).
  * **Validación de autoridad institucional:** La clave del publicador se extrae de `x-odkn.metadata[].publisher` tomando `publisher.ref` (con fallback a `publisher.name`); si existen múltiples entradas `metadata[]` con `publisher` distinto, basta coincidir con al menos una; si ninguna entrada declara `publisher`, el reclamo `attestation_role: "custodian"` es inválido. Si el sobre declara `attestation_role: "custodian"`, el verificador comprueba que `AttributionResult.SubjectID` coincide con `NodeTrustConfig.Custodians[publisherKey]` en `trust_providers.yaml` (`custodians: map[string]string`). Si una institución externa firma como `curator`/`observer`, se acepta como overlay de terceros; si declara `custodian` sin autorización para ese `publisher`, se rechaza con `ODKN-E007` (`AUTHORITY_CLAIM_UNAUTHORIZED`).
  * Los roles técnicos en `trust_providers.yaml` permanecen como lista plana `roles[]` (`concept_signer`, `bundle_maintainer`, `ops_signer`, `governance_signer`, `cli_executor_signer`). La ausencia del rol técnico requerido (`ops_signer` para `access`, `governance_signer` para `policy`, `cli_executor_signer` para `cli-sandbox`) emite `ODKN-W010` en `discovery` y `ODKN-E007` en `production`/`regulated`.
* **Anclaje anti-rollback:** `SignSnapshotEd25519` en `usecases/odkn/go/pkg/attestation/attestation.go` invoca `GenerateManifest` y añade al `stmt.Predicate` de `snapshot.sig.json` las claves `manifest_sha256`, `access_files`, `policy_files`, `access_attestations` y `policy_attestations` (mapas `path -> sha256`), verificadas contra el bundle por `VerifyBundleFS`. `packager.PackOptions` recibe `ManifestBytes []byte` para inyectar `.odkn/manifest.json` en el tarball sin mutar el directorio fuente.
* **Degradación graciosa por capa ante revocación parcial:** Si se revoca o corrompe (`ODKN-E007`) el sobre de `access`, `get_access_descriptor` falla en modo *fail-closed* mientras `get_concept` continúa sirviendo el `.md` válido informando `degraded_layers: {"access": "ODKN-E007"}`. Si se revoca o corrompe el sobre de `policy`, todo consumo activo (`get_access_descriptor`) queda bloqueado en *fail-closed* (al desconocerse las restricciones vigentes), manteniendo legible únicamente el `.md` válido con `degraded_layers: {"policy": "ODKN-E007"}`.

### 3. Capa 2 — Perfil de Protocolo (`.odkn/access/`) y Contrato de Consumidores

Cada archivo `.odkn/access/<concept_id>.access.json` valida contra `usecases/odkn/schema/odkn-access-descriptor.schema.json` (JSON Schema Draft 2020-12, RE2-safe, `additionalProperties: false`).

#### 3.1 Modos de acceso discriminados (`resources[].access_kind`)

Para cumplir `SPEC.md:295` (prohibición de referencias por posición susceptibles a reordenamiento en listas `.md`) y evitar duplicar URLs o formatos ya declarados en `x-odkn`, los modos `tabular-descriptor` y `api-stream` **referencian la entrada canónica de `x-odkn` mediante su localizador (`distribution_ref` / `contract_ref`)**:

| `access_kind` | Nivel típico | Campos normativos principales | Fuente canónica reutilizada |
| :--- | :--- | :--- | :--- |
| `tabular-descriptor` | `L0` / `L1` | `distribution_ref` (coincidente con `ref` o `path` de una entrada en `x-odkn.distributions[]`), `contract_ref` (opcional, coincidente con `path` o `ref` en `x-odkn.contracts[]`), `connector_id` (`duckdb-tabular`), `max_bytes_hint` (entero > 0). | URL, `format` (`parquet\|iceberg\|csv\|jsonl`), `media_type` desde `x-odkn.distributions[]`; `range_probe` leído dinámicamente desde `.odkn/drift/<concept_id>.json`. |
| `server-sql` | `L2` opt-in | `protocol` (`arrow-flight-sql`), `endpoint_uri` (HTTPS estable/versionado), `dialect` explícito (`duckdb\|trino\|postgres\|ansi`), `connector_id` (`arrow-flight-sql`), `max_rows_hint`. | Motor SQL del custodio detrás del PEP externo; dialecto declarado explícitamente. |
| `api-stream` | `L0`–`L2` | `contract_ref` (coincidente con `path` o `ref` de un contrato `openapi/*` en `x-odkn.contracts[]`) o `mcp_server_uri` (HTTPS para `mcp-streamable-http`), `protocol` (`openapi-3.1\|mcp-streamable-http`), `connector_id` (p. ej. `openapi-json`, `geojson-spatial`), `read_only` (booleano). | Especificación OpenAPI local + `sha256` desde `x-odkn.contracts[]`. |
| `cli-sandbox` | `L1`–`L2` | `wrapper_provenance` (`official-custodian \| third-party-adapter`), `execution_mode` (`oci-ro \| operator-local-binary`), `binary_id` (identificador lógico), `container_image_digest` (obligatorio si `oci-ro`, OCI Image Index multi-arch `sha256:...`), `argv_template[]` (tokens literales o placeholders tipados con `pattern`/`enum`, con separador `--` antes de argumentos posicionales), `network_mode` (`none \| operator-allowlist`), `output_format` (`json\|csv\|jsonl`), `connector_id`. | Ninguna en `x-odkn`. Prohibidos `binary_sha256` escalar en Git, `env_allowlist`, `secret_ref`, `env` y shells (`sh`, `bash`, `cmd`). |

Ejemplo JSON normativo (`.odkn/access/datasets/rutas-puma.access.json`, alineado con el fixture real [`datasets/rutas-puma.md`](../../usecases/odkn/samples/lapaz_movilidad/datasets/rutas-puma.md)):

```json
{
  "schema_version": "0.3",
  "concept_id": "datasets/rutas-puma",
  "resources": [
    {
      "id": "rutas-parquet-l0",
      "access_kind": "tabular-descriptor",
      "distribution_ref": "https://datos.lapaz.bo/dataset/rutas-transporte/rutas-frecuencias.parquet",
      "contract_ref": "datasets/rutas-puma.odcs.yaml",
      "connector_id": "duckdb-tabular",
      "max_bytes_hint": 52428800
    }
  ]
}
```

Reglas de emparejamiento y estructura `argv_template[]`:
* `distribution_ref` y `contract_ref` se comparan contra `ref` literal o contra `path` normalizado desde la raíz del bundle mediante `resolveBundlePath` (`validator.go:636-650`, p. ej. `./rutas-puma.odcs.yaml` en `datasets/rutas-puma.md` normaliza a `datasets/rutas-puma.odcs.yaml`).
* En `cli-sandbox`, `argv_template[]` es un arreglo de ítems donde cada ítem es un `string` literal sin espacios (`^[^\s\x00-\x1f\x7f]+$`, rechazando `^(sh|bash|zsh|cmd|powershell)(\.exe)?$`) o un objeto placeholder `{ "name": "^[a-z][a-z0-9_]*$", "pattern"?: string, "enum"?: string[] }` (`additionalProperties: false`); si contiene al menos un objeto placeholder, debe incluir un elemento literal `"--"` antes del primer placeholder posicional (validado en `validator/access_governance.go` como `ODKN-E010`).

#### 3.2 Contratos de seguridad obligatorios para consumidores de Capa 2

Todo runtime consumidor (módulo Go externo o runtime en otro lenguaje) que ejecute descriptores de Capa 2 debe cumplir los siguientes controles normativos:

1. **Frontera de verificación sin intermediación LLM:** Los consumidores Go importan `usecases/odkn/go/pkg/attestation` directamente en proceso; los consumidores no-Go invocan IPC local directo:
   `odkn verify <bundle-path> --concept <id> --min-trust <p> --trust-config <f> --json` (`--concept` obligatorio)
   cuyo objeto JSON de salida contiene `{ concept_report, access_report, policy_report, access_descriptor, governance_hint, degraded_layers }` donde `degraded_layers` es `map[string]string` (p. ej. `{"access": "ODKN-E007"}`), los artefactos ausentes o degradados se serializan como `null`, y los códigos de salida son `0` (concepto cumple `--min-trust` y `degraded_layers` vacío), `1` (falla `--min-trust` o existe capa degradada) y `2` (error de argumentos/IO). El servidor `odkn mcp` **no emite** banderas de autorización ejecutable para evitar que un LLM afectado por IPI altere un veredicto de confianza entre procesos.
2. **Controles obligatorios para `cli-sandbox` y wrappers de sistemas legados:**
   * *Bloqueo en `discovery`:* Rechazo incondicional (`ODKN-RT001`) cuando `--min-trust == "discovery"`, incluso con firma válida.
   * *Rol `cli_executor_signer` + registro local de `binary_id`:* Exige sobre `.odkn/attestations/access/<concept_id>.sig.json` válido (`crypto_verified == true`) firmado por un proveedor con rol plano `cli_executor_signer` en `trust_providers.yaml`, **y** que el registro local del operador del consumidor autorice el par `(binary_id, signer_id)` (`ODKN-RT002`). Un `concept_signer` de prosa nunca queda habilitado para autorizar ejecución CLI.
   * *Doble proveniencia en wrappers de apps legadas (`wrapper_provenance`):* Si `wrapper_provenance == "official-custodian"`, el sobre DSSE debe tener `attestation_role == "custodian"` verificado contra el `publisher`. Si `wrapper_provenance == "third-party-adapter"` (p. ej. un wrapper cívico sobre una app antigua sin API), se firma con `attestation_role: "curator"`, puede ejecutarse en `production` únicamente con opt-in explícito del operador en su registro local de `binary_id`, queda **bloqueado por defecto en `regulated`** (`origin_verified == false`, salvo override local explícito), y toda salida incluye `source_authority: "third-party-wrapper"`, `origin_verified: false` y `content_trust: "untrusted_data"`.
   * *Entorno vacío y cero secretos del descriptor:* El sandbox inicia con entorno vacío (`env -i`). Cualquier clave `env_allowlist`, `secret_ref` o `env` en el JSON es error estático `ODKN-E010`. Las credenciales necesarias se inyectan solo desde el registro local del operador mapeado a `binary_id`.
   * *Fijación de ejecutable sin `exec.LookPath` ni TOCTOU:* En `oci-ro`, se ejecuta únicamente por `container_image_digest` (OCI Image Index multi-arquitectura). En `operator-local-binary`, el registro local del operador mapea `binary_id` a `{abs_path, sha256}` para la arquitectura del host y ejecuta mediante descriptor de archivo verificado (`fexecve`/fd de solo lectura). Los placeholders de `argv_template[]` se validan contra `pattern`/`enum` sin shell y respetando `--` para bloquear inyección de flags.
   * *Aislamiento de red, recursos y salida:* `network_mode: operator-allowlist` usa únicamente destinos definidos por el operador con resolución DNS controlada; el sandbox impone cuotas obligatorias de CPU, RAM, PIDs, timeout y tamaño máximo de `stdout`, y bloquea lectura de `~/.config/odkn/`.
3. **Endurecimiento de conectores `tabular-descriptor` y `api-stream`:** DuckDB/Polars local debe ejecutarse con `enable_external_access=false` (o bloqueando `file://` y `http://`), validación anti-SSRF en el dialer, límite de redirecciones y un techo duro de bytes/memoria del consumidor aplicado **incondicionalmente** (sin confiar en `max_bytes_hint` ni en `range_probe` si el servidor ignora `Range` y responde `200 OK`).
4. **Defensa contra IPI en salida:** Toda carga útil devuelta por un conector se valida estructuralmente contra `output_format`, se trunca al límite configurado, se somete a escaneo IPI (`ScanIPI`) y se envuelve con `content_trust: "untrusted_data"` antes de entrar al contexto de un LLM.

#### 3.3 Extensión del servidor `odkn mcp` (Offline)

`usecases/odkn/go/pkg/mcp/server.go` amplía `get_concept` (añadiendo `degraded_layers: map[string]string`) y añade dos herramientas de lectura offline precargadas en `cachedConcept` durante `reload()`:
* `get_access_descriptor(concept_id)`: retorna `{ descriptor, concept_report, access_report, range_probes }` (proyectando `DriftRecord.Distributions[]` por `ref` coincidente con `distribution_ref`). Devuelve error JSON-RPC `-32000` si el descriptor no existe, falla `passesMinTrust`, o si `access` o `policy` está degradada (`ODKN-E007`).
* `get_governance_hint(concept_id)`: retorna `{ hint, concept_report, policy_report }`. Devuelve error JSON-RPC `-32000` si `.policy.json` no existe, falla `passesMinTrust`, o si `policy` está degradada (`ODKN-E007`).

**Semántica de `passesMinTrust` sobre descriptores (sin frontmatter OKF):** Como `.access.json` y `.policy.json` carecen de `verified[]`/`stale_after`, `passesMinTrust` evalúa `TrustTier` e `IsStale` sobre el concepto `.md` base, y exige sobre el descriptor solicitado `CryptoVerified == true`, ausencia de `ODKN-E007`, y `CryptoTier` en `automation-signed | human-signed | institution-signed` para `ops_signer`/`governance_signer` en `production` (y `human-signed | institution-signed` en `regulated`; para recursos `cli-sandbox` se exige `human-signed | institution-signed` siempre). El presupuesto de latencia `<10 ms` en caché caliente aplica a bundles inmutables empaquetados (`.tar.gz`/`.zip`, Nivel 1 de caché); en directorios locales mutables (Nivel 2), `computeDirEpoch()` realiza recorrido `stat()` proporcional al número de archivos y no garantiza `<10 ms` en bundles grandes.

### 4. Capa 3 — Perfil de Gobernanza Declarativa (`.odkn/policy/`), Precedencia Federada y Contrato HTTP

Siguiendo ADR D6 ([`usecases/odkn/README.md`](../../usecases/odkn/README.md)), `.odkn/policy/<concept_id>.policy.json` define un envoltorio minimalista de verificación previa con puntero opcional a una política **W3C ODRL 2.2 + W3C DPV 2.1 JSON-LD** estándar intacta:

```json
{
  "schema_version": "0.3",
  "concept_id": "datasets/rutas-puma",
  "authoritative": false,
  "access_tier_hint": "L0",
  "client_guardrails": {
    "allow_external_llm_context": true,
    "has_personal_data": false
  },
  "odrl_policy_ref": {
    "path": ".odkn/policy/datasets/rutas-puma.odrl.jsonld",
    "sha256": "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4"
  },
  "enforcement": {
    "pdp_uri": "https://pep.datos.gob.bo/v1/decisions",
    "auth_schemes": ["none"],
    "challenge_contract": "rfc9110-401-rfc6585-428-rfc9457"
  }
}
```

Reglas normativas de Capa 3:

* **Separación entre pistas de servidor y guardrails locales:** `"authoritative": false` es constante obligatoria (`ODKN-E009` si falta o es `true`): ningún consumidor puede usar este archivo para omitir autenticación en servidor. En cambio, `client_guardrails` (`allow_external_llm_context`, `has_personal_data`) se evalúa en modo *fail-closed* en el cliente incluso para recursos `L0` sin PEP.
* **Precedencia en catálogos federados (`custodian > curator > observer`):** Cuando un consumidor observa múltiples bundles válidos para el mismo recurso/URI canónico, los descriptores y políticas firmados con `attestation_role: "custodian"` prevalecen sobre los de `curator` u `observer`. En `client_guardrails` aplica la regla *most-restrictive-wins* (un tercero nunca puede relajar `allow_external_llm_context: false` ni `has_personal_data: true` declarados por el custodio), aunque sus adaptadores adicionales (`third-party-adapter`) siguen disponibles etiquetados explícitamente como no oficiales.
* **Protección anti-phishing en URIs de enforcement:** Los consumidores validan `enforcement.pdp_uri` y cualquier `remediation_uri` contra una lista blanca de orígenes HTTPS confiables configurada por el operador; nunca se envían tokens ni credenciales a orígenes no autorizados.
* **Contrato HTTP estándar (`401` / `403` / `428` + RFC 9457 `application/problem+json`):**
  * `HTTP 401 Unauthorized` (RFC 9110 §11.6.1 + RFC 9449 §7.1): desafíos de autenticación acompañados de cabecera `WWW-Authenticate` (p. ej. `DPoP algs="ES256"` o `Bearer`).
  * `HTTP 403 Forbidden`: denegación definitiva por política/ACL del PEP.
  * `HTTP 428 Precondition Required` (RFC 6585): únicamente para precondiciones no relacionadas con autenticación (p. ej. aceptación de deber/licencia ODRL o declaración de propósito).
  * Todas las respuestas de error usan `Content-Type: application/problem+json` (RFC 9457). Ejemplos normativos de `HTTP 401` y `HTTP 428`:

```json
{
  "type": "https://odkn.org/problems/auth-required",
  "title": "Authentication Required",
  "status": 401,
  "detail": "Resource requires DPoP-bound token with LoA-2.",
  "required_loa": "LoA-2",
  "missing_auth_schemes": ["dpop-rfc9449"],
  "policy_ref": "https://pep.datos.gob.bo/policies/l1-default"
}
```

```json
{
  "type": "https://odkn.org/problems/precondition-required",
  "title": "Policy Duty Required",
  "status": 428,
  "detail": "Acceptance of non-commercial attribution duty is required prior to access.",
  "missing_duties": ["odrl:attribute"],
  "remediation_uri": "https://pep.datos.gob.bo/consent/l2-mobility"
}
```

* **Retroalimentación ante deriva:** Si un consumidor recibe una respuesta `401`/`403`/`428` contradictoria con `.odkn/policy/`, invalida la pista en su caché de sesión y reporta la discrepancia sin reintentos ciegos.

### 5. Códigos de Diagnóstico Estáticos (`odkn validate`) y Rechazos Runtime

#### 5.1 Códigos estáticos en `odkn validate` (offline)

Se reutilizan los códigos existentes de ODKN v0.3 (`ODKN-E003`, `ODKN-E005`, `ODKN-E007`) para integridad de rutas, `sha256` local y cobertura DSSE (manteniendo `ODKN-E007` como error duro en **todos** los perfiles, incluido `discovery`), y se añaden únicamente códigos sin colisión con `ODKN-W009` (`ORIGIN_DIGEST_DRIFTED`) ni `ODKN-W010` (`SIGNER_UNAUTHORIZED`):

| Código | Subcódigo | `discovery` | `production` / `regulated` | Condición disparadora |
| :--- | :--- | :--- | :--- | :--- |
| `ODKN-E003` *(reutilizado)* | `ACCESS_REF_INVALID` / `POLICY_REF_INVALID` / `ORPHAN_DESCRIPTOR` | `ERROR` | `ERROR` | `distribution_ref`/`contract_ref` no coincide con ninguna entrada de `x-odkn`, `odrl_policy_ref.path` inválido/fuera de `.odkn/policy/`/inexistente, o existe `.odkn/{access,policy}/<id>.json` huérfano sin `<id>.md`. |
| `ODKN-E005` *(reutilizado)* | `POLICY_HASH_MISMATCH` | `ERROR` | `ERROR` | `odrl_policy_ref.sha256` no coincide con el archivo `.odrl.jsonld` en disco. |
| `ODKN-E007` *(reutilizado)* | `SIG_ASSET_OMITTED` / `SIG_ASSET_MISMATCH` / `AUTHORITY_CLAIM_UNAUTHORIZED` | `ERROR` | `ERROR` | Sobre DSSE en `.odkn/attestations/{access,policy}/` corrupto, revocado, con `subject[]` divergente, o declarando `attestation_role: custodian` sin coincidir con el `custodian_id` mapeado al `publisher`. Bloquea la capa afectada en todos los perfiles. |
| `ODKN-E009` *(nuevo)* | `POLICY_SCHEMA_INVALID` / `POLICY_AUTHORITATIVE_TRUE` | `ERROR` | `ERROR` | `.odkn/policy/<concept_id>.policy.json` incumple `odkn-governance-hint.schema.json` o no declara `"authoritative": false`. |
| `ODKN-E010` *(nuevo)* | `ACCESS_SCHEMA_INVALID` / `CLI_FORBIDDEN_FIELD` | `ERROR` | `ERROR` | `.odkn/access/<concept_id>.access.json` incumple `odkn-access-descriptor.schema.json` o contiene claves prohibidas (`env_allowlist`, `secret_ref`, `env`, `binary_sha256`, shell). |
| `ODKN-W011` *(nuevo)* | `TABULAR_UNBOUNDED_HINT` | `WARNING` | `WARNING` | `tabular-descriptor` omite `max_bytes_hint`. |
| `ODKN-W012` *(nuevo)* | `PROTECTED_ACCESS_NO_POLICY` | `WARNING` | `WARNING` | Concepto con `server-sql` o `cli-sandbox` carece de `.odkn/policy/<concept_id>.policy.json`. |

#### 5.2 Códigos de rechazo en tiempo de ejecución del consumidor (fuera de `odkn validate`)

| Código Runtime | Condición disparadora en el consumidor |
| :--- | :--- |
| `ODKN-RT001` | Intento de ejecutar `cli-sandbox` mientras el perfil activo es `discovery`, o ejecutar `third-party-adapter` en `regulated` sin override explícito del operador. |
| `ODKN-RT002` | Descriptor `cli-sandbox` sin firma válida de un proveedor con rol `cli_executor_signer`, o par `(binary_id, signer_id)` no autorizado en el registro local del operador. |
| `ODKN-RT003` | Fallo de verificación de digest OCI / `sha256` local del operador, violación de `argv_template[]` o origen no confiable en `pdp_uri`/`remediation_uri`. |

## Risks & Mitigations

| Riesgo / Modo de fallo | Impacto | Mitigación normativa |
| :--- | :--- | :--- |
| **Suplantación de autoridad institucional por terceros** | Una empresa con firma válida firma un descriptor sobre datos de un ministerio aparentando ser oficial. | `attestation_role` explícito (`custodian \| curator \| observer`) validado contra mapeo `publisher -> custodian_id` (`AUTHORITY_CLAIM_UNAUTHORIZED`) + precedencia `custodian > curator > observer`. |
| **Atribución errónea de fallos de wrappers de apps legadas** | Bugs en un scraper/CLI de terceros se atribuyen a la institución propietaria del sistema legado. | `wrapper_provenance: third-party-adapter` obligatorio, bloqueo por defecto en `regulated`, y etiquetado `source_authority: "third-party-wrapper"` + `origin_verified: false` en toda salida. |
| **Revocación parcial de llave operacional o de gobernanza** | Revocar una llave de CI o `cli_executor_signer` podría bloquear documentación humana o permitir consumo sin política. | Degradación graciosa por capa: fallo en `access` bloquea solo `access`; fallo en `policy` bloquea consumo activo (*fail-closed*) preservando lectura del `.md` válido. |
| **Deriva entre `.odkn/policy/` y el PEP vivo** | El agente asume acceso `L0` o permisos obsoletos y falla en tiempo de consulta. | `"authoritative": false` obligatorio; el consumidor invalida la caché de sesión ante cualquier `401`/`403`/`428` divergente y respeta el contrato RFC 9457. |
| **Intermediación LLM sobre veredictos de confianza** | Un LLM comprometido por IPI altera banderas entre servidores MCP. | Consumidores Go importan `pkg/attestation` en proceso; no-Go usan IPC directo `odkn verify --json`; `odkn mcp` no expone banderas ejecutables. |
| **OOM / SSRF / LFI en conectores `duckdb-tabular` y `api-stream`** | Descargas multi-GB en portales CKAN sin `Range` o acceso a `file://` / metadata cloud. | Techo duro de bytes incondicional en el consumidor, `enable_external_access=false`, bloqueo de `file://`/`http://`, y validación anti-SSRF en dialer. |
| **Phishing de credenciales vía `pdp_uri` o `remediation_uri`** | Un descriptor manipulado redirige tokens DPoP/OAuth a un servidor atacante. | Lista blanca local de orígenes HTTPS confiables en el operador (`ODKN-RT003` si el origen no está permitido). |
| **Degradación de latencia en directorios mutables (`computeDirEpoch`)** | El recorrido `WalkDir` por petición crece con archivos adicionales en `.odkn/`. | El presupuesto `<10 ms` se acota explícitamente a tarballs inmutables (Nivel 1 en caché caliente) donde `computeDirEpoch()` es O(1). |

## Alternatives Considered

1. **Evolucionar el core de OKF a `v0.4+` o añadir claves `x-okf-*` con `sha256` en frontmatter `.md`**
   * *Mecanismo:* Incrustar contratos/políticas top-level o punteros `x-okf-access`/`x-okf-governance` con `sha256` en `.md` y firmarlos en el mismo sobre DSSE del concepto.
   * *Razón de descarte:* Viola el envoltorio único `x-odkn:` (ADR D3), choca con la resolución relativa de rutas de OKF v0.3 §6 y la exclusión de archivos con prefijo `.` (§3.2), y destruye las firmas humanas del `.md` cada vez que rota un endpoint, un digest OCI o una política.

2. **Usar índices posicionales (`distribution_index` / `contract_index`) en `.odkn/access/`**
   * *Mecanismo:* Referenciar entradas de `x-odkn.distributions[]` y `x-odkn.contracts[]` por posición entera (`0`, `1`).
   * *Razón de descarte:* Contradice `SPEC.md:295`; al tener `.md` y `.access.json` firmas DSSE independientes, reordenar listas en `.md` enlazaría silenciosamente el descriptor al recurso equivocado sin error de rango. Usar `distribution_ref` y `contract_ref` elimina esta deriva.

3. **Colocar `.well-known/odkn.json` como único índice dentro de repositorios Git**
   * *Mecanismo:* Requerir un directorio `.well-known/` en la raíz de cada repositorio Git de conocimiento.
   * *Razón de descarte:* Dispersa metadatos fuera de `.odkn/`. Mantener `.odkn/manifest.json` como índice interno único y exponer `.well-known/odkn.json` únicamente como alias HTTP opcional en publicación web conserva el árbol Git limpio y soporta descubrimiento RFC 8615.

4. **Prohibir wrappers `third-party-adapter` en `cli-sandbox` o permitir `okf-cli` sin endurecimiento**
   * *Mecanismo:* Limitar `cli-sandbox` exclusivamente a `custodian`, o permitir `okf-cli` heredado con confirmación interactiva por llamada.
   * *Razón de descarte:* Prohibir adaptadores de terceros bloquea el acceso a aplicaciones públicas legadas sin API; permitir `okf-cli` sin sandbox ni bloqueo de `env_allowlist`/`secret_ref` no mitiga TOCTOU ni robo de entorno.

5. **Construir un proxy SQL unificado en servidor o incrustar el módulo consumidor (`usecases/odkn/consumer/`) en este repositorio**
   * *Mecanismo:* Exponer un proxy SQL centralizado sobre APIs/Parquet, o incluir en `open-knowledge-format-1` un segundo módulo Go con cliente DuckDB y sandboxes `nsjail`/`bubblewrap`.
   * *Razón de descarte:* Un proxy SQL sobre APIs REST produce consultas N+1 y bloqueo de dialecto; construir y auditar un runtime consumidor y sandboxes OS dentro de un repositorio de especificación y verificación offline viola la separación de responsabilidades con el runtime externo (`open-knowledge-format`).

6. **Usar un formato JSON pseudo-ODRL propietario o tratar `.odkn/policy/` como PEP autoritativo**
   * *Mecanismo:* Inventar claves YAML/JSON propias para permisos sin `@context` JSON-LD estándar, o confiar en el Markdown firmado como autoridad de acceso.
   * *Razón de descarte:* Rompe interoperabilidad real con motores W3C ODRL 2.2 / DPV 2.1 (GDPR, EU AI Act) y produce deriva frente a las ACL activas del servidor.

7. **Soportar doble esquema de firma en reposo (JCS inline `v0.4.1` + DSSE ODKN v0.3) o fusionar ambos repositorios**
   * *Mecanismo:* Mantener verificadores paralelos JCS/DSSE o unificar ambos repositorios para competir con Eclipse EDC / Iceberg REST.
   * *Razón de descarte:* Duplica superficie de ataque y compite contra estándares consolidados en lugar de concentrarse en overlay Git sobre publicadores no cooperativos y verificación offline determinista.

## Detailed Implementation

La implementación dentro de `open-knowledge-format-1` se limita a dos fases que mantienen intactos [`SPEC.md`](../../SPEC.md), [`odkn-frontmatter.schema.json`](../../usecases/odkn/schema/odkn-frontmatter.schema.json) y la compilación estática `CGO_ENABLED=0` de `usecases/odkn/go/`. Los runtimes consumidores y las adaptaciones de `open-knowledge-format` (`v0.4.1`) quedan fuera del alcance de este plan y deberán consumir los contratos normativos definidos en §3 y §4.

### Fase 1 — Esquemas JSON (RE2-safe), Especificación ODKN y Muestra de Referencia

1. **`usecases/odkn/schema/odkn-access-descriptor.schema.json` (Crear):**
   * *Qué:* Definir el esquema JSON Draft 2020-12 compatible con RE2 para `.odkn/access/<concept_id>.access.json`. Exige `schema_version` (`const: "0.3"`), `concept_id` (`^[a-z0-9][a-z0-9/_-]*$` sin `..` ni `.md`) y `resources[]` (minItems: 1) discriminados por `access_kind` (`tabular-descriptor | server-sql | api-stream | cli-sandbox`) con `additionalProperties: false`. Campos `required` por rama: `tabular-descriptor` (`id`, `access_kind`, `distribution_ref`, `connector_id`; opcionales `contract_ref`, `max_bytes_hint`); `server-sql` (`id`, `access_kind`, `protocol`, `endpoint_uri`, `dialect`, `connector_id`; opcional `max_rows_hint`); `api-stream` (`id`, `access_kind`, `protocol`, `connector_id`, `read_only`, más `oneOf` exigiendo `contract_ref` si `openapi-3.1` o `mcp_server_uri` HTTPS si `mcp-streamable-http`); `cli-sandbox` (`id`, `access_kind`, `wrapper_provenance`, `execution_mode`, `binary_id` `^[a-z0-9][a-z0-9._-]{1,63}$`, `argv_template[]` según §3.1, `network_mode`, `output_format`, `connector_id`, y `container_image_digest` `^sha256:[a-f0-9]{64}$` obligatorio si `execution_mode == "oci-ro"`), prohibiendo `binary_sha256`, `env_allowlist`, `secret_ref`, `env` y shells (`sh`, `bash`, `zsh`, `cmd`, `powershell`).
   * *Por qué:* Fijar el contrato estructural de Capa 2 sin duplicar metadatos de `x-odkn`, sin índices posicionales y rechazando configuraciones inseguras en validación estática (`ODKN-E010`).
2. **`usecases/odkn/schema/odkn-governance-hint.schema.json` (Crear):**
   * *Qué:* Definir el esquema JSON Draft 2020-12 compatible con RE2 para `.odkn/policy/<concept_id>.policy.json`. Campos `required`: `schema_version` (`const: "0.3"`), `concept_id`, `authoritative` (`const: false`), `access_tier_hint` (`L0|L1|L2|L3`) y `client_guardrails` (`allow_external_llm_context`, `has_personal_data`). Campos opcionales: `odrl_policy_ref` (`{ path, sha256 }` relativo a raíz del bundle y confinado bajo `^\.odkn/policy/.+\.odrl\.jsonld$`) y `enforcement` (opcional en `L0`, requerido en `L1`–`L3`: `pdp_uri` HTTPS, `auth_schemes[]` enum `none|bearer|oidc|dpop-rfc9449|edc-dsp-2025-1`, `challenge_contract` `const: "rfc9110-401-rfc6585-428-rfc9457"`).
   * *Por qué:* Definir pistas de gobernanza conformes a ADR D6 e impedir estructuralmente que un archivo se declare autoritativo (`ODKN-E009`).
3. **`usecases/odkn/schema/odkn-manifest.schema.json` (Crear):**
   * *Qué:* Definir el esquema JSON Draft 2020-12 compatible con RE2 para `.odkn/manifest.json` (y su alias HTTP opcional `.well-known/odkn.json`) conforme al ejemplo normativo de §2 (`schema_version`, `generated_at`, `concepts[]` con `concept_id`, `access`, `policy`, `origins` y `attestations[]` incluyendo `kind`, `path`, `sha256` y `attestation_roles[]`).
   * *Por qué:* Formalizar el inventario de descubrimiento offline y web sin dispersar archivos raíz en Git.
4. **`usecases/odkn/schema/odkn-attestation.schema.json` (Modificar):**
   * *Qué:* Extender el esquema de atestaciones para aceptar sobres multi-firma de Capa 2 y Capa 3 bajo `conceptAttestationFile` con `predicateType` `https://odkn.org/attestation/access/v0.3` y `https://odkn.org/attestation/policy/v0.3`, incluyendo `attestation_role` (`custodian | curator | observer`) y `artifact_kind`, además de las nuevas claves del predicado de `snapshotAttestationFile` (`manifest_sha256`, `access_files`, `policy_files`, `access_attestations`, `policy_attestations`).
   * *Por qué:* Mantener la validación JSON Schema alineada con los sobres DSSE independientes y el anclaje anti-rollback.
5. **`usecases/odkn/README.md` (Modificar):**
   * *Qué:* Añadir sección normativa de la arquitectura en 3 capas, registrar los nuevos ADRs (convención `.odkn/` con `.odkn/manifest.json` y `.well-known/odkn.json`, sobres DSSE independientes con `attestation_role`, `wrapper_provenance` y controles `cli-sandbox`, precedencia federada `custodian > curator > observer`, degradación graciosa por capa, ADR D6 para ODRL JSON-LD y contrato HTTP RFC 9457) y añadir a la tabla de diagnósticos `ODKN-E009`, `ODKN-E010`, `ODKN-W011`, `ODKN-W012` y `ODKN-RT001`..`ODKN-RT003`.
   * *Por qué:* Mantener la especificación normativa ODKN sincronizada con los esquemas y el validador sin colisionar con `ODKN-W009` ni `ODKN-W010`.
6. **`usecases/odkn/samples/lapaz_movilidad/.odkn/access/datasets/rutas-puma.access.json` (Crear), `usecases/odkn/samples/lapaz_movilidad/.odkn/policy/datasets/rutas-puma.policy.json` (Crear) y `usecases/odkn/samples/lapaz_movilidad/.odkn/policy/datasets/rutas-puma.odrl.jsonld` (Crear):**
   * *Qué:* Crear una muestra de referencia `L0` (`tabular-descriptor` referenciando `https://datos.lapaz.bo/dataset/rutas-transporte/rutas-frecuencias.parquet` y `datasets/rutas-puma.odcs.yaml` de [`datasets/rutas-puma.md`](../../usecases/odkn/samples/lapaz_movilidad/datasets/rutas-puma.md)), pistas de gobernanza y política W3C ODRL 2.2 + DPV 2.1 JSON-LD válida, sin editar `datasets/rutas-puma.md`.
   * *Por qué:* Proveer un caso de referencia que demuestre el acople de Capas 2 y 3 sobre un concepto existente sin alterar ni re-firmar su `.md`.

*Checkpoint de cierre de Fase 1:* Validar los 3 artefactos de muestra contra los 3 nuevos esquemas JSON y ejecutar `go test ./...` en `usecases/odkn/go/` confirmando cero regresiones en `lapaz_movilidad`.

### Fase 2 — Validación Offline, Sobres DSSE Independientes, Manifiesto, `odkn mcp` y Skill

7. **`usecases/odkn/go/pkg/odkn/models.go` (Modificar) y `usecases/odkn/go/pkg/odkn/access_governance.go` (Crear):**
   * *Qué:* En `models.go`, añadir `Custodians map[string]string` (`yaml:"custodians,omitempty" json:"custodians,omitempty"`) a `NodeTrustConfig`. En `access_governance.go`, definir los tipos Go `AccessDescriptor`, `AccessResource`, `ArgvTemplateItem`, `GovernanceHint`, `ClientGuardrails`, `EnforcementContract`, `Manifest`, `ManifestConcept`, `AttestationRole` (`custodian | curator | observer`), `WrapperProvenance` (`official-custodian | third-party-adapter`) y las constantes de rol en `roles[]` (`ops_signer`, `governance_signer`, `cli_executor_signer`).
   * *Por qué:* Unificar el modelo de datos y el mapeo `publisher -> custodian_id` entre `pkg/validator`, `pkg/attestation`, `pkg/mcp` y `cmd/odkn`.
8. **`usecases/odkn/go/pkg/providers/predicates_access_governance.go` (Crear):**
   * *Qué:* Definir las constantes `PredicateAccessV03 = "https://odkn.org/attestation/access/v0.3"` y `PredicatePolicyV03 = "https://odkn.org/attestation/policy/v0.3"`.
   * *Por qué:* Mantener todas las URIs `predicateType` centralizadas en `pkg/providers` junto a `PredicateConceptV03` y `PredicateSnapshotV03`.
9. **`usecases/odkn/go/pkg/validator/validator.go` (Modificar) y `usecases/odkn/go/pkg/validator/access_governance.go` (Crear):**
   * *Qué:* En `validator.go`, añadir `AccessSchemaPath`, `PolicySchemaPath` y `ManifestSchemaPath` a `validator.Options`, evitar el retorno temprano de `validateConcept` cuando falta `x-odkn` pero existen artefactos en `.odkn/{access,policy}/`, e invocar el validador de Capas 2 y 3. En `access_governance.go`, implementar: (a) descubrimiento por convención de `.odkn/access/<concept_id>.access.json` y `.odkn/policy/<concept_id>.policy.json`, (b) detección de descriptores huérfanos sin `<concept_id>.md` (`ODKN-E003`, `ORPHAN_DESCRIPTOR`), (c) validación JSON Schema opcional cuando se proveen las rutas de esquema y validación semántica obligatoria siempre activa (`ODKN-E003` normalizando `distribution_ref`/`contract_ref` vía `resolveBundlePath` y verificando `odrl_policy_ref.path` bajo `.odkn/policy/`, `ODKN-E005` para `sha256` de `.odrl.jsonld`, `ODKN-E009` para `authoritative != false`, `ODKN-E010` para claves prohibidas y regla `"--"` en `argv_template[]`, y avisos `ODKN-W011` y `ODKN-W012`), y (d) validación de `.odkn/manifest.json` si existe.
   * *Por qué:* Ejecutar validación offline determinista de Capas 2 y 3 sin romper conceptos que solo usan OKF v0.3 ni usar `//go:embed` fuera del módulo Go.
10. **`usecases/odkn/go/pkg/attestation/attestation.go` (Modificar) y `usecases/odkn/go/pkg/packager/packager.go` (Modificar):**
    * *Qué:* En `attestation.go`: (a) añadir `SignAccessEd25519(bundleRoot, conceptID string, opts SignArtifactOptions) (string, error)` y `SignPolicyEd25519(...)` emitiendo sobres multi-firma `odkn.ConceptAttestationFile` en `.odkn/attestations/{access,policy}/<concept_id>.sig.json`, (b) ampliar `VerifyResult` con `AccessReports map[string]*odkn.VerificationReport`, `PolicyReports map[string]*odkn.VerificationReport` y `DegradedLayers map[string]map[string]string`, (c) validar `attestation_role: custodian` extrayendo `x-odkn.metadata[].publisher` (`ref` con fallback a `name`) y comparando `AttributionResult.SubjectID` contra `NodeTrustConfig.Custodians[publisherKey]` (`ODKN-E007` / `AUTHORITY_CLAIM_UNAUTHORIZED`), manteniendo `roles[]` como lista plana (`ODKN-W010` en `discovery`, `ODKN-E007` en `production`/`regulated`), (d) implementar degradación graciosa por capa ante revocación parcial, y (e) añadir `GenerateManifest(bundleFS fs.FS, now time.Time) ([]byte, error)` y extender `SignSnapshotEd25519` + `VerifyBundleFS` para anclar y verificar `manifest_sha256`, `access_files`, `policy_files`, `access_attestations` y `policy_attestations` en `snapshot.sig.json`. En `packager.go`, añadir `ManifestBytes []byte` a `PackOptions` e inyectar `.odkn/manifest.json` en `PackBundleTarGz` sin mutar el directorio fuente.
    * *Por qué:* Concentrar la lógica criptográfica y de generación de manifiesto en `pkg/attestation` y permitir que `odkn pack` empaquete `.odkn/manifest.json` incluso en modo sin firma.
11. **`usecases/odkn/go/pkg/mcp/server.go` (Modificar) y `usecases/odkn/go/cmd/odkn/main.go` (Modificar):**
    * *Qué:* En `mcp/server.go`, precargar en `cachedConcept` durante `reload()` los descriptores de acceso, pistas de gobernanza, `range_probes` y `degraded_layers`; ampliar `get_concept` con `degraded_layers` y exponer `get_access_descriptor` y `get_governance_hint` según los payloads y reglas de `passesMinTrust` de §3.3 (error JSON-RPC `-32000` si falta o falla, sin banderas ejecutables). En `cmd/odkn/main.go`: (a) añadir flags `--access-schema`, `--policy-schema` y `--manifest-schema` a `newValidateCmd()`, (b) añadir el subcomando `odkn verify <bundle-path> --concept <id> --min-trust <p> --trust-config <f> --json` con la salida JSON y códigos de salida `0`/`1`/`2` definidos en §3.2, y (c) invocar `attestation.GenerateManifest` en `newPackCmd()` pasando `ManifestBytes` a `PackBundleTarGz`.
    * *Por qué:* Entregar metadatos verificados desde el servidor MCP offline (manteniendo `<10 ms` en caché caliente Nivel 1) y proveer una frontera IPC directa fuera del contexto LLM para consumidores no-Go.
12. **`usecases/odkn/go/pkg/validator/access_governance_test.go` (Crear), `usecases/odkn/go/pkg/attestation/attestation_test.go` (Modificar), `usecases/odkn/go/pkg/mcp/server_test.go` (Modificar) y `usecases/odkn/go/cmd/odkn/main_test.go` (Crear):**
    * *Qué:* Añadir pruebas unitarias y de regresión cubriendo: descubrimiento por convención sin modificar `.md`, descriptores huérfanos (`ODKN-E003` / `ORPHAN_DESCRIPTOR`), `distribution_ref` y `contract_ref` normalizado vía `resolveBundlePath`, divergencia de `sha256` en `.odrl.jsonld` (`ODKN-E005`), manipulación y suplantación de `attestation_role: custodian` (`ODKN-E007` / `AUTHORITY_CLAIM_UNAUTHORIZED`), degradación graciosa y aviso `degraded_layers` en `get_concept`, `authoritative: true` (`ODKN-E009`), claves prohibidas, `oci-ro` sin `container_image_digest` y regla `"--"` en `cli-sandbox` (`ODKN-E010`), avisos `ODKN-W011` y `ODKN-W012`, validación de `.odkn/manifest.json` contra `odkn-manifest.schema.json` y anclaje en `snapshot.sig.json`, códigos de salida `0`/`1`/`2` y JSON de `odkn verify`, y benchmark `<10 ms` en caché caliente Nivel 1 para `get_access_descriptor` y `get_governance_hint`.
    * *Por qué:* Verificar mediante `go test -race -cover ./...` los controles offline de `pkg/validator`, `pkg/attestation`, `pkg/mcp` y `cmd/odkn` listados en esta fase.
13. **`skills/odkn-consume/SKILL.md` (Modificar):**
    * *Qué:* Documentar el consumo de `get_access_descriptor`, `get_governance_hint` y `.odkn/manifest.json`: distinguir `attestation_role` (`custodian` vs `curator`/`observer`) y `wrapper_provenance` (`official-custodian` vs `third-party-adapter`), aplicar precedencia `custodian > curator > observer` y *most-restrictive-wins* en `client_guardrails`, evaluar `client_guardrails` en *fail-closed* incluso en `L0`, respetar degradación graciosa por capa, no confiar en veredictos mediados por LLM para `cli-sandbox`, tratar salidas como `untrusted_data`, e interpretar respuestas `401`/`403`/`428` RFC 9457.
    * *Por qué:* Actualizar las instrucciones operativas de los agentes consumidores con las reglas de autoridad, precedencia y seguridad de las 3 capas.

*Checkpoint de cierre de Fase 2:* Ejecutar `CGO_ENABLED=0 go build ./cmd/odkn` y `go test -race -cover ./...` en `usecases/odkn/go/` confirmando compilación estática limpia, cero data races y presupuesto `<10 ms` en caché caliente Nivel 1.
