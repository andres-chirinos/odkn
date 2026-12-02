# Firmas Criptográficas para Conceptos, Revisiones y Datos en ODKN (v0.3)

*   **Author:** andreschirinos
*   **Status:** Proposed
*   **Date:** 2026-12-02

--------------------------------------------------------------------------------

## Overview

Open Knowledge Format (OKF v0.3) y el perfil Open Data Knowledge Network (ODKN v0.2) documentan datasets y APIs de portales públicos en repositorios Git sin requerir permisos de escritura ni cambios en los servidores de origen. Este diseño define la evolución hacia **ODKN v0.3** como base normativa y plan de implementación sobre un módulo y binario estático independiente en Go en `usecases/odkn/go/` (`go.mod`, binario `odkn`, sin dependencias de Python ni de `google-adk`/BigQuery). Esta decisión revierte ADR `D9` de [`usecases/odkn/README.md`](../../usecases/odkn/README.md) y se estructura en dos fases:

1. **Fase 1 — Preparación estructural (`v0.2`, Hito A):** Retirar el estado mutable de monitoreo (`x-odkn.drift`) fuera del frontmatter YAML de los conceptos `.md` hacia la rama huérfana dedicada `refs/heads/odkn-drift` (materializada en `.odkn/drift/` al empaquetar), actualizar ADRs `D9`/`D10` y §9 en `usecases/odkn/README.md`, y aplicar tres parches mínimos de higiene en `src/reference_agent/` (implementación de referencia Python de OKF en el monorepo: rechazo de claves YAML duplicadas en `document.py` manteniendo `PyYAML`, y filtro de rutas ocultas `.odkn/` en `index.py` y `viewer/generator.py`).
2. **Fase 2 — Capa criptográfica y proveedores W3C extensibles (`v0.3`):**
   * **ODKN v0.3 Core (Hito B):** Sobres individuales multi-firma en `.odkn/attestations/concepts/<concept_id>.sig.json`, firma raíz de `index.md` (`index.sig.json`) y snapshot anti-rollback (`snapshot.sig.json` emitido en empaquetado/release), motor extensible de proveedores normalizado a **W3C Controlled Identifiers (CID) v1.0** con caché offline de revocación (**W3C Bitstring Status List v1.0**), arranque `odkn trust init` anclado a un `root.json` TUF M-de-N (~2 KB, cero proveedores embebidos), dos proveedores base (`localpubkey` y `github` vía `sigstore-go`) y servidor MCP offline en Go (presupuesto `<10 ms` en caliente).
   * **Perfiles de Extensión Institucional v0.3 (Hito C):** Proveedores `firmadigital.bo` (ADSIB X.509 + RFC 3161 + CRL/CRLite), `oidcsession` (`ciudadaniadigital.bo` / Keycloak mediante OID4VCI `vc+jwt` o llave efímera con `cnf.jwk` + TSA RFC 3161 / Rekor v2), `did-webvh` (método `did:webvh` v1.0), lockfile `gittuf` compilado mediante submódulo CI independiente (`usecases/odkn/go/tools/gittuf-compiler/go.mod`) y pruebas de origen offline en `.odkn/origins/`.

## The Problem

Los controles de ODKN v0.2 (`ODKN-E005` para `sha256` local, `ODKN-W006` para alertas de cambios sin revalidación humana y ADR `D10` que prohíbe a CI mutar `verified[]` o `stale_after`) evitan promociones accidentales de confianza, pero dejan cuatro brechas estructurales:

1. **Identidad y autoría no verificables:** En OKF v0.3, `verified: [{ by: "human:<id>", at: "..." }]` es texto plano dentro del YAML. Cualquier commit o Pull Request con acceso de escritura puede declarar una revisión humana inexistente y actualizar el `sha256` de un contrato alterado.
2. **Colisión física entre monitoreo CI y firma de conceptos:** En ODKN v0.2 (`usecases/odkn/README.md` §5.5 y `odkn-frontmatter.schema.json`), `x-odkn.drift` vive dentro del frontmatter del `.md`. Cada ejecución programada de `odkn check-drift` modifica el `.md`, rompiendo cualquier firma sobre bytes crudos y generando commits automáticos en `main` que chocan con protección de rama.
3. **Heterogeneidad institucional de identidad:** Los municipios y equipos cívicos en LATAM rara vez operan una única PKI o proveedor OIDC. Un actor puede firmar con `firmadigital.bo` (Agencia para el Desarrollo de la Sociedad de la Información en Bolivia, ADSIB, X.509), otro con `ciudadaniadigital.bo` o un realm Keycloak institucional (OIDC / llaves de sesión), otro con `github` o con una llave pública Ed25519/SSH directa. Sin una interfaz extensible basada en estándares W3C, cada nodo consumidor no puede decidir en qué proveedores confiar ni consultar offline si una firma sigue vigente, venció o fue anulada.
4. **Confusión entre curación narrativa, observación externa y autenticidad del dato:** En portales CKAN sin cooperación (ADR `D2`), un observador cívico o pipeline CI puede constatar qué bytes observó en una fecha, pero esa constatación no equivale a una firma emitida por el publicador origen.

## Goals

*   **Separar estado mutable de capa curada (v0.2):** Extraer `x-odkn.drift` del frontmatter `.md` hacia `refs/heads/odkn-drift` (materializada en `.odkn/drift/` por `odkn pack`), añadir detección de claves duplicadas en `src/reference_agent/bundle/document.py` sin romper paridad YAML 1.1, y excluir rutas ocultas (`.odkn/`) de `index.py` y `viewer/generator.py`.
*   **Autenticar conceptos, contratos locales e `index.md` sin mutar `.md` ni serializar PRs (v0.3 Core):** Emitir sobres individuales multi-firma en `.odkn/attestations/concepts/<concept_id>.sig.json` en plano PR (sin conflictos de merge entre PRs de conceptos distintos), firma sobre `index.md` raíz (`index.sig.json`) y sellado de inventario anti-rollback (`snapshot.sig.json`) en `odkn pack` / pipeline de release.
*   **Habilitar proveedores de verificación W3C extensibles bajo política local del nodo:** Unificar proveedores bajo **W3C CID v1.0** con frontera de confianza estricta (`.odkn/trust/` como caché no confiable; confianza local en `~/.config/odkn/trust_providers.yaml`), frescura basada exclusivamente en timestamps firmados y caché offline de revocación/suspensión mediante **W3C Bitstring Status List v1.0** + CRL/CRLite.
*   **Mantener compatibilidad estricta con OKF v0.3 §5.3 y §11.2 (presupuesto `<10 ms` en caliente):** Conservar `trust_tier` fiel a OKF §5.3 (`unverified | machine-confirmed | human-reviewed` + `is_stale`) junto a campos ortogonales `crypto_tier`, `crypto_verified`, `verified_attributions[]` y `origin_verified`, verificar offline en memoria con expiración `recheck_at`, y mantener un binario `odkn` liviano aislando `gittuf` a un submódulo CI separado.

## Non-Goals

*   **No diseñar un canonicalizador YAML+Markdown propietario:** Las firmas cubren bytes crudos de `.md` y assets locales (normalizados a LF vía `.gitattributes`); toda edición a un `.md` firmado exige re-firma.
*   **No exigir cooperación ni PKI a portales CKAN:** Ningún portal público queda obligado a desplegar OCI, RFC 9421, OIDC ni tokens USB para que un bundle ODKN sea válido.
*   **No ejecutar subprocesos CLI ni tráfico de red en runtime MCP ni `odkn validate --verify`:** La verificación offline opera en memoria en Go sin invocar binarios externos (`git`, `gittuf`, `cosign`, `gpg`) ni realizar consultas HTTP/OCSP.
*   **No replicar datasets crudos multi-GB en Git:** `ODKN-E006` aplica únicamente a `metadata[]` y `contracts[]`; archivar datos crudos en `status: deprecated` es opt-in y acotado a `<= 10 MiB` bajo lista blanca SPDX redistribuible y bloqueo PII/IPI.
*   **No rechazar conceptos sin firma por defecto:** Los lectores base OKF v0.3 siguen consumiendo bundles comunitarios sin firma.

## Normative Glossary

| Término / Sigla | Definición operativa en ODKN v0.3 |
| :--- | :--- |
| **W3C CID v1.0** | *Controlled Identifiers v1.0* (W3C Rec. 15 de mayo de 2025). Formato JSON estándar para describir métodos de verificación criptográfica (`verificationMethod`, `assertionMethod`) de un proveedor. |
| **W3C Bitstring Status List v1.0** | (W3C Rec. 15 de mayo de 2025). Credencial firmada que transporta un mapa de bits comprimido en GZIP+base64url para consultar revocación o suspensión de firmas offline en $O(1)$. |
| **DSSE v1.0** | *Dead Simple Signing Envelope*: sobre JSON ligero para firmar payloads `in-toto Statement v1` con *Pre-Authentication Encoding* (PAE). |
| **TUF** | *The Update Framework*: marco criptográfico de rotación y delegación de llaves raíz (`root.json`, `timestamp.json`) resistente a compromiso de espejo. |
| **TSA / EKU** | *Time-Stamping Authority* (RFC 3161): autoridad que emite sellos de tiempo firmados con *Extended Key Usage* (`ExtKeyUsageTimeStamping`). |
| **TOFU** | *Trust On First Use*: aceptar sin verificación previa una llave recibida en el primer contacto de red (prohibido en `odkn trust init`). |
| **TCB** | *Trusted Computing Base*: conjunto mínimo de código y dependencias del que depende la seguridad del verificador offline. |
| **SSRF / TOCTOU** | *Server-Side Request Forgery* / *Time-of-Check to Time-of-Use* (ej. *DNS rebinding* entre resolución DNS y `connect()`). |
| **CRLite** | Filtro compacto (cascada de filtros Bloom) de revocación X.509 verificable offline como alternativa ligera a CRLs extensas. |
| **tlog-tiles** | Formato estático en mosaicos (*tiles*) para logs de transparencia verificables offline (usado por Rekor v2 / Tessera). |
| **RSL** | *Reference State Log* de `gittuf`: bitácora firmada de transiciones de referencias Git. |
| **ADSIB / QSeal** | ADSIB: Agencia para el Desarrollo de la Sociedad de la Información en Bolivia (CA raíz de `firmadigital.bo`). QSeal: Sello Electrónico Cualificado bajo eIDAS 2.0 (UE). |
| **OID4VCI** | *OpenID for Verifiable Credential Issuance*: protocolo OIDC empleado por `oidcsession` para emitir credenciales `vc+jwt`. |
| **RE2-safe** | Expresiones regulares compatibles con el motor lineal RE2 de Go (sin *lookaheads*, *lookbehinds* ni *backreferences*). |
| **IPI** | *Inyección Indirecta de Prompts*: caracteres Unicode ocultos (`U+E0000–U+E007F`), control direccional bidi o comentarios HTML maliciosos en Markdown/metadatos dirigidos a agentes IA. |
| **`observed_only` / `urn:odkn:*`** | `observed_only`: atestación de curación sobre un portal externo sin firma de origen. `urn:odkn:*`: identificadores lógicos abstractos excluidos de `subject[]` porque no corresponden a archivos verificables en disco. |
| **SCITT** | *Supply Chain Integrity, Transparency, and Trust* (IETF RFC 9942 / 9943): arquitectura COSE de recibos de transparencia (diferida a mejoras futuras). |

## Critical User Journeys (CUJs)

### CUJ 1: Curador cívico firma en paralelo en un PR y un nodo MCP verifica offline

*   **Given**: Un repositorio bundle OKF/ODKN v0.2 con `refs/heads/odkn-drift` separado de `main`, un concepto `.md` cuya revisión humana ya fue registrada en `verified[]` (`verified[].at >= generated.at`), un revisor con llave Ed25519/SSH fijada en `~/.config/odkn/trust_providers.yaml` (rol `concept_signer`) y el binario local `odkn` ejecutando `odkn mcp serve`.
*   **When**: El revisor aprueba un Pull Request ejecutando `odkn sign --pr` (una sola sesión de firma que emite únicamente sobres individuales en `.odkn/attestations/concepts/<concept_id>.sig.json`, sin tocar `index.sig.json` ni `snapshot.sig.json` para evitar conflictos entre PRs de conceptos distintos) y un agente consulta el concepto vía MCP.
*   **Then**: Ningún `.md` se modifica tras la firma; el servidor MCP verifica en memoria (presupuesto `<10 ms` en caliente) sin llamadas de red y retorna `trust_tier: human-reviewed`, `crypto_tier: human-signed`, `crypto_verified: true`, `verified_attributions` con el proveedor/identidad y `origin_verified: false`.

### CUJ 2: Monitoreo nocturno `odkn check-drift` en rama `refs/heads/odkn-drift` sin romper firmas ni `main`

*   **Given**: Un concepto `status: stable` con firma vigente en `main`, contrato `odcs.yaml` (*Open Data Contract Standard*) y una URL `ref:` HTTPS hacia un CSV/Parquet en un portal CKAN externo que agrega nuevas filas válidas semanalmente.
*   **When**: El workflow CI ejecuta `odkn check-drift` con validación SSRF en `net.Dialer.Control` y lectura acotada por `Range` (footer Parquet en dos pasos desde los últimos 8 bytes o cabecera CSV, con corte `io.LimitReader` si el servidor ignora `Range` y responde `200 OK`).
*   **Then**: El estado observado (`status: "ok"`, `target_sha256` o `probe_sha256`) y el latido `_run.json` se escriben únicamente en la rama huérfana `refs/heads/odkn-drift`; `main` no recibe commits automáticos y las firmas de conceptos y assets en `main` permanecen válidas.

### CUJ 3: Firma institucional o por llave de sesión (`firmadigital.bo` / `oidcsession`) verificada offline

*   **Given**: Un operador inicializó el catálogo con `odkn trust init` (verificando el manifiesto remoto contra el `root.json` TUF M-de-N embebido, o `--root-file`/`--root-sha256` en un registro propio) y habilitó el proveedor en `~/.config/odkn/trust_providers.yaml`. Una institución firma un concepto con `firmadigital.bo` (X.509 ADSIB) o con llave efímera OIDC vinculada por `cnf.jwk` / certificado Fulcio + sello TSA RFC 3161 (`ExtKeyUsageTimeStamping`), y publica los datos con prueba de origen en OCI v1.1.1 o RFC 9421 + `Repr-Digest`.
*   **When**: El nodo sincroniza fuera de banda con `odkn trust sync` (descargando documentos W3C CID v1.0, W3C Bitstring Status List v1.0 firmados, CRLs/CRLite y pruebas `.odkn/origins/`) y consulta el concepto offline vía MCP.
*   **Then**: El verificador comprueba sin red los timestamps firmados y la revocación (`status: "valid"`), acredita `crypto_tier: institution-signed` según el criterio institucional del proveedor confiado por el nodo, y reporta `origin_verified: true` por separado (verificando que `target_ref` y `subject_digest` coincidan con el concepto).

### CUJ 4: Detección de firma alterada (`ODKN-E007`), rollback (`snapshot.sig.json`) y *signature stripping* (`ODKN-E008`)

*   **Given**: Dos bundles distribuidos como tarballs sin `.git/` (preservando `.odkn/`): (A) un bundle con `trust_policy: "gradual"` que contiene un concepto sin firma (`verified: [{ by: "human:ana", at: "..." }]`) y un concepto cuyo `odcs.yaml` fue alterado tras firmarse; y (B) un bundle con `index.sig.json` (`trust_policy: "signed-required"`) y `snapshot.sig.json` cuyo sobre de un concepto fue borrado o revertido a una generación anterior.
*   **When**: Un consumidor ejecuta `odkn validate --verify` y consulta MCP con `--min-trust production`.
*   **Then**: En (A), el concepto sin firma sigue siendo legible bajo OKF v0.3 con `trust_tier: human-reviewed`, `crypto_tier: unsigned`, `crypto_verified: false` (filtrado por `--min-trust production`), mientras el concepto con `odcs.yaml` alterado dispara error duro invariante `ODKN-E007` (`SIG_ASSET_MISMATCH`); en (B), la ausencia del sobre dispara `ODKN-E008` (`ATTESTATION_MISSING_STRICT`) y la restauración de un par antiguo dispara `ODKN-E007` (`SIG_ROLLBACK_DETECTED`).

## Technical Plan (Architecture)

El siguiente diagrama muestra la separación entre la rama curada (`main`), el monitoreo automatizado (`refs/heads/odkn-drift`), la política local del nodo (`~/.config/odkn/trust_providers.yaml`) y el runtime offline en Go (`usecases/odkn/go/`). Conforme a OKF §3.2 ([`SPEC.md#L115`](../../SPEC.md#L115)), los directorios con prefijo `.` (`.odkn/`) quedan excluidos del árbol de conceptos en `validate.py` y `scan.py`.

```mermaid
flowchart LR
    subgraph MainBranch["Rama main (Curación Humana y Firmas)"]
        Idx["index.md raíz (x-odkn.did, prefixes, trust_policy)"]
        MD["Conceptos .md (bytes LF inmutables tras firma)"]
        Assets["Assets locales (odcs.yaml, openapi.yaml)"]
        IdxSig[".odkn/attestations/index.sig.json"]
        Att[".odkn/attestations/concepts/<concept_id>.sig.json"]
        Origins[".odkn/origins/<concept_id>.origin.json"]
        Trust[".odkn/trust/ (caché offline no confiable: CID, status, lock)"]
        MD -->|"path: + sha256 (ODKN-E005)"| Assets
        Att -->|"subject[] sha256"| MD
        Att -->|"subject[] sha256"| Assets
        IdxSig -->|"firma index.md"| Idx
    end

    subgraph DriftBranch["Rama refs/heads/odkn-drift (Monitoreo CI)"]
        DriftFiles["<concept_id>.json + _run.json"]
    end

    subgraph Providers["Proveedores Remotos y Sync Out-of-Band (odkn trust sync)"]
        W3C["W3C CID v1.0 (github, firmadigital.bo, oidcsession, did-webvh)"]
        StatusSrc["W3C Bitstring Status List v1.0 + CRL/CRLite + TUF"]
        GittufCI["tools/gittuf-compiler (submódulo Go CI) -> policy.lock.dsse.json"]
        OriginSrc["Publicador cooperativo (OCI v1.1.1 / RFC 9421+9530)"]
    end

    subgraph NodeTrust["Política Local del Nodo"]
        NodeCfg["~/.config/odkn/trust_providers.yaml + localpubkey + TUF root local"]
    end

    subgraph Consumers["Runtime Go Offline (usecases/odkn/go/)"]
        Pack["odkn pack (emite snapshot.sig.json; tar/zip/OCI sin symlinks)"]
        Val["odkn validate --verify (ODKN-E001..E008)"]
        MCP["Servidor MCP stdio (<10 ms en caliente, cache LRU + recheck_at)"]
    end

    W3C -->|"caché offline"| Trust
    StatusSrc -->|"caché offline"| Trust
    GittufCI -->|"lockfile plano"| Trust
    OriginSrc -->|"prueba detached"| Origins
    DriftBranch -->|"materializa en .odkn/drift/"| Pack
    MainBranch --> Pack
    MainBranch -.->|"clon Git local"| Val
    MainBranch -.->|"clon Git local"| MCP
    Pack --> Val
    Pack --> MCP
    NodeCfg --> Val
    NodeCfg --> MCP
```

### 1. Fase 1 (v0.2, Hito A): Externalización de `drift`, paridad YAML e higiene de dotfiles

#### 1.1 Rama huérfana dedicada `refs/heads/odkn-drift` y materialización en `.odkn/drift/`

* Se retira `x-odkn.drift` y `driftState` de [`usecases/odkn/README.md`](../../usecases/odkn/README.md), `usecases/odkn/schema/odkn-frontmatter.schema.json` y `usecases/odkn/samples/lapaz_movilidad/datasets/rutas-puma.md` (frontmatter y prosa de cuerpo), y se actualizan §9 y los ADRs `D9`/`D10` en `usecases/odkn/README.md`.
* El workflow CI `odkn check-drift` escribe exclusivamente en la rama huérfana estándar `refs/heads/odkn-drift` (clonable por defecto con `git fetch`), manteniendo `main` libre de commits automáticos y compatible con protección de rama, `gittuf` y SLSA Source Track.
* `refs/heads/odkn-drift` contiene un archivo de latido global `_run.json` (`run_at`, `git_main_sha`, `concepts_checked`, `drifted_count`, `error_count`) y un archivo por concepto `<concept_id>.json` (JSON determinista con claves ordenadas, indentación de 2 espacios, `SetEscapeHTML(false)` y `\n` final, sin RFC 8785 JCS) actualizado solo cuando cambian estado o digests. Soporta múltiples distribuciones mediante `distributions[]` (`target_ref`, `target_sha256`, `probe_sha256`, `etag`, `range_probe`).
* **Regla determinista de `status` y lectura `Range`:**
  * `drifted`: se dispara únicamente ante ruptura de contrato/esquema (columnas eliminadas o cambios incompatibles de tipo frente a `odcs.yaml`, o rutas/esquemas eliminados frente a `openapi.yaml`).
  * `ok`: una actualización semanal válida actualiza `target_sha256` (descarga completa) o `probe_sha256` dejando `target_sha256: null` (lectura parcial `Range`). Para Parquet, `odkn check-drift` lee los últimos 8 bytes (`footer_len` + `PAR1`) y emite un segundo `Range` exacto acotado a `4 MiB`; para CSV lee los primeros `64 KiB`. Si el portal ignora `Range` y responde `200 OK`, `io.LimitReader` corta de forma segura al límite configurado.
  * `network_error`: fallos HTTP 4xx/5xx o de red.
  * `skipped_deprecated`: conceptos con `status: deprecated`.
* `odkn pack` fusiona `main` + `refs/heads/odkn-drift` bajo `.odkn/drift/` al construir tarballs, zips o artefactos OCI; en clones Git locales, `odkn trust sync` materializa `refs/heads/odkn-drift` en `.odkn/drift/` (ignorado en `.gitignore` de `main`) para que `odkn mcp serve` y `odkn validate` operen offline sin leer `.git/` ni invocar subprocesos `git`.
* Bundles heredados con `x-odkn.drift` en frontmatter `.md` emiten `ODKN-W007` sin romper la lectura base OKF v0.3.
* **Normalización de saltos de línea:** Todo bundle ODKN v0.3 incluye `.gitattributes` normativo (`*.md text eol=lf`, `*.yaml text eol=lf`, `*.json text eol=lf`) para impedir que `core.autocrlf=true` en Windows invalide firmas sobre bytes crudos.

#### 1.2 Paridad YAML (`1.1 ∩ 1.2`) en `document.py` (Python) y `go.yaml.in/yaml/v3` (Go)

* `src/reference_agent/bundle/document.py` permanece sobre `PyYAML` (`_Loader` YAML 1.1 con resolver `timestamp` desactivado), añadiendo únicamente el método `construct_mapping` de 8 líneas de `skills/okf-generate/scripts/validate.py#L84-L91` sobre `_Loader`, lanzando `OKFDocumentError` directamente (sin subclasear `yaml.YAMLError` para no ser reenvuelto en `document.py#L138`).
* `usecases/odkn/go/pkg/okf` emplea `go.yaml.in/yaml/v3` (fork mantenido, no `gopkg.in/yaml.v3` archivado) sobre `yaml.Node`: recorre explícitamente cada `yaml.MappingNode` para rechazar claves duplicadas, extrae escalares `!!timestamp` directamente desde `node.Value` como `string` (igualando `validate.py#L94-L97` y `document.py#L36-L39`), y emite un aviso de linter ante escalares sin comillas del subconjunto ambiguo YAML 1.1 vs 1.2 (`yes/no/on/off/y/n`, octales `0[0-7]+`). La paridad cross-language se mide sobre un **corpus *golden* en el subconjunto portable YAML 1.1 ∩ 1.2** compartido con `validate.py`.
* La validación JSON Schema Draft 2020-12 usa `santhosh-tekuri/jsonschema/v6` con `Compiler.AssertFormat()` habilitado (compatible porque todos los esquemas ODKN son RE2-safe). La validación SHACL de proyecciones DCAT-AP 3.0.1 se delega explícitamente a CI (`pyshacl` / EU Testbed).

#### 1.3 Filtro completo de rutas ocultas (OKF §3.2)

* Se corrige `src/reference_agent/bundle/index.py` en **dos puntos**: `_directories_to_index()` (`L69-L70`: omitir cualquier ruta con segmento que comience con `.`) y `regenerate_indexes()` (`L101`: omitir cualquier `child.name.startswith(".")`), además de `src/reference_agent/viewer/generator.py#L113-L116`, igualando `validate.py#L263-L264` y `scan.py#L276-L277`.

### 2. Fase 2 (v0.3): Sobres Multi-Firma, Plano Snapshot, Proveedores W3C CID y Contrato MCP

#### 2.1 Sobres individuales multi-firma (`.odkn/attestations/concepts/`), `index.sig.json` y `snapshot.sig.json`

* **Sin `batches/` y con soporte de co-firmas heterogéneas:** Cada concepto firmado tiene un único archivo `.odkn/attestations/concepts/<concept_id>.sig.json` con un contenedor de nivel superior que admite una o varias atestaciones de distintos proveedores (p. ej. `github` + `firmadigital.bo`):

```json
{
  "schema_version": "0.3",
  "concept_id": "datasets/rutas-puma",
  "attestations": [
    {
      "provider_id": "localpubkey",
      "mediaType": "application/vnd.dsse.envelope.v1+json",
      "envelope": { "payloadType": "application/vnd.in-toto+json", "payload": "...", "signatures": [] },
      "tsa_token": null,
      "rekor_entry": null
    }
  ]
}
```

* **MIME types normativos en `mediaType`:** `application/vnd.dsse.envelope.v1+json` (DSSE v1.0 sobre `in-toto Statement v1`, `predicateType: "https://odkn.org/attestation/v0.3"`), `application/vnd.dev.sigstore.bundle.v0.3+json` (Sigstore Bundle v0.3) y `application/vc+jwt` (W3C VC-JOSE-COSE, campo `"jwt": "<compact-jws>"`). La presencia de archivos hermanos `<concept_id>.*.json` o colisiones *case-insensitive* dispara `ODKN-E007` (`SIG_DUPLICATE_ENVELOPE`).
* **Contenido del `predicate` (`https://odkn.org/attestation/v0.3`):** `subject[]` lista exclusivamente el `.md` y **todos** sus assets locales declarados con `path:` como rutas relativas POSIX **sin `/` inicial** (p. ej. `datasets/rutas-puma.md`, `datasets/rutas-puma.odcs.yaml`, con `digest.sha256`; nunca `urn:odkn:*` ni digests de distribuciones remotas mutables en atestaciones `observed_only`). Omitir un asset `path:` declarado en el `.md` dispara `ODKN-E007` (`SIG_ASSET_OMITTED`). El `predicate` incluye `signed_at`, `provider_id`, `generation >= 1` y `supersedes_digest` (SHA-256 del sobre previo del mismo par `(concept_id, provider_id)`, o `null` en la primera firma), manteniendo cadenas independientes por proveedor en co-firmas.
* **Desacoplamiento Plano PR vs. Plano Release (sin conflictos de merge entre PRs de conceptos distintos + protección anti-rollback en tarballs):**
  1. **Plano PR (`odkn sign --pr`):** Detecta conceptos modificados vía `git diff`, abre una única sesión de firma y escribe **únicamente** `.odkn/attestations/concepts/<concept_id>.sig.json` (requiere rol `concept_signer`). Si el concepto carece de entrada `verified[]` vigente, `odkn sign` avisa explícitamente (sin mutar el `.md`).
  2. **Firma de política raíz (`index.sig.json`):** `predicateType: "https://odkn.org/index-attestation/v0.3"`, emitida vía `odkn sign --index` (requiere rol `bundle_maintainer`), cubre exclusivamente `index.md` (`x-odkn.did`, `x-odkn.prefixes`, `x-odkn.trust_policy`) sin lista mutable `covered_concepts[]`. Bajo `trust_policy: "signed-required"`, `ODKN-E008` exige un `.sig.json` válido por cada concepto `.md` descubierto por el escáner OKF.
  3. **Plano Release (`snapshot.sig.json`):** `predicateType: "https://odkn.org/snapshot-attestation/v0.3"`, emitido **únicamente en la frontera de empaquetado/release (`odkn pack` o pipeline de release, nunca como auto-commit CI en `main`)** por una identidad con rol `bundle_maintainer`. Ancla `{ "expires_at": "...", "concepts": { "<concept_id>": { "file_sha256": "..." } } }` sobre el hash del archivo contenedor `.sig.json` al momento de empaquetar. Bajo `signed-required` o `--require-signed`, la ausencia de `snapshot.sig.json` en un tarball sin `.git/` dispara `ODKN-E008`, restaurar un par válido antiguo `(md_v1, sig_v1)` dispara `ODKN-E007` (`SIG_ROLLBACK_DETECTED`), y su expiración (`now >= expires_at`) emite `ODKN-W008` (`SNAPSHOT_EXPIRED`) en `discovery` (preservando lectura archivística de tarballs históricos) escalando a `ODKN-E007` en `production`/`regulated`/`--require-signed`. *(En clones Git locales, el DAG de Git + tags firmados / `gittuf` RSL proveen la protección anti-rollback.)*

#### 2.2 Frontera de confianza, roles, bootstrap `odkn trust init` y proveedores W3C CID v1.0

* **Frontera de confianza estricta y roles de firmante:** `.odkn/trust/` dentro de un bundle es **caché offline no confiable (*hint*)**. Ningún archivo `.cid.json` o `trusted_root.json` incluido en un tarball otorga `trusted_by_node: true` por sí mismo; `trusted_by_node: true` exige coincidencia criptográfica con una raíz o proveedor habilitado en `~/.config/odkn/trust_providers.yaml` (precedencia: flags CLI > variables de entorno > `~/.config/odkn/trust_providers.yaml` > caché `.odkn/trust/`). Tanto `trust_providers.yaml` como `policy.lock.dsse.json` asignan dos roles explícitos (`roles: ["concept_signer", "bundle_maintainer"]`) para impedir que un curador de bajo privilegio firme `index.sig.json` o `snapshot.sig.json`.
* **Bootstrap de `odkn trust init` sin proveedores embebidos:** El binario `odkn` **no embebe proveedores ni CAs de proveedores**. En su lugar:
  * **Registro comunitario por defecto (`odkn trust init`):** Embebe únicamente un `root.json` TUF v1.0 mínimo (~2 KB) con umbral **M-de-N** (3 de 5 llaves raíz offline) que verifica y permite rotar el manifiesto firmado de proveedores sin recompilar el binario.
  * **Registro propio (`odkn trust init --registry-url <url>`):** Prohíbe TOFU silencioso por HTTPS; exige explícitamente `--root-file <path>` o `--root-sha256 <hex>` fuera de banda y persiste el pin verificado en `~/.config/odkn/trust_providers.yaml`.
  * **Modo *air-gapped* (`odkn trust init --local-only`):** Inicializa `.odkn/trust/` sin red operando únicamente con `localpubkey` y archivos CID locales.
* **Frescura basada exclusivamente en timestamps firmados:** Se prohíbe confiar en JSON sin firma para validar revocación. La frescura se evalúa contra `validUntil` de la credencial firmada **W3C Bitstring Status List v1.0** (descompresión GZIP acotada a `16 MiB` vía `io.LimitReader`, soportando `statusSize` 1/2/4/8 bits), `nextUpdate` de cada CRL X.509, `timestamp.json` firmado de TUF en Sigstore, `expires_at` firmado en `policy.lock.dsse.json` y `expires_at` en `snapshot.sig.json`. `sync_meta.json` permanece únicamente como telemetría local del nodo (`trust_snapshot_synced_at`).
* **Interfaz `VerificationProvider`:** `ID() string`, `Sync(ctx, cacheDir, httpClient) error` (solo en `odkn trust sync`) y `Verify(attestation, cacheDir, now) (AttributionResult, error)` (offline en memoria, retornando `ValidUntil` para expiración de caché).

| `provider_id` | Perfil / Hito | Formato de sobre | Fuente `Sync` | Revocación offline | Criterio `entity_type: "institution"` | Librerías Go |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `localpubkey` | Core (Hito B) | DSSE v1.0 (`in-toto`) | Ninguna (local) | Flag `revoked` en `~/.config/odkn/trust_providers.yaml` | Solo si el nodo marca `entity_type: "institution"` en su config local | `crypto/ed25519`, `golang.org/x/crypto/ssh` |
| `github` | Core (Hito B) | Sigstore Bundle v0.3 | TUF `trusted_root.json` | Cert efímero Fulcio (~10 min) + TUF | Solo si `issuer` + `repository_owner` coinciden con política institucional del nodo | `github.com/sigstore/sigstore-go` |
| `firmadigital.bo` *(perfil X.509 / QSeal)* | Extensión (Hito C) | DSSE v1.0 + cadena X.509 + TSA RFC 3161 | CA raíz/intermedia + CRL/CRLite en CID | CRL (`nextUpdate`) / CRLite + TSA EKU `ExtKeyUsageTimeStamping` | Certificado válido con OID de política institucional (Persona Jurídica / QSeal) fijado en CID | `crypto/x509`, `github.com/digitorus/timestamp` |
| `oidcsession` *(`ciudadaniadigital.bo` / Keycloak)* | Extensión (Hito C) | `application/vc+jwt` (OID4VCI) o DSSE efímero + `cnf.jwk` + TSA/Rekor | JWKS histórico en CID + Bitstring Status List | W3C Bitstring Status List v1.0 (`validUntil`) + TSA dentro de `[iat, exp]` | Claim de emisor/rol organizacional declarado en `x-odkn-provider` del CID confiado | `github.com/lestrrat-go/jwx/v2`, `github.com/digitorus/timestamp` |
| `did-webvh` *(método `did:webvh` v1.0)* | Extensión (Hito C) | DSSE v1.0 | `<prefix>.did.jsonl` + `<prefix>.did-witness.json` + RFC 9727 | Rotación `prerotationHashes` / `deactivated` en `did.jsonl` | Dominio `did:webvh` verificado contra `x-odkn.did` + `/.well-known/odkn` | `github.com/gowebpki/jcs` (`eddsa-jcs-2022`) |
| `gittuf` | Extensión (Hito C) | DSSE v1.0 validado contra `policy.lock.dsse.json` | Compilador CI `tools/gittuf-compiler` (`experimental/gittuf`) | `revoked_keys` (`key_compromise` vs `superseded`) + `expires_at` en lockfile | Delegación explícita en `root` de `gittuf` fijado por el nodo | `github.com/secure-systems-lab/go-securesystemslib/dsse` (compilador en submódulo CI) |

#### 2.3 Pruebas de origen de datos offline (`.odkn/origins/`)

* `.odkn/origins/<concept_id>.origin.json` (Hito C) almacena pruebas *detached* (`oci_referrer` vía `oras-go`, `rfc9421_http` + `Repr-Digest` RFC 9530, `cidv1_merkle`, `iceberg_snapshot`) con campos obligatorios `target_ref`, `subject_digest`, `verified_at` y `provider_id`. Las pruebas se generan mediante `odkn trust sync` o PRs de curación (nunca mediante commits de `odkn check-drift` en `main`).
* `pkg/origins/` verifica offline que: (a) `target_ref` corresponda a una distribución declarada en `<concept_id>.md`, (b) `provider_id` tenga `trusted_by_node: true`, y (c) si `.odkn/drift/<concept_id>.json` reporta un `target_sha256 != null` distinto de `subject_digest`, degrada `origin_verified: false` con diagnóstico `ORIGIN_DIGEST_DRIFTED`. Si un concepto declara varias distribuciones `ref:`, `origin_verified: true` exige prueba válida para todas las distribuciones verificables (regla `ALL`).

#### 2.4 Tablas Normativas: Layout `.odkn/` y Códigos de Validación

##### Tabla 1 — Ciclo de vida y layout normativo `.odkn/`

| Ruta / Ref | ¿Versionado en `main`? | Producido / actualizado por | Incluido en `odkn pack` | Leído offline por `validate` / `mcp` |
| :--- | :--- | :--- | :--- | :--- |
| `.odkn/attestations/concepts/<concept_id>.sig.json` | Sí | `odkn sign --pr` (curador) | Sí | Sí |
| `.odkn/attestations/index.sig.json` | Sí | `odkn sign --index` (mantenedor) | Sí | Sí |
| `.odkn/attestations/snapshot.sig.json` | No (artefacto de release) | `odkn pack` / pipeline de release | Sí | Sí |
| `.odkn/origins/<concept_id>.origin.json` | Opcional / Sync | `odkn trust sync` / PR curación | Sí | Sí |
| `.odkn/trust/providers/<provider_id>.cid.json` | Caché / Sync | `odkn trust init` / `odkn trust sync` | Sí (como *hint*) | Sí (validado contra config local) |
| `.odkn/trust/status/`, `.odkn/trust/crl/`, `.odkn/trust/dids/`, `.odkn/trust/trusted_root.json` | Caché / Sync | `odkn trust sync` | Sí (como *hint*) | Sí (timestamps firmados) |
| `.odkn/trust/policy.lock.dsse.json` | Sí / CI | `tools/gittuf-compiler` (CI o local) | Sí | Sí |
| `refs/heads/odkn-drift` (`_run.json`, `<concept_id>.json`) | No (rama huérfana) | `odkn check-drift` | Materializado en `.odkn/drift/` | Sí (vía `.odkn/drift/` materializado por `odkn pack` o `odkn trust sync`) |
| `~/.config/odkn/trust_providers.yaml` | No (local al nodo) | Operador / `odkn trust init` | Nunca | Sí (fuente local de `trusted_by_node` y roles) |

##### Tabla 2 — Códigos de validación y subcódigos diagnósticos

*Regla multi-firma:* Fallos de integridad del sobre (`SIG_INVALID_CRYPTO`, `SIG_MD_MISMATCH`, `SIG_ASSET_MISMATCH`, `SIG_ASSET_OMITTED`, `SIG_DUPLICATE_ENVELOPE`, `SIG_ROLLBACK_DETECTED`, `INDEX_SIG_INVALID`) son siempre `ODKN-E007` duro. Expiración o revocación en una co-firma de un proveedor con `trusted_by_node: false` se reporta en `verified_attributions[]` sin invalidar co-firmas válidas de proveedores confiados por el nodo.

| Código | Subcódigo | Condición de disparo | `discovery` (`gradual`) | `production` / `regulated` (filtro MCP) | `signed-required` / `--require-signed` (validador) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ODKN-W007` | `LEGACY_INLINE_DRIFT` | `x-odkn.drift` presente en frontmatter `.md` | Warning | Warning | Warning |
| `ODKN-E007` | `SIG_INVALID_CRYPTO` | Firma criptográfica inválida en sobre o `snapshot.sig.json` | **Error duro** | **Error duro** | **Error duro** |
| `ODKN-E007` | `SIG_MD_MISMATCH` | `sha256` de `.md` difiere de `subject[]` | **Error duro** | **Error duro** | **Error duro** |
| `ODKN-E007` | `SIG_ASSET_MISMATCH` | `sha256` de asset local (`path:`) difiere de `subject[]` | **Error duro** | **Error duro** | **Error duro** |
| `ODKN-E007` | `SIG_ASSET_OMITTED` | Asset local `path:` declarado en `.md` ausente de `subject[]` | **Error duro** | **Error duro** | **Error duro** |
| `ODKN-E007` | `SIG_REVOKED_OR_SUSPENDED` | Firma revocada/suspendida (proveedor confiado) en Bitstring/CRL/`policy.lock` (`key_compromise`) | **Error duro** | **Error duro** | **Error duro** |
| `ODKN-E007` | `SIG_EXPIRED` | Certificado/sesión vencido (proveedor confiado) sin TSA RFC 3161 / Rekor válido en ventana | **Error duro** | **Error duro** | **Error duro** |
| `ODKN-E007` | `SIG_DUPLICATE_ENVELOPE` | Archivos hermanos `<concept_id>.*.json` o colisión case-insensitive | **Error duro** | **Error duro** | **Error duro** |
| `ODKN-E007` | `SIG_ROLLBACK_DETECTED` | `<concept_id>.sig.json` no coincide con `snapshot.sig.json` | **Error duro** | **Error duro** | **Error duro** |
| `ODKN-E007` | `INDEX_SIG_INVALID` | `index.sig.json` corrupto, sin rol `bundle_maintainer` o discrepante con `index.md` | **Error duro** | **Error duro** | **Error duro** |
| `ODKN-W008` | `SNAPSHOT_EXPIRED` | `now >= snapshot.sig.json.expires_at` (o firmante sin rol `bundle_maintainer` → `ODKN-E007`) | Warning *(preserva lectura archivística)* | **Error duro** (`ODKN-E007`) | **Error duro** (`ODKN-E007`) |
| `ODKN-W010` | `SIGNER_UNAUTHORIZED` | Firma válida pero llave no autorizada en `policy.lock` / proveedor del nodo | Warning (`trusted_by_node: false`) | **Error duro** (`ODKN-E007`) | **Error duro** (`ODKN-E007`) |
| `ODKN-W008` | `TRUST_ROOT_STALE_OR_MISSING` | Lista Bitstring/CRL/TUF/`policy.lock` vencida o ausente offline | Warning (`status: unknown_stale`) | **Error duro** (`ODKN-E007`) | **Error duro** (`ODKN-E007`) |
| `ODKN-W009` | `ORIGIN_DIGEST_DRIFTED` | `drift.target_sha256` difiere de `.origin.json` (`origin_verified -> false`) | Warning | `production`: Warning / `regulated`: **Error duro** | Warning |
| `ODKN-E008` | `ATTESTATION_MISSING_STRICT` | Falta `.sig.json` por algún `.md` o falta `snapshot.sig.json` en tarball estricto | N/A | Filtrado (si `gradual`) | **Error duro** |

*(Nota: `ODKN-E007` usa el prefijo `ODKN-`, distinto de `E007` de `validate.py` para claves YAML duplicadas.)*

#### 2.5 Contrato MCP, Matriz de Confianza y Caché en Memoria

* **Payload MCP por concepto (`usecases/odkn/go/pkg/mcp/`):**
  * `trust_tier`: `"unverified" | "machine-confirmed" | "human-reviewed"` (OKF §5.3, [`SPEC.md#L323-L332`](../../SPEC.md#L323-L332)).
  * `is_stale`: `bool` (OKF §5.5, [`SPEC.md#L358-L369`](../../SPEC.md#L358-L369)).
  * `crypto_tier`: `"unsigned" | "automation-signed" | "human-signed" | "institution-signed"`, mapeado desde entradas de `verified_attributions[]` con `status == "valid"` y `trusted_by_node == true` (`"automation"` → `"automation-signed"`, `"individual"` → `"human-signed"`, `"institution"` → `"institution-signed"`, tomando el nivel máximo; si ninguna cumple, `"unsigned"`).
  * `crypto_verified`: `bool` (`true` si y solo si `crypto_tier != "unsigned"` y no existe `ODKN-E007` activo en ninguna atestación de un proveedor confiado por el nodo).
  * `origin_verified`: `bool` (verificado offline vía `.odkn/origins/`).
  * `observed_attestation`: `object | null` (`{ "evidence_class": "observed_attestation", "checked_at": "...", "distributions": [{ "target_ref": "...", "target_sha256": "...|null", "probe_sha256": "...|null" }] }` cuando existe estado `drift`, o `null`).
  * `drift_status`: `"ok" | "drifted" | "network_error" | "skipped_deprecated" | "unknown"`.
  * `trust_snapshot_synced_at`: `string | null` (RFC 3339 desde telemetría local).
  * `verified_attributions[]`: `[{ "provider_id": string, "subject_id": string, "entity_type": "individual"|"institution"|"automation", "status": "valid"|"expired"|"revoked"|"suspended"|"unknown_stale", "trusted_by_node": bool }]`.
  * `diagnostics[]`: `[{ "code": string, "subcode": string, "message": string }]`.

##### Tabla 3 — Matriz `trust_tier` × `crypto_tier` × `origin_verified` × `--min-trust`

| Perfil `--min-trust` | `trust_tier` / `is_stale` (OKF §5.3) | Requisito `crypto_tier` | Requisito `origin_verified` | Comportamiento ante `unsigned` / `automation-signed` | Comportamiento ante `ODKN-E007` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `discovery` *(default, OKF §11.2)* | Ortogonal (expuesto sin filtrar) | Cualquiera | Opcional | Permitido | **Error duro** |
| `production` | Ortogonal (expuesto; agente evalúa `is_stale`) | `human-signed` o `institution-signed` (`crypto_verified: true`) | Opcional | Filtrado / Rechazado | **Error duro** |
| `regulated` | Exige `human-reviewed` y `is_stale: false` | `institution-signed` (`crypto_verified: true`) | Obligatorio (`true`) cuando el concepto declara `distributions[]` con `ref:` | Filtrado / Rechazado | **Error duro** |

* **Caché MCP en memoria con invalidación en dos niveles y `recheck_at` (`<10 ms` en caliente):**
  * **Nivel 1 (tarballs/zips/OCI inmutables):** Se verifica el conjunto de confianza (`index.md`, `index.sig.json`, `snapshot.sig.json`, `.odkn/trust/*`) una sola vez al cargar el bundle; cada lectura en caliente valida únicamente `now < recheck_at` en $O(1)$ sin re-hashear archivos de disco.
  * **Nivel 2 (clones Git locales mutables):** Un *Global Trust & Policy Epoch* monitorea `index.md`, `index.sig.json`, `snapshot.sig.json`, `.odkn/trust/*` y `trust_providers.yaml` vía `stat(mtime, size, inode)` (o `fsnotify`), re-hasheando solo ante cambio real, acotado por caché RAM con política LRU.
  * **Expiración temporal `recheck_at`:** Cada proveedor encapsula sus propios timestamps firmados (certificado, Bitstring `validUntil`, CRL `nextUpdate`, TUF `timestamp.json`, `policy.lock` `expires_at`) en `AttributionResult.ValidUntil`; el servidor MCP precalcula `recheck_at = min(concept.stale_after, snapshot.expires_at, min(att.ValidUntil))` para invalidar en $O(1)$ sin acoplarse a detalles internos de cada proveedor. Se prescinde de caché persistente en disco en v0.3.

#### 2.6 Flujo Operativo de Referencia (CLI)

1. **Curador cívico (llaves locales Ed25519/SSH):** `odkn trust init --local-only` → registrar llave con roles en `~/.config/odkn/trust_providers.yaml` → actualizar `verified[]` en `.md` → `odkn sign --pr` → mantenedor ejecuta `odkn sign --index` (al fijar `trust_policy`) → `odkn pack -o bundle.tar.gz` (emite `snapshot.sig.json`) → `odkn validate --verify bundle.tar.gz` → `odkn mcp serve --bundle bundle.tar.gz --min-trust production`.
2. **Institución pública (`firmadigital.bo` / `oidcsession`):** `odkn trust init` (o `--registry-url <url> --root-sha256 <hex>`) → habilitar proveedor institucional en `~/.config/odkn/trust_providers.yaml` → `odkn trust sync` → `odkn sign --pr --provider firmadigital.bo` → pipeline de release ejecuta `odkn pack` emitiendo `snapshot.sig.json` → `odkn mcp serve --min-trust regulated`.

--------------------------------------------------------------------------------

## Alternatives Considered

### Alternative A: Firmas embebidas en el frontmatter YAML (`x-odkn.signature`)

*   **Pros**: Mantiene un único archivo `.md` por concepto sin directorios auxiliares `.odkn/`.
*   **Cons**: Introduce circularidad de hash al obligar a excluir campos antes de calcular el digest, carece de un estándar de canonicalización YAML+Markdown, se rompe ante re-serializaciones de frontmatter, añade varios kilobytes de certificados y pruebas a la ventana de contexto de los LLMs y genera conflictos de merge en co-firmas.
*   **Reason for Rejection**: Rejected by author: la circularidad de hash, el costo en tokens LLM y la incompatibilidad con verificadores estándar (DSSE / Sigstore / VC-JOSE-COSE) hacen inviable embeber firmas dentro del YAML.

### Alternative B: Commits y tags Git firmados como único mecanismo (`git verify-commit` / `gitsign`)

*   **Pros**: Reutiliza el flujo estándar de firma de commits de Git (`gpg.format ssh`, GPG o `gitsign`) sin crear sobres por concepto.
*   **Cons**: Las firmas de commit se destruyen en flujos *squash* o *rebase merge*, dejan de ser verificables en cuanto el bundle se distribuye como tarball, zip o artefacto OCI sin `.git/` ([`SPEC.md#L91-L95`](../../SPEC.md#L91-L95)), y `gitsign` no opera con `git verify-commit` ni fuera de un clon Git.
*   **Reason for Rejection**: Rejected by author: la verificación debe funcionar offline también en distribuciones sin `.git/` y sobrevivir a fusiones *squash/rebase*.

### Alternative C: W3C Verifiable Credentials 2.0 + RDFC-1.0 como formato principal de concepto `.md`

*   **Pros**: Estándar W3C para grafos JSON-LD con canonicalización determinista (RDFC-1.0).
*   **Cons**: Solo cubre grafos RDF; omite la prosa Markdown, las notas al pie `[^id]` y la estructura de documentos OKF v0.3, además de requerir resolución de `@context` y mayor costo de procesamiento que firmar bytes crudos en sobres DSSE.
*   **Reason for Rejection**: Rejected by author: para conceptos `.md` y assets locales se emplean sobres *detached* sobre bytes crudos; W3C VC-JOSE-COSE (`vc+jwt`) se usa para credenciales de sesión/IdP y RDFC-1.0 queda acotado a exportaciones derivadas DCAT/Croissant.

### Alternative D: IETF SCITT (RFC 9942 / 9943) como requisito inicial en v0.3

*   **Pros**: Estandariza recibos de transparencia COSE (`application/scitt-receipt+cose`) para cadenas de suministro institucionales.
*   **Cons**: Los RFCs son recientes (junio de 2026), el perfil SCRAPI continúa en borrador y el ecosistema Go/CLI carece aún de la madurez operativa de DSSE y Sigstore Bundle v0.3.
*   **Reason for Rejection**: Rejected by author: se difiere como perfil opcional futuro para entes rectores que operen su propio servicio de transparencia SCITT.

### Alternative E: C2PA 2.x para datos tabulares y TLSNotary para verificación masiva de datasets

*   **Pros**: C2PA ofrece atestación empaquetada con *soft bindings* en medios; TLSNotary prueba descargas HTTPS sin cooperación del portal origen.
*   **Cons**: Los *soft bindings* perceptuales de C2PA no operan sobre CSV o Parquet y los *hard bindings* se rompen al re-empaquetar; TLSNotary (`v0.1.0-beta.1`) consume ~30 MB de tráfico MPC-TLS en sesiones pequeñas, tiene límites de RAM en transcripción y transición pendiente a TLS 1.3, resultando inviable para archivos multi-GB.
*   **Reason for Rejection**: Rejected by author: C2PA se descarta para datos tabulares en favor de OCI v1.1.1 / CIDv1 / Iceberg y RFC 9421+9530; TLSNotary queda acotado únicamente a auditorías puntuales `<1 MiB`.

### Alternative F: Rechazo obligatorio de conceptos sin firma (*hard-fail* universal)

*   **Pros**: Garantiza que ningún agente consuma un concepto sin firma criptográfica válida.
*   **Cons**: Viola directamente OKF §5.3 y §11.2 ([`SPEC.md#L335`](../../SPEC.md#L335), [`SPEC.md#L671`](../../SPEC.md#L671), *"Consumers MUST NOT reject"* por falta de señales opcionales) y bloquea la adopción en municipios y equipos cívicos sin infraestructura de llaves.
*   **Reason for Rejection**: Rejected by author: la degradación gradual compatible con OKF §11.2 combinada con error duro invariante en firmas alteradas (`ODKN-E007`) y perfiles estrictos opt-in (`--min-trust`, `ODKN-E008`) preserva interoperabilidad sin sacrificar seguridad donde se exige.

### Alternative G: Modelo híbrido `concepts/` + `batches/` o lista mutable `covered_concepts[]` dentro de `index.sig.json`

*   **Pros**: Un archivo `batches/` o `index.sig.json` actualizado en cada PR agrupa los cambios en un solo artefacto.
*   **Cons**: `batches/` rompe búsqueda $O(1)$ y crea contradicciones de inmutabilidad; mutar `index.sig.json` con `covered_concepts[]` dentro de `odkn sign --pr` serializa PRs concurrentes con conflictos de merge obligatorios y, sin `envelope_sha256`, no detiene rollback en tarballs.
*   **Reason for Rejection**: Rejected by author: desacoplar sobres individuales multi-firma en plano PR (`.odkn/attestations/concepts/<concept_id>.sig.json`), política raíz en `index.sig.json` y mapa anti-rollback `snapshot.sig.json` en plano release (`odkn pack`) elimina conflictos de merge entre PRs de conceptos distintos y cierra el rollback offline.

### Alternative H: Persistir `.odkn/drift/` directamente en `main` o solo en artefactos CI fuera de Git

*   **Pros**: Guardar `.odkn/drift/` en `main` permite que un `git clone` plano incluya el último estado de deriva; guardarlo solo fuera de Git elimina commits de monitoreo.
*   **Cons**: Escribir desde CI en `main` perfora la protección de rama, rompe el RSL de `gittuf` y las reglas de *two-party review* de SLSA Source Track. Guardarlo solo fuera de Git exige infraestructura externa obligatoria para equipos cívicos.
*   **Reason for Rejection**: Rejected by author: la rama huérfana dedicada `refs/heads/odkn-drift` con `_run.json` mantiene `main` intacta para curación humana y se materializa en `.odkn/drift/` durante `odkn pack`.

### Alternative I: Enlazar `github.com/gittuf/gittuf` directamente dentro del binario principal `odkn`

*   **Pros**: Evita mantener un submódulo CI separado para compilar `policy.lock.dsse.json`.
*   **Cons**: La lógica interna de `gittuf` reside en paquetes `internal/` (solo `experimental/gittuf` es exportable), invoca `git` por `os/exec` y arrastra cientos de dependencias transitivas (`go-git`, `go-tuf`) que inflan el TCB del binario offline `odkn` y causan conflictos transitivos con `sigstore-go`. Además, `refs/gittuf/*` desaparece en tarballs sin `.git/`.
*   **Reason for Rejection**: Rejected by author: extraer el compilador a `usecases/odkn/go/tools/gittuf-compiler/go.mod` y validar `.odkn/trust/policy.lock.dsse.json` en Go puro $O(1)$ en `odkn` mantiene liviano el binario offline y soporta tarballs sin `.git/`.

### Alternative J: Migrar `src/reference_agent/bundle/document.py` a `ruamel.yaml`

*   **Pros**: Conserva comentarios y estilos YAML al re-serializar documentos desde `OKFDocument`.
*   **Cons**: `ruamel.yaml` usa YAML 1.2 y parsea `datetime` por defecto, chocando con `validate.py` y `scan.py` (PyYAML 1.1 en `yes/no/on/off`, octales y `tests/test_document.py`); además, con `drift` movido a `refs/heads/odkn-drift`, CI ya no edita `.md` firmados y cualquier cambio en `.md` exige re-firma igualmente.
*   **Reason for Rejection**: Rejected by author: mantener `PyYAML` en `document.py` añadiendo únicamente `construct_mapping` de `validate.py` preserva paridad sin regresión en `reference-agent`, mientras `odkn` en Go usa `go.yaml.in/yaml/v3` sobre `yaml.Node` validado en el subconjunto portable YAML 1.1 ∩ 1.2.

### Alternative K: Reemplazar `human-reviewed` dentro de `trust_tier` y permitir llaves de sesión sin TSA

*   **Pros**: Reduce el número de campos en la respuesta MCP y simplifica el flujo de firma efímera en OIDC/Keycloak.
*   **Cons**: Alterar los valores de `trust_tier` rompe paridad con OKF §5.3 ([`SPEC.md#L65`](../../SPEC.md#L65), `scan.py`, `document.py`). Permitir llaves de sesión sin vínculo IdP (`cnf.jwk`/Fulcio) + sello RFC 3161 / Rekor v2 hace imposible probar offline que la firma ocurrió antes de expirar la sesión.
*   **Reason for Rejection**: Rejected by author: mantener `trust_tier` fiel a OKF §5.3 junto a `crypto_tier`, `crypto_verified` y `verified_attributions[]` ortogonales, y exigir vínculo IdP + TSA/Rekor o `vc+jwt` garantiza verificación offline auditable.

### Alternative L: Implementar el paquete independiente `odkn` en Python (`usecases/odkn/pyproject.toml`) en lugar de Go (`usecases/odkn/go/`)

*   **Pros**: Reutiliza `src/reference_agent/bundle/document.py`, ejecuta validación SHACL (DCAT-AP 3.0.1) en el mismo runtime con `pyshacl` y mantiene un solo lenguaje en el monorepo (ADR `D9` original).
*   **Cons**: Exige instalar Python >= 3.11, `venv` y compilar/descargar ruedas binarias C/Rust (`cryptography`, `pyarrow`) en municipios y estaciones MCP; tiene menor madurez en el ecosistema CNCF/OpenSSF (ORAS, Sigstore, in-toto, DSSE) y mayor complejidad operativa frente a un binario estático único.
*   **Reason for Rejection**: Rejected by author (revirtiendo ADR `D9`): un binario estático único en Go (`usecases/odkn/go/`) elimina la fricción de despliegue, integra nativamente `sigstore-go`, `oras-go`, `in-toto-golang`, `go-securesystemslib/dsse`, `os.OpenRoot` y `net.Dialer.Control`, asegura paridad OKF vía corpus *golden* YAML 1.1 ∩ 1.2 y delega SHACL DCAT-AP 3.0.1 a CI (`pyshacl` / EU Testbed).

--------------------------------------------------------------------------------

## Risks & Mitigations

| Riesgo / Límite | Impacto | Mitigación normativa |
| :--- | :--- | :--- |
| **Downgrade total en tarballs sin `.git/`** (`signed-required` → `gradual` + borrado de `index.sig.json` y `snapshot.sig.json`) | Un verificador en modo `discovery` aceptaría el tarball sin firma. | En modo estricto del consumidor, aplicar `--require-signed` o `--min-trust production|regulated`; los consumidores no confían en la ausencia de `index.sig.json` cuando exigen firma. |
| **Crecimiento ilimitado de `refs/heads/odkn-drift`** (`_run.json` genera commits en cada corrida) | Infla el historial Git clonado por defecto y provoca condiciones de carrera en `git push`. | Configurar grupo `concurrency` en el workflow CI `odkn check-drift` y compactar periódicamente `refs/heads/odkn-drift` mediante *squash* huérfano conservando ventana acotada (p. ej. últimos 90 días; esta rama huérfana no lleva protección anti-`force-push` para el workflow CI, a diferencia de `main`). |
| **Gobernanza y rotación del `root.json` TUF 3-de-5** | Pérdida de quórum o retraso en custodios bloquea actualizaciones del registro comunitario. | Documentar custodios y ceremonia de rotación TUF antes del release v0.3; los nodos locales pueden operar de forma independiente con `--registry-url` + `--root-sha256` o `--local-only`. |
| **Ventana de revocación offline, tarballs archivados y tamaño de `.odkn/trust/`** | Firmas revocadas siguen siendo aceptadas hasta el próximo `odkn trust sync`; `snapshot.sig.json` vencido no debe bloquear lectura archivística en `discovery`; CRLs gigantes inflan tarballs. | Exponer `trust_snapshot_synced_at`, degradar `SNAPSHOT_EXPIRED` a `ODKN-W008` en `discovery` (error duro solo en `production`/`regulated`/`--require-signed`) y acotar cada artefacto sincronizado (CRL/CRLite `<= 16 MiB`, Bitstring GZIP descomprimido `<= 16 MiB`, `did.jsonl <= 2 MiB`, `snapshot.sig.json <= 4 MiB`, `.odkn/trust/` total `<= 32 MiB`). |

--------------------------------------------------------------------------------

## Non-Functional Requirements

*   **Security & Privacy:**
    *   **Aislamiento de red (SSRF / TOCTOU):** `odkn check-drift` y `odkn trust sync` usan `usecases/odkn/go/pkg/httpclient/` (independiente de `src/reference_agent/web/fetcher.py`) con `Proxy: nil`, `https://:443` sin *downgrade* (máx. 3 redirecciones), `TLSHandshakeTimeout: 10s`, `ResponseHeaderTimeout: 15s`, `MaxResponseHeaderBytes: 64 KiB`, `Client.Timeout: 30s`, `io.LimitReader` y `net.Dialer.Control` validando `netip.Addr.Unmap()` contra todos los rangos especiales IANA IPv4/IPv6 (privados, loopback, link-local, `0.0.0.0/8`, `::/128`, CGNAT, NAT64, ULA `fc00::/7`, multicast, broadcast, Teredo/6to4). *Excepción acotada:* `odkn trust sync` admite `http://:80` únicamente para descargar CRLs X.509 autofirmadas (RFC 5280 / ADSIB) verificadas contra una CA fijada localmente, manteniendo intacta la validación SSRF en `net.Dialer.Control`.
    *   **Confinamiento de rutas y archivos:** Gramáticas separadas: `provider_id` plano ASCII `^[a-z0-9][a-z0-9._-]*$` (sin `/` ni `:`); `concept_id` acepta segmentos UTF-8 NFC válidos de OKF v0.3 ([`SPEC.md#L385`](../../SPEC.md#L385)) bloqueando caracteres de control, `\`, `.`/`..`, prefijo `.` y colisiones *case-insensitive*. Acceso a archivos confinado con `os.OpenRoot(bundleRoot)` (Go 1.24+), rechazo de symlinks/hardlinks en `odkn pack` y extracción, y límite de `16 MiB` en descompresión GZIP de Bitstring Status List.
    *   **Cadena de suministro del binario `odkn`:** Compilación reproducible (`CGO_ENABLED=0 -trimpath -ldflags="-s -w -buildid="`), `govulncheck` bloqueante en CI, SBOM SPDX y atestación SLSA Provenance en cada release.
    *   **Privacidad en logs públicos:** Curadores sin IdP institucional firman con llaves Ed25519/SSH locales, evitando filtrar correos personales en Rekor público.
    *   **Snapshots en `status: deprecated` (`ODKN-E006`):** `ODKN-E006` exige snapshot local únicamente para `metadata[]` y `contracts[]`. Archivar distribuciones de datos crudas en `deprecated` es opt-in y bloquea si incumple cualquiera de estas tres reglas:
        1. Licencia declarada en `metadata[].license` (o `index.md` `license` como fallback) dentro de la lista blanca SPDX redistribuible (`CC0-1.0`, `CC-BY-4.0`, `CC-BY-SA-4.0`, `ODbL-1.0`, `PDDL-1.0`, `MIT`, `Apache-2.0`).
        2. Tamaño `<= 10 MiB`.
        3. Escaneo limpio de PII (correos RFC 5322, tarjetas vía Luhn y cabeceras sensibles documentadas) e IPI según [`usecases/odkn/README.md`](../../usecases/odkn/README.md) §6.3 (Unicode Tags `U+E0000–U+E007F`, bidi `U+202A–U+202E`/`U+2066–U+2069`, *zero-width* anómalos y comentarios HTML ocultos).
*   **Performance & Latency:**
    *   **Presupuesto MCP (`<10 ms` en caliente):** Verificaciones en memoria sin subprocesos externos ni tráfico de red, usando invalidación en dos niveles (carga única en tarballs; *epoch* `stat`/LRU en clones locales) y expiración $O(1)$ vía `recheck_at`.
    *   **Cero impacto en ventana de contexto LLM:** Todos los sobres, cachés de proveedores y estados `drift` viven bajo `.odkn/`, sin inflar los archivos `.md`.
*   **Rollout & Rollback:**
    *   **Despliegue escalonado:** Hito A (`v0.2`) completa `refs/heads/odkn-drift`, parches `reference_agent` y validador Go antes de activar Hito B (`v0.3 Core`) y Hito C (`Perfiles Institucionales v0.3`).
    *   **Empaquetado y rollback:** `odkn pack` incluye explícitamente `.odkn/` en tarballs, zips y OCI Artifacts. Deshabilitar la verificación criptográfica o revertir a lectores OKF v0.3 base mantiene legibles los archivos `.md`.

--------------------------------------------------------------------------------

## Additional Resources

*   [`SPEC.md`](../../SPEC.md) — Especificación normativa Open Knowledge Format v0.3 (§3.2, §4.1, §5.3, §5.5, §10, §11.2).
*   [`usecases/odkn/README.md`](../../usecases/odkn/README.md) — Especificación vigente ODKN v0.2 y ADR D1–D11.
*   [`odkn-cryptographic-signing.md`](./odkn-cryptographic-signing.md) — RFC inicial de brainstorming.
*   W3C Controlled Identifiers (CID) v1.0 (Recommendation, 15 de mayo de 2025): <https://www.w3.org/TR/cid-1.0/>
*   W3C Bitstring Status List v1.0 (Recommendation, 15 de mayo de 2025): <https://www.w3.org/TR/vc-bitstring-status-list/>
*   W3C Securing Verifiable Credentials using JOSE and COSE (`vc+jwt` / `vc+sd-jwt`): <https://www.w3.org/TR/vc-jose-cose/>
*   in-toto Attestation Framework v1 & DSSE v1.0: <https://github.com/in-toto/attestation> · <https://github.com/secure-systems-lab/dsse>
*   Sigstore Bundle v0.3 / Cosign v3 / `tlog-tiles` (Rekor v2 / Tessera): <https://sigstore.dev/> · <https://c2sp.org/tlog-tiles>
*   DIF `did:webvh` v1.0 & OpenSSF `gittuf`: <https://didwebvh.info/> · <https://gittuf.dev/>
*   Mozilla CRLite: <https://wiki.mozilla.org/Security/CRLite>
*   IETF RFC 9421 (HTTP Message Signatures), RFC 9530 (`Repr-Digest`) & RFC 9727 (`api-catalog`): <https://www.rfc-editor.org/>

## Future Improvements

*   **Integración IETF SCITT (RFC 9942 / 9943):** Incorporar un proveedor `scitt` (`COSE_Sign1` + recibo `application/scitt-receipt+cose`) cuando exista un servicio de transparencia institucional o librería Go estable.
*   **Exportación W3C VC + RDFC-1.0 sobre proyecciones DCAT/Croissant:** Firmar las exportaciones derivadas JSON-LD (DCAT-AP 3.0.1 / Croissant 1.1) manteniendo los `.md` en DSSE y la validación SHACL delegada en CI (`pyshacl` / EU Testbed).
*   **Soporte OpenID Federation 1.0 y `vc+sd-jwt`:** Descubrimiento jerárquico automático de proveedores institucionales y divulgación selectiva SD-JWT sobre `jwx`.

--------------------------------------------------------------------------------

## Detailed Implementation Plan

### Target Files to Create/Modify

La implementación se organiza en **tres hitos incrementales verificables**: Hito A (higiene `v0.2` y núcleo Go CLI/validador/`drift`), Hito B (**ODKN v0.3 Core**: sobres multi-firma, `snapshot.sig.json`, W3C CID/Bitstring, TUF bootstrap, `localpubkey`, `github`, MCP y `packager`) e Hito C (**Perfiles de Extensión Institucional v0.3**: `firmadigital.bo`, `oidcsession`, `did-webvh`, submódulo CI `gittuf-compiler` y `.odkn/origins/`). El `pyproject.toml` raíz permanece intacto.

#### Hito A — Higiene v0.2, Esquemas, Módulo Go Core, Cliente SSRF y Rama `refs/heads/odkn-drift`

##### 1. `usecases/odkn/README.md` (Modify)

*   **Type / Scope**: Promoción de la especificación normativa ODKN de `v0.2` a `v0.3`.
*   **Proposed Changes**:
    *   Actualizar rótulos `v0.2 -> v0.3` y retirar `x-odkn.drift` de §2, §3, §5 (`L136`, §5.5), §6.1, §6.2, §8 y ADR `D10`, documentando `refs/heads/odkn-drift` (`_run.json` + `<concept_id>.json`), `.gitattributes` normativo (`eol=lf`) y materialización en `.odkn/drift/` vía `odkn pack` / `odkn trust sync`.
    *   Añadir `x-odkn.did` y `x-odkn.trust_policy` en **§4** (`index.md` raíz, no §5).
    *   Actualizar **§6.1** (reglas opt-in de archivado crudo en `deprecated` bajo `ODKN-E006`), **§6.3** (añadir `odkn trust sync` y retirar mención a *socket wrapper en Python*), **§6.4** (layout `.odkn/`, sobres multi-firma, `index.sig.json`, `snapshot.sig.json`, frontera de confianza `.odkn/trust/`, W3C CID v1.0, Bitstring Status List v1.0) y **§7** (`ODKN-W007..W010`, `ODKN-E007`, `ODKN-E008` y tabla de subcódigos).
    *   Reescribir **§9** completo (arquitectura en Go `usecases/odkn/go/`, submódulo CI `tools/gittuf-compiler`, delegación SHACL a CI, Hitos A–C), actualizar **§10** (`D4`, `D9`, `D10` + nuevos ADRs `D12+`) y completar **§11** con referencias normativas v0.3.
*   **Rationale**: Convierte `usecases/odkn/README.md` en la especificación normativa autocontenida de ODKN v0.3 sin contradicciones internas.

##### 2. `usecases/odkn/schema/odkn-frontmatter.schema.json` (Modify)

*   **Type / Scope**: JSON Schema Draft 2020-12 (RE2-safe).
*   **Proposed Changes**: Subir `$id` y `title` a `v0.3`; retirar `$defs/driftState`, `conceptXOdkn.properties.drift` y el `$defs/rfc3339DateTime` huérfano; conservar `{ "required": ["drift"] }` en `bundleXOdkn.not.anyOf` (`L142`); añadir en `$defs/bundleXOdkn` las propiedades opcionales `did` (`anyOf: [{type: "null"}, {type: "string", pattern: "^did:[a-z0-9]+:[A-Za-z0-9._:%-]+$"}]`) y `trust_policy` (`anyOf: [{type: "null"}, {type: "string", enum: ["gradual", "signed-required"]}]`, OKF §11.2); añadir `did` y `trust_policy` a `conceptXOdkn.not.anyOf` para impedir su uso en conceptos `.md`.
*   **Rationale**: Cierra vacíos de validación en `conceptXOdkn` (`additionalProperties: true`) y alinea el esquema con OKF §11.2 y ODKN v0.3.

##### 3. `usecases/odkn/schema/odkn-drift.schema.json` (Create)

*   **Type / Scope**: JSON Schema Draft 2020-12 para `.odkn/drift/<concept_id>.json` y `_run.json`.
*   **Proposed Changes**: Definir esquema para archivos por concepto (`concept_id`, `checked_at`, `status` [`ok | drifted | network_error | skipped_deprecated`], `evidence_class: "observed_attestation"`, `distributions[]` con `target_ref`, `target_sha256` nullable, `probe_sha256` nullable, `etag` nullable, `range_probe` opcional, `tlog_receipt` opcional, `tlsnotary_proof` opcional `<1 MiB`, `summary` nullable) y `$defs/runHeartbeat` para `_run.json` (`run_at`, `git_main_sha`, `concepts_checked`, `drifted_count`, `error_count`).
*   **Rationale**: Fija el contrato de datos de `refs/heads/odkn-drift` con soporte para múltiples distribuciones.

##### 4. `usecases/odkn/samples/lapaz_movilidad/datasets/rutas-puma.md` (Modify) y `usecases/odkn/samples/lapaz_movilidad/.gitattributes` (Create)

*   **Type / Scope**: Bundle de ejemplo OKF/ODKN.
*   **Proposed Changes**: Retirar las líneas 65–68 (`drift:` en frontmatter) y actualizar la prosa de la línea 83 (*"el estado de chequeo CI se registra en `x-odkn.drift`..."*) para apuntar a `refs/heads/odkn-drift` / `.odkn/drift/datasets/rutas-puma.json`. Crear `.gitattributes` con `*.md text eol=lf`, `*.yaml text eol=lf`, `*.json text eol=lf`.
*   **Rationale**: Elimina toda referencia residual a `x-odkn.drift` y fija la normalización LF normativa en el ejemplo de referencia.

##### 5. `src/reference_agent/bundle/document.py` (Modify)

*   **Type / Scope**: Módulo core Python de parsing/serialización de documentos OKF.
*   **Proposed Changes**: Mantener `PyYAML` (`_Loader` YAML 1.1 con resolver `timestamp` desactivado) e incorporar el método `construct_mapping` (8 líneas de `skills/okf-generate/scripts/validate.py#L84-L91`) en el `_Loader` existente lanzando `OKFDocumentError` directamente (sin subclasear `yaml.YAMLError`).
*   **Rationale**: Cierra la brecha de claves duplicadas frente a `validate.py` (`E007`) preservando paridad YAML 1.1.

##### 6. `src/reference_agent/bundle/index.py` y `src/reference_agent/viewer/generator.py` (Modify)

*   **Type / Scope**: Generador de índices y visor HTML en Python.
*   **Proposed Changes**: En `index.py`, filtrar segmentos ocultos (`.odkn/`, `.hidden.md`) tanto en `_directories_to_index()` (`L69-L70`) como en `regenerate_indexes()` (`L101`); en `viewer/generator.py`, filtrar en `L113-L116`, conforme a OKF §3.2 ([`SPEC.md#L115`](../../SPEC.md#L115)).
*   **Rationale**: Impide generar `index.md` dentro de `.odkn/` y evita enlaces rotos en `viz.html`.

##### 7. `usecases/odkn/go/go.mod`, `usecases/odkn/go/go.sum` y `usecases/odkn/go/cmd/odkn/main.go` (Create)

*   **Type / Scope**: Módulo Go independiente y punto de entrada del binario estático `odkn`.
*   **Proposed Changes**:
    *   `go.mod` (Hito A): Declarar `module github.com/open-knowledge-format/odkn` (`go 1.24+`) con las dependencias mínimas de Hito A: `go.yaml.in/yaml/v3`, `github.com/santhosh-tekuri/jsonschema/v6` y `github.com/spf13/cobra`. (Las dependencias de Hito B y Hito C se incorporan mediante `Modify` en sus respectivos hitos para mantener `go mod tidy` limpio; **sin `github.com/gittuf/gittuf`** en el `go.mod` principal.)
    *   `cmd/odkn/main.go`: Registrar los subcomandos `validate`, `check-drift` (Hito A), `sign`, `trust init`, `trust sync`, `pack`, `mcp serve` (Hito B) y códigos de salida deterministas (`0`: OK, `1`: fallo de validación/verificación, `2`: error de uso/configuración).
*   **Rationale**: Produce un binario estático reproducible (`CGO_ENABLED=0`) con phasing limpio por hito.

##### 8. `usecases/odkn/go/pkg/okf/parser.go`, `usecases/odkn/go/pkg/odkn/models.go` y `usecases/odkn/go/pkg/httpclient/client.go` (Create)

*   **Type / Scope**: Parser OKF, modelos de dominio y cliente HTTP anti-SSRF/TOCTOU.
*   **Proposed Changes**:
    *   `pkg/okf/parser.go`: Parser sobre `go.yaml.in/yaml/v3` (`yaml.Node`), rechazo de claves duplicadas en `yaml.MappingNode`, preservación de `!!timestamp` como `string` (`node.Value`), aviso de linter en escalares ambiguos YAML 1.1 sin comillas, confinamiento con `os.OpenRoot(bundleRoot)`, validación de `concept_id` en segmentos UTF-8 NFC ([`SPEC.md#L385`](../../SPEC.md#L385), bloqueando caracteres de control, `\`, `.`/`..`, prefijo `.` y colisiones *case-insensitive*) y `provider_id` ASCII estricto (`^[a-z0-9][a-z0-9._-]*$`), derivación OKF §5.3 ([`SPEC.md#L323-L332`](../../SPEC.md#L323-L332)) y §5.5 ([`SPEC.md#L358-L369`](../../SPEC.md#L358-L369)).
    *   `pkg/odkn/models.go`: Estructuras Go (`DriftRecord`, `RunHeartbeat`, `ConceptAttestationFile`, `IndexAttestation`, `SnapshotAttestation`, `OriginProof`, `ProviderCID`, `AttributionResult`, `VerificationReport`, `Finding`, `NodeTrustConfig`).
    *   `pkg/httpclient/client.go`: `SafeClient` con `Proxy: nil`, `CheckRedirect` exigiendo `https://` sin *downgrade* (máx. 3), puerto `443` (con opción explícita `WithAllowHTTPForCRL()` habilitando `http://:80` exclusivamente para CRLs X.509 en `odkn trust sync`), timeouts de transporte, `MaxResponseHeaderBytes: 64 KiB`, `io.LimitReader` y `net.Dialer.Control` usando el validador puro `IsBlockedIP(netip.Addr) bool` (`netip.Addr.Unmap()` contra la tabla completa de rangos especiales IANA).
*   **Rationale**: Garantiza paridad OKF YAML 1.1 ∩ 1.2, confinamiento de filesystem a nivel de syscall y protección SSRF post-DNS.

##### 9. `usecases/odkn/go/pkg/validator/validator.go` y `usecases/odkn/go/pkg/drift/drift.go` (Create)

*   **Type / Scope**: Validador `v0.2`/`v0.3` y motor `odkn check-drift` sobre `refs/heads/odkn-drift`.
*   **Proposed Changes**:
    *   `pkg/validator/validator.go`: `ValidateBundle(bundleFS, opts)` con `santhosh-tekuri/jsonschema/v6` (`Compiler.AssertFormat()`), normalización OKF §11.2, `ODKN-E001..E006`, `ODKN-W001..W007`, escáner IPI unificado (`usecases/odkn/README.md` §6.3) y `status: deprecated` (`ODKN-E006` en `metadata[]`/`contracts[]`; datos crudos opt-in `<= 10 MiB` + lista blanca SPDX + PII). Gancho `VerifyCrypto` activado en Hito B.
    *   `pkg/drift/drift.go`: `RunDriftCheck(ctx, bundleRoot, opts)` usando `httpclient.SafeClient`, lectura `Range` acotada (Parquet en dos pasos: últimos 8 bytes `footer_len`+`PAR1` + segundo `Range` exacto `<= 4 MiB`; cabecera CSV `<= 64 KiB`, con fallback `io.LimitReader` ante `200 OK`), regla `ok` vs `drifted` solo ante ruptura de `odcs.yaml`/`openapi.yaml`, JSON determinista (`SetEscapeHTML(false)` + `\n`) y escritura en `refs/heads/odkn-drift` vía `git` plumbing (`hash-object`/`mktree`/`commit-tree`/`update-ref`, ejecutado solo en CI fuera de runtime offline).
*   **Rationale**: Entrega núcleo operativo `v0.2` verificable antes de activar criptografía.

#### Hito B — ODKN v0.3 Core: Sobres Multi-Firma, W3C CID/Bitstring, 2 Proveedores Base, MCP y `packager`

##### 10. `usecases/odkn/go/go.mod` (Modify), `usecases/odkn/schema/odkn-attestation.schema.json` y `usecases/odkn/schema/odkn-provider-cid.schema.json` (Create)

*   **Type / Scope**: Dependencias Go de Hito B y JSON Schemas Draft 2020-12 Core.
*   **Proposed Changes**:
    *   `go.mod` (Modify): Añadir `github.com/in-toto/in-toto-golang`, `github.com/secure-systems-lab/go-securesystemslib` (subpaquete `dsse`), `github.com/sigstore/sigstore-go`, `github.com/modelcontextprotocol/go-sdk` y `golang.org/x/crypto`.
    *   `odkn-attestation.schema.json`: Contenedor `attestations[]` discriminado por MIME `mediaType` (`application/vnd.dsse.envelope.v1+json`, `application/vnd.dev.sigstore.bundle.v0.3+json`, `application/vc+jwt`), `$defs` para `index.sig.json` (`https://odkn.org/index-attestation/v0.3`) y `snapshot.sig.json` (`https://odkn.org/snapshot-attestation/v0.3`, mapa `{concept_id -> {file_sha256}}` + `expires_at`), prohibición de `urn:odkn:*` en `subject[]`.
    *   `odkn-provider-cid.schema.json`: Subconjunto W3C CID v1.0 (`$defs/providerCid`, `$defs/registryManifest`, `$defs/nodeTrustConfig` para `~/.config/odkn/trust_providers.yaml` incluyendo `roles: ["concept_signer", "bundle_maintainer"]`).
*   **Rationale**: Fija las dependencias Core y los contratos normativos de v0.3 con `$defs` claramente deslindados.

##### 11. `usecases/odkn/go/pkg/providers/base.go`, `registry.go`, `cid.go`, `statuslist.go` y `usecases/odkn/go/pkg/providers/tuf/root.json` (Create)

*   **Type / Scope**: Motor extensible de proveedores W3C, raíz TUF embebida y caché offline de estado.
*   **Proposed Changes**:
    *   `base.go`: Interfaz `VerificationProvider` (`ID`, `Sync`, `Verify` retornando `AttributionResult` con `ValidUntil`).
    *   `tuf/root.json`: Archivo `root.json` TUF M-de-N (~2 KB) embebido vía `go:embed` (root de desarrollo/test durante Hito B hasta formalizar ceremonia de custodios; cero proveedores embebidos).
    *   `registry.go`: `InitTrustRegistry` (verifica manifiesto remoto con `tuf/root.json`, exige `--root-file`/`--root-sha256` en `--registry-url` personalizado, soporta `--local-only`) y `LoadRegistry` aplicando precedencia estricta (`~/.config/odkn/trust_providers.yaml` como única fuente de `trusted_by_node: true` y roles; `.odkn/trust/` como caché no confiable); `odkn trust sync` materializa también `refs/heads/odkn-drift` en `.odkn/drift/` en clones locales.
    *   `cid.go` y `statuslist.go`: Resolución offline W3C CID v1.0 y verificación $O(1)$ de **W3C Bitstring Status List v1.0** (descompresión GZIP limitada a `16 MiB` vía `io.LimitReader`, `statusSize` 1/2/4/8 bits, frescura verificada por `validUntil` firmado).
*   **Rationale**: Cierra el bootstrap TUF sin TOFU y la verificación offline de revocación resistente a replay y bombas GZIP.

##### 12. `usecases/odkn/go/pkg/providers/localpubkey.go` y `usecases/odkn/go/pkg/providers/github.go` (Create)

*   **Type / Scope**: Dos proveedores base Core de verificación offline.
*   **Proposed Changes**:
    *   `localpubkey.go`: Verificación Ed25519/SSH directa (`crypto/ed25519`, `golang.org/x/crypto/ssh`) contra llaves fijadas en `~/.config/odkn/trust_providers.yaml`.
    *   `github.go`: Verificación offline vía `sigstore-go` de Sigstore Bundle v0.3 contra TUF `trusted_root.json` (`timestamp.json` firmado).
*   **Rationale**: Valida extremo a extremo firma humana local y firma CI/GitHub.

##### 13. `usecases/odkn/go/pkg/attestation/attestation.go`, `usecases/odkn/go/pkg/mcp/server.go` y `usecases/odkn/go/pkg/packager/packager.go` (Create)

*   **Type / Scope**: Emisión/verificación de sobres, servidor MCP offline (`<10 ms` en caliente) y empaquetador/lector portable.
*   **Proposed Changes**:
    *   `pkg/attestation/attestation.go`: `SignConcepts` (`odkn sign --pr` en sobres individuales, `odkn sign --index` para `index.sig.json`, `SignSnapshot` para `snapshot.sig.json`) y `VerifyConceptAttestation` aplicando exhaustivamente Tabla 2 (`ODKN-E007`, `ODKN-E008`, `ODKN-W008`, `ODKN-W010`, `SIG_ASSET_OMITTED`, `SIG_REVOKED_OR_SUSPENDED`, `SIG_DUPLICATE_ENVELOPE`, `SIG_ROLLBACK_DETECTED`, `SIG_EXPIRED`, `INDEX_SIG_INVALID`, `SNAPSHOT_EXPIRED`).
    *   `pkg/mcp/server.go`: Servidor MCP stdio sobre `github.com/modelcontextprotocol/go-sdk` (`list_concepts`, `get_concept`, `search_concepts`, `get_trust_report`), caché en memoria con invalidación en dos niveles (carga única en tarballs/zips; *Global Trust & Policy Epoch* por `stat`/LRU en clones locales) + `recheck_at` $O(1)$ (`min(concept.stale_after, snapshot.expires_at, min(att.ValidUntil))`), payload exacto de §2.5 y perfiles `--min-trust` de Tabla 3.
    *   `pkg/packager/packager.go`: `PackBundle` (fusiona `main` + `refs/heads/odkn-drift` en `.odkn/drift/`, emite `snapshot.sig.json`, preserva `.odkn/` en tar/zip sin `.git/` y rechaza symlinks/hardlinks; soporte OCI añadido en Hito C) y `OpenBundleFS(path)` (devuelve `fs.FS` seguro sobre directorio vía `os.OpenRoot` o tarball/zip rechazando symlinks y *path traversal* para `validate` y `mcp serve`).
*   **Rationale**: Entrega ODKN v0.3 Core usable extremo a extremo en CLI, CI y MCP offline.

##### 14. `skills/odkn-consume/SKILL.md` (Create)

*   **Type / Scope**: Skill de agente para consumo de bundles ODKN v0.3.
*   **Proposed Changes**: Guías sobre interpretación de `trust_tier` vs `crypto_tier` vs `crypto_verified` vs `origin_verified` vs `drift_status`, lectura prioritaria de `odcs.yaml`/`openapi.yaml` y `--min-trust`.
*   **Rationale**: Evita lecturas redundantes y confusión de niveles de confianza por agentes IA.

#### Hito C — Perfiles de Extensión Institucional v0.3 (`firmadigital.bo`, `oidcsession`, `did-webvh`, `gittuf` y `.odkn/origins/`)

##### 15. `usecases/odkn/go/go.mod` (Modify), `usecases/odkn/schema/odkn-origin.schema.json`, `usecases/odkn/schema/odkn-policy-lock.schema.json` y `usecases/odkn/go/pkg/origins/origins.go` (Create)

*   **Type / Scope**: Dependencias Go de Hito C, esquemas Draft 2020-12 y verificador offline de pruebas de origen.
*   **Proposed Changes**:
    *   `go.mod` (Modify): Añadir `oras.land/oras-go/v2`, `github.com/lestrrat-go/jwx/v2`, `github.com/digitorus/timestamp` y `github.com/gowebpki/jcs`.
    *   `odkn-origin.schema.json`: Subesquemas para `oci_referrer`, `rfc9421_http`, `cidv1_merkle`, `iceberg_snapshot` con `target_ref`, `subject_digest`, `verified_at`, `provider_id`.
    *   `odkn-policy-lock.schema.json`: Esquema para `.odkn/trust/policy.lock.dsse.json` (`rsl_entry_id`, `compiled_at`, `expires_at`, reglas `path_glob`, roles, `revoked_keys` con `key_compromise` vs `superseded`).
    *   `pkg/origins/origins.go`: Sincronización out-of-band (`oras-go` OCI v1.1.1 / RFC 9421 + `Repr-Digest`) y verificación offline comprobando vínculo con `<concept_id>.md` y degradación `ORIGIN_DIGEST_DRIFTED` ante divergencia con `drift.target_sha256` (más soporte de empaquetado OCI en `pkg/packager/packager.go`).
*   **Rationale**: Cierra contratos de pruebas de origen y lockfile `gittuf` impidiendo sustitución entre conceptos.

##### 16. `usecases/odkn/go/pkg/providers/firmadigital.go`, `oidcsession.go`, `didwebvh.go`, `gittuflock.go` y `usecases/odkn/go/tools/gittuf-compiler/go.mod`, `main.go` (Create)

*   **Type / Scope**: Adaptadores institucionales y submódulo CI independiente para `gittuf`.
*   **Proposed Changes**:
    *   `firmadigital.go`: Verificación offline X.509 (`crypto/x509`) contra cadenas CA de `firmadigital.bo` (ADSIB) / eIDAS QSeal + OID institucional en CID + sellos RFC 3161 (`digitorus/timestamp`, exigiendo `x509.ExtKeyUsageTimeStamping`) + CRL (`nextUpdate` firmado) / CRLite.
    *   `oidcsession.go`: Verificación offline de `application/vc+jwt` (`lestrrat-go/jwx/v2`) contra JWKS históricos en CID y Bitstring Status List, o llave efímera con vínculo IdP obligatorio (`cnf.jwk` / certificado tipo Fulcio) + prueba TSA RFC 3161 / Rekor v2 dentro de `[iat, exp]`.
    *   `didwebvh.go`: Verificación offline de `<prefix>.did.jsonl` + `<prefix>.did-witness.json` con `github.com/gowebpki/jcs` (`eddsa-jcs-2022`) y enlace RFC 9727 en `Sync()`.
    *   `gittuflock.go` (en `odkn`): Verificador offline $O(1)$ en Go puro de `.odkn/trust/policy.lock.dsse.json` (verificando firma delegada por `root` de `gittuf`, `expires_at` y `revoked_keys`).
    *   `usecases/odkn/go/tools/gittuf-compiler/go.mod`, `go.sum` y `main.go`: Submódulo CI separado que importa `github.com/gittuf/gittuf/experimental/gittuf` (requiriendo `git` en `PATH` únicamente en CI/sync) para compilar `refs/gittuf/policy` hacia `policy.lock.dsse.json`.
*   **Rationale**: Completa el soporte institucional LATAM/UE y de gobernanza `gittuf` sin inflar el binario `odkn` ni invocar subprocesos en runtime offline.

#### Pruebas y Corpus Golden (Transversal a Hitos A–C)

##### 17. `tests/test_document.py`, `tests/test_index.py` y `tests/test_viewer.py` (Modify)

*   **Type / Scope**: Pruebas unitarias existentes del repositorio raíz (`reference-agent` en Python).
*   **Proposed Changes**: Añadir pruebas de rechazo de claves YAML duplicadas (`OKFDocumentError`) en `test_document.py`, y verificar que `.odkn/` y `.hidden.md` son ignorados en `_directories_to_index`, `regenerate_indexes` (`test_index.py`) y `test_viewer.py`.
*   **Rationale**: Evita regresiones en `reference_agent`.

##### 18. `usecases/odkn/go/pkg/.../*_test.go` y `usecases/odkn/go/testdata/golden/` (Create)

*   **Type / Scope**: Suite de pruebas unitarias, integración, benchmarks y corpus *golden* YAML 1.1 ∩ 1.2 (todos los tests de proveedores de Hitos B y C emplean fixtures criptográficos sintéticos deterministas en `testdata/`, sin tráfico de red ni tokens físicos).
*   **Proposed Changes**:
    *   **Hito A:** `testdata/golden/yaml_parity/` (subconjunto portable YAML 1.1 ∩ 1.2 + claves duplicadas + `!!timestamp` + dotfiles + `concept_id` UTF-8 NFC), `pkg/validator/validator_test.go` (los 2 esquemas de Hito A, `ODKN-W007`, `ODKN-E006` con lista blanca SPDX/10 MiB/PII/IPI), `pkg/drift/drift_test.go` (`refs/heads/odkn-drift`, `_run.json`, `ok` vs `drifted`, Parquet 2-step `Range` + `200 OK` cap) y `pkg/httpclient/client_test.go` (`IsBlockedIP` tabla IANA completa, `::ffff:127.0.0.1`, `169.254.169.254`, `Proxy: nil`, redirect downgrade y `WithAllowHTTPForCRL()`).
    *   **Hito B:** 2 esquemas Core, `pkg/providers/providers_test.go` (`odkn trust init` TUF M-de-N, rechazo de TOFU sin `--root-file`/`--root-sha256`, `--local-only`, `.odkn/trust/` malicioso sin `trusted_by_node`, Bitstring Status List `valid`/`revoked`/`suspended`/bomba GZIP >16 MiB, `localpubkey`, `github`), `pkg/attestation/attestation_test.go` (`odkn sign --pr` sin tocar `index.sig.json`, co-firmas heterogéneas, `snapshot.sig.json` bloqueando `SIG_ROLLBACK_DETECTED`, `SNAPSHOT_EXPIRED` como `ODKN-W008` en `discovery`, `ODKN-W010`, `SIG_ASSET_OMITTED`, `ODKN-E007`, `ODKN-E008`), `pkg/packager/packager_test.go` (`PackBundle` + `OpenBundleFS` sin `.git/` y rechazo de symlinks) y `pkg/mcp/server_test.go` (contrato MCP de §2.5 y Tabla 3, invalidación en dos niveles y por `recheck_at`, `--min-trust`, `BenchmarkMCPGetConcept` p95 `<10 ms`).
    *   **Hito C:** 2 esquemas institucionales, `pkg/origins/origins_test.go` (4 `origin_type`, rechazo de sustitución de `target_ref`, `ORIGIN_DIGEST_DRIFTED`), `pkg/providers/institutional_test.go` (`firmadigital` con cert vencido + TSA válido antes de expiración vs posterior + CRL, `oidcsession` con `vc+jwt` + rotación JWKS + llave efímera `cnf.jwk` con/sin TSA, `didwebvh` JCS, `gittuflock` `key_compromise` vs `superseded` + `expires_at`) y `tools/gittuf-compiler/main_test.go`.
*   **Rationale**: Valida cada hito con criterios de aceptación independientes, offline y sin dependencias externas de Python/GCP.

### Verification Plan

*   **Gate Hito A (`v0.2`):**
    *   `pytest -v tests/` (core `reference-agent` Python, `pyproject.toml` raíz sin cambios).
    *   `cd usecases/odkn/go && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -buildid=" -o bin/odkn ./cmd/odkn` y `go test -race -cover ./pkg/okf/... ./pkg/odkn/... ./pkg/httpclient/... ./pkg/validator/... ./pkg/drift/...`.
    *   `python skills/okf-generate/scripts/validate.py usecases/odkn/samples/lapaz_movilidad --strict`, `python skills/okf-consume/scripts/scan.py usecases/odkn/samples/lapaz_movilidad` y validación cruzada de `testdata/golden/yaml_parity/` entre `go test ./pkg/okf/...` y `validate.py` (0 discrepancias).
*   **Gate Hito B (`v0.3 Core`):**
    *   `cd usecases/odkn/go && go test -race -cover ./...` y `govulncheck ./...`.
    *   Pruebas de `odkn trust init` (`go test -run TestInitTrustRegistry ./pkg/providers/...`): verificación TUF M-de-N, rechazo de `--registry-url` sin `--root-file` ni `--root-sha256`, y modo `--local-only`.
    *   Prueba offline en tarball portable sin `.git/`: `odkn pack` + `odkn validate --verify --require-signed` con red deshabilitada, confirmando detección de `ODKN-E007` (`SIG_ASSET_MISMATCH`, `SIG_ASSET_OMITTED`, `SIG_ROLLBACK_DETECTED` vía `snapshot.sig.json`, `SIG_DUPLICATE_ENVELOPE`) y `ODKN-E008` (`ATTESTATION_MISSING_STRICT`).
    *   `cd usecases/odkn/go && go test -bench=BenchmarkMCPGetConcept -benchmem ./pkg/mcp/...` confirmando p95 `<10 ms` en 100 consultas calientes e invalidación inmediata ante cambio de asset, revocación Bitstring o vencimiento de `recheck_at`.
*   **Gate Hito C (`Perfiles de Extensión Institucional v0.3`):**
    *   `cd usecases/odkn/go/tools/gittuf-compiler && go test -race ./...` (compilación `policy.lock.dsse.json`) y `cd usecases/odkn/go && go test -race -cover ./...` cubriendo `firmadigital`, `oidcsession`, `didwebvh`, `gittuflock` y `origins`.
*   **Cobertura mínima:** `>= 85 %` en `usecases/odkn/go/pkg/...`, `>= 90 %` en `pkg/httpclient` (100 % en validadores puros `IsBlockedIP` y `CheckRedirect`) y 100 % en reglas `ODKN-E005..E008`.

--------------------------------------------------------------------------------

*Drafted with EGM*
