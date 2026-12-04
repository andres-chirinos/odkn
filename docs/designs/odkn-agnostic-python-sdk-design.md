# SDK Base Agnóstico Extensible ODKN v0.3 en Python (`usecases/odkn/python/`)

* **Autor:** andreschirinos
* **Estado:** Proposed
* **Fecha:** 2026-12-03

---

## Overview

`usecases/odkn/python/` aloja el paquete Python independiente `odkn` del perfil **Open Data Knowledge Network (ODKN v0.3)** sobre **Open Knowledge Format (OKF v0.3)**, con cuatro dependencias mínimas (`pyyaml`, `jsonschema`, `cryptography`, `click` más la biblioteca estándar de Python) y desacoplado de `src/reference_agent/` y de las dependencias de Google Cloud de upstream OKF.

Este diseño evoluciona `odkn` hacia un **SDK base agnóstico a país e institución** que cubre el ciclo **publicar, validar, verificar y lectura local verificada** en modo offline, sirviendo como base componible para paquetes especializados externos: **`odkn-bolivia`** (publicadores y custodios nacionales autorizados más proveedores de firma digital), **`ckanext-odkn`** (extensión de publicación desde portales CKAN) y **`datamesh-sdk`** (motor analítico DuckDB con Policy Enforcement Point, PEP, basado en RFC 9457). El diseño corrige defectos bloqueantes de conformidad y empaquetado ya existentes en el paquete Python, introduce un motor de proveedores criptográficos con carga perezosa e inversión de autoridad, añade protección offline contra *rollback* y eliminación de políticas mediante `snapshot.sig.json`, e incorpora lectura offline acotada de señales de *drift* (deriva de distribuciones remotas).

---

## The Problem

La auditoría técnica de [`usecases/odkn/python/`](../../usecases/odkn/python/) reveló seis brechas bloqueantes que impiden construir paquetes downstream sobre `odkn`:

1. **Defectos de conformidad y empaquetado ya presentes en el código base:**
   - `generate_manifest()` ([`attestation.py:208-218`](../../usecases/odkn/python/src/odkn/attestation.py#L208-L218)) emite claves (`concept_path`, `access_path`, `policy_path`) rechazadas por `odkn-manifest.schema.json` (`additionalProperties: false`), haciendo que todo `.tar.gz` generado por `odkn pack` falle `odkn validate`.
   - `sign_index_ed25519()` ([`attestation.py:197`](../../usecases/odkn/python/src/odkn/attestation.py#L197)) omite `"kind": "index"` exigido por `odkn-attestation.schema.json`.
   - [`schemas.py:21-24`](../../usecases/odkn/python/src/odkn/schemas.py#L21-L24) resuelve los JSON Schemas por ruta relativa al repositorio (`parents[3] / "schema"`), lo cual falla al instalar `odkn` como wheel o `sdist` en `site-packages/` desde un paquete externo como `odkn-bolivia`. Además faltan esquemas registrados en `SCHEMA_NAMES`.
2. **Sin costuras de extensión seguras para paquetes downstream (`odkn-bolivia`, `ckanext-odkn`, `datamesh-sdk`):**
   - `attestation.py` tiene `_verify_dsse_localpubkey` fijo en tres lugares; no existe interfaz de proveedores (`VerificationProvider`) ni descubrimiento seguro por metadatos de paquete Python (PEP 621 `entry_points`).
   - `NodeProviderOverride` carece de un bloque de configuración propia por proveedor y `odkn-provider-cid.schema.json` solo permite dos roles (`concept_signer`, `bundle_maintainer`), omitiendo los tres roles de Capa 2/3 y `custodians`.
   - No existe un punto de lectura verificada de assets locales ni una fachada componible de sesión para paquetes downstream.
3. **Brechas *fail-open* y de tiempo entre verificación y uso (TOCTOU) en `attestation.py` y `verifier.py`:**
   - [`attestation.py:305`](../../usecases/odkn/python/src/odkn/attestation.py#L305) omite la validación de `required_role` cuando `roles` está vacío (una llave confiable sin roles puede firmar descriptores ejecutables `cli-sandbox`).
   - Solo se inspecciona la primera firma de cada sobre Dead Simple Signing Envelope (DSSE v1.0), sin detectar sobres duplicados (`SIG_DUPLICATE_ENVELOPE`), sin validar expiración (`SIG_EXPIRED`), sin emitir `SIGNER_UNAUTHORIZED` en Capas 2 y 3, y sin verificar `AUTHORITY_CLAIM_UNAUTHORIZED` para `attestation_role: custodian`.
   - `BundleVerifier.reload()` re-lee archivos de disco tras `verify_bundle_fs()`, dejando una ventana TOCTOU interna.
4. **Ausencia de protección anti-*rollback* y anti-*policy-stripping* en tarballs:**
   - No existe firma ni verificación de `.odkn/attestations/snapshot.sig.json`. Sin un snapshot firmado que cubra el inventario completo de `.odkn/*`, un atacante puede reproducir un tarball antiguo o borrar `.odkn/policy/<id>.policy.json` para evadir guardrails.
5. **Lectura offline de `.odkn/drift/` desconectada y CLI de firma/bootstrap incompleta:**
   - Los campos de deriva (`drift_status`, `observed_attestation`) permanecen en valores por defecto y `cli.py` no expone `odkn sign` ni `odkn trust init --local-only`.
6. **Falta suite de conformidad independiente del lenguaje para `odkn verify`:**
   - `conformance/suite.json` solo prueba `odkn validate`; faltan vectores deterministas aislados del entorno del host para validar `odkn-verify-result.schema.json`.

---

## Goals

1. **Conformidad de esquemas y empaquetado portable:** Todo tarball producido por `odkn pack` valida sin errores contra los 10 esquemas de `usecases/odkn/schema/`, y todos los esquemas se cargan correctamente tanto desde wheel/`sdist` en `site-packages/` como en desarrollo editable.
2. **Extensibilidad agnóstica por composición y sin riesgo de ejecución arbitraria de código (ACE):** Un paquete externo (como `odkn-bolivia`) puede registrar proveedores criptográficos y presets de confianza sin modificar `odkn`, con carga perezosa condicionada a lista blanca explícita e inversión de autoridad en el núcleo.
3. **Integridad offline de snapshots, roles y políticas:** Cierre del bypass de roles vacíos, detección de firmas duplicadas y expiradas, validación de custodios, lectura única anti-TOCTOU y verificación de `snapshot.sig.json` contra *policy-stripping* y *rollback* monotónico (cuando se provee directorio de estado).
4. **Ciclo completo desde CLI y lectura offline de deriva:** Proveer `odkn sign`, `odkn trust init --local-only`, lectura offline acotada de `.odkn/drift/` en `BundleVerifier`/`MCPServer`, lectura local verificada de assets en `BundleVerifier`, y la suite determinista `usecases/odkn/conformance/verify-suite.json`.
5. **Cero dependencias externas nuevas:** Mantener exclusivamente `pyyaml`, `jsonschema`, `cryptography`, `click` y la biblioteca estándar de Python 3.11+.

---

## Non-Goals

1. **Sin proveedores específicos de Bolivia en este repositorio:** `firmadigital.bo` y `ciudadaniadigital.bo` viven en el paquete downstream `odkn-bolivia` vía `entry_points`.
2. **Sin cliente HTTP resistente a Server-Side Request Forgery (SSRF) ni `odkn check-drift` activo en Fase 1:** El sondeo de red y la escritura sobre `refs/heads/odkn-drift` quedan diferidos a Fase 2 o un extra opcional `odkn[net]` para mantener el SDK base offline.
3. **Sin W3C Bitstring Status List v1.0 completo ni `.odkn/origins/` criptográfico en Fase 1:** Se difieren a Fase 2 hasta existir emisores reales, evitando reportar verificación de origen sin validación criptográfica.
4. **Sin motores analíticos (DuckDB/Polars/Arrow), servidores PEP con Demonstrating Proof-of-Possession (DPoP) ni registro dinámico de conectores ejecutables en el core:** Los motores externos consumen `VerifyConceptResult` directamente desde paquetes downstream.
5. **Sin tocar [`SPEC.md`](../../SPEC.md) (OKF v0.3) ni `src/reference_agent/`.**

---

## Critical User Journeys (CUJs)

### CUJ 1: Paquete downstream `odkn-bolivia` verifica un bundle con proveedores y custodios nacionales
* **Given:** Un proyecto externo instala `odkn` desde wheel junto con `odkn-bolivia`, que registra un proveedor de firma nacional y expone un preset de `NodeTrustConfig` con custodios autorizados y parámetros de CA/CRL.
* **When:** Un consumidor instancia el verificador componiendo el preset de confianza de `odkn-bolivia` y verifica un concepto del bundle.
* **Then:** `odkn` carga los esquemas empaquetados sin rutas del repositorio, carga perezosamente solo el proveedor habilitado en `NodeTrustConfig`, evalúa roles, custodios, FIRST Traffic Light Protocol (TLP 2.0) y hashes verificados, y devuelve un `VerifyConceptResult` conforme al esquema.

### CUJ 2: Extensión publicadora (`ckanext-odkn`) firma, empaqueta y verifica un bundle con snapshot
* **Given:** Un publicador genera un bundle con conceptos, descriptores de acceso/política y llaves de firma por rol (`concept_signer`, `ops_signer`, `governance_signer`, `bundle_maintainer`).
* **When:** Firma las capas y `snapshot.sig.json` con `odkn sign` (o la API de `attestation.py`), empaqueta con `odkn pack` y valida/verifica el tarball en perfil `production` con `--state-dir` configurado.
* **Then:** La validación y verificación pasan con código `0` (incluyendo `.odkn/manifest.json` e `index.sig.json`). Si un atacante elimina un `.policy.json`, inyecta archivos no declarados o intenta reproducir un tarball de generación anterior contra el mismo `--state-dir`, el verificador rechaza *fail-closed* con `ODKN-E007`.

### CUJ 3: Lectura local verificada anti-TOCTOU y consumo por motores externos
* **Given:** Un bundle verificado contiene un concepto `TLP:CLEAR` con un archivo CSV local y señales de deriva offline en `.odkn/drift/`.
* **When:** Un consumidor básico lee el archivo local mediante el verificador (o un motor externo como `datamesh-sdk` consume el `VerifyConceptResult` para ejecutar DuckDB).
* **Then:** La lectura falla cerrado si el concepto no pasó verificación o si los bytes leídos no coinciden con `verified_hashes`; los datos de `.odkn/drift/` se exponen saneados como señal no autoritativa dentro de `observed_attestation`.

---

## Technical Plan (Architecture)

### 0. Glosario de Capas, Roles y Perfiles de Confianza

| Dimensión | Valores normativos en ODKN v0.3 |
| :--- | :--- |
| **3 Capas del bundle** | **Capa 1:** conceptos `.md` + `index.md` (OKF v0.3 + `x-odkn`). **Capa 2:** descriptores de acceso `.odkn/access/<cid>.access.json`. **Capa 3:** hints no autoritativos de gobernanza `.odkn/policy/<cid>.policy.json`. |
| **5 Roles de firma (`signerRole`)** | `concept_signer` (Capa 1 `.md`), `ops_signer` (Capa 2 `access`), `cli_executor_signer` (Capa 2 `cli-sandbox`), `governance_signer` (Capa 3 `policy`), `bundle_maintainer` (`index.sig.json` y `snapshot.sig.json`). |
| **Perfiles `--min-trust`** | `discovery` (permite no firmados; rechaza `ODKN-E007`), `production` (exige `crypto_verified` con `human-signed` o `institution-signed`), `regulated` (exige `human-reviewed`, no vencido e `institution-signed`). |
| **Códigos clave** | `ODKN-E007` (error criptográfico/integridad/rollback), `ODKN-E008` (ausencia de firma en modo estricto), `ODKN-W008` (snapshot/raíz vencido en `discovery`), `ODKN-W010` (firmante no autorizado en `discovery`). |

### 1. Arquitectura Modular y Composición con Paquetes Downstream

```mermaid
flowchart TB
    subgraph Core["odkn (usecases/odkn/python — SDK Base Agnóstico Offline)"]
        Schemas["schemas.py (importlib.resources)\nJSON Schemas Draft 2020-12"]
        OKF["okf.py + models.py + tlp.py\nBundleFS, YAML 1.1∩1.2, FIRST TLP 2.0"]
        Prov["providers.py\nVerificationProvider + ProviderRegistry\n(lazy PEP 621 'odkn.providers')"]
        Att["attestation.py\nDSSE v1.0 + snapshot.sig.json + manifest"]
        Val["validator.py\nODKN-E001..E012, W001..W013"]
        Ver["verifier.py (BundleVerifier)\nSingle-read fail-closed, drift offline,\nread_verified_asset()"]
        Pack["packager.py\nopen_bundle() acotado + .tar.gz"]
        Client["client.py (ODKNClient)\nFábrica componible de sesión"]
        MCP["mcp_server.py + cli.py\n(validate, verify, sign, pack, trust, mcp)"]
        Schemas --> Val
        Schemas --> Att
        Schemas --> Ver
        OKF --> Att --> Ver
        Prov --> Att
        Pack --> Ver
        Ver --> Client
        Val --> Client
        Ver --> MCP
        MCP --> Client
    end

    subgraph Downstream["Paquetes Downstream (Composición, sin herencia múltiple)"]
        BO["odkn-bolivia\nPreset NodeTrustConfig + plugins\nen entry_points 'odkn.providers'"]
        CKAN["ckanext-odkn\nUsa attestation + packager para publicar"]
        DM["datamesh-sdk\nConsume VerifyConceptResult (DuckDB + PEP RFC 9457)"]
    end

    Prov -. "entry_points 'odkn.providers'" .-> BO
    Client -. "inyecta NodeTrustConfig preset" .-> BO
    Att -. "API de firma y empaquetado" .-> CKAN
    Ver -. "VerifyConceptResult" .-> DM
```

### 2. Motor de Proveedores (`providers.py`): Carga Perezosa e Inversión de Autoridad

- **Contratos inmutables:**
  - `VerificationContext` (congelado, con vistas de solo lectura sobre mapas): expone `node_config`, `provider_config` (con subobjeto explícito `config: dict[str, Any]` para parámetros del plugin como `ca_bundle_path`, `crl_path`, `oidc_issuer`, manteniendo `additionalProperties: false` en el nivel superior de `NodeProviderOverride` para evitar typos *fail-open* como `revoked_keys`), `now` y `bundle` (solo lectura).
  - `ProviderEvidence`: devuelve evidencia criptográfica cruda (`statement`, `subject_id`, `raw_status`, `valid_until`, `error_subcode`, `error_message`). No incluye `claimed_entity_type` ni `trusted_by_node`.
  - `VerificationProvider` (`@runtime_checkable Protocol`): `provider_id`, `can_verify(entry)` y `verify(entry, ctx) -> list[ProviderEvidence]` (retorna una evidencia por firma en `envelope.signatures[]`, o lista de 1 elemento en formatos de firma única).
- **`ProviderRegistry`:**
  - `LocalPubKeyProvider` (`"localpubkey"`) se registra directamente como built-in reservado e inmutable (no se declara en `entry-points` de `pyproject.toml`; cualquier plugin externo que intente usar `"localpubkey"` o colisionar con otro `provider_id` falla cerrado).
  - Descubre `importlib.metadata.entry_points(group="odkn.providers")` de forma **perezosa**: solo invoca `ep.load()` si `provider_id` figura en `NodeTrustConfig.providers` con `enabled=True`.
  - Acepta inyección explícita `providers={...}` para pruebas deterministas aisladas del entorno.
- **Autoridad centralizada en `attestation.py`:**
  - Envuelve `provider.verify()` en captura *fail-closed* (`ODKN-E007` ante excepciones o fechas sin zona horaria).
  - Calcula `trusted_by_node` desde `NodeTrustConfig`: para `localpubkey` por pertenencia en `public_keys`; para proveedores X.509/OIDC por pertenencia en `allowed_subjects` (o `trust_provider_verified: bool = False` opt-in explícito). Calcula `entity_type` exclusivamente desde `provider_config.entity_type`.
  - Evalúa todas las firmas en `signatures[]` y todos los sobres en `attestations[]`: detecta `SIG_DUPLICATE_ENVELOPE` en ambos niveles, valida `SIG_EXPIRED` (`now >= expires_at` / `now >= valid_until`), exige rol *fail-closed* (rechazando si `required_role` no está en `roles`, incluso cuando `roles` está vacío), emite `SIGNER_UNAUTHORIZED` en Capas 2/3, y verifica `AUTHORITY_CLAIM_UNAUTHORIZED` contrastando `evidence.subject_id` contra `NodeTrustConfig.custodians` (mapa `concept_id_o_prefijo -> subject_id`) cuando `predicate.attestation_role == "custodian"`.
  - Regla de agregación multi-firma: cualquier fallo de integridad de digest (`SIG_MD_MISMATCH`, `SIG_ASSET_MISMATCH`, `SIG_ASSET_OMITTED`) o sobre duplicado envenena el reporte (`crypto_verified = False`); en firmas independientes válidas sobre los mismos bytes, prevalece el nivel criptográfico más alto entre atribuciones confiables válidas.

### 3. `snapshot.sig.json` Anti-*Rollback*, Anti-*Policy-Stripping* y Lectura Única

1. **Estructura y firma de `snapshot.sig.json`:**
   - `sign_snapshot_ed25519(bundle_root, private_key, key_id, expires_at=None, generation=1, now=None)` (TTL por defecto: 30 días desde `now`) usa el campo estándar **`subject[]`** de `in-toto Statement v1` para fijar los SHA-256 de `index.md`, `.odkn/attestations/index.sig.json`, `.odkn/attestations/{concepts,access,policy}/*`, `.odkn/access/*` y `.odkn/policy/*`.
   - El `predicate` firmado DSSE contiene `bundle_id` lógico estable (`x-odkn.did` o `x-odkn.base_uri` de `index.md`; si ambos faltan, `sign_snapshot_ed25519` rechaza *fail-closed* con `ValueError`), `expires_at` y `generation` (`>= 1`). El contenedor JSON externo incluye `"kind": "snapshot"` y `"expires_at"` idéntico al firmado (discrepancia -> `ODKN-E007` / `SIG_INVALID_CRYPTO`).
   - Tanto `index.sig.json` como `snapshot.sig.json` exigen `ROLE_BUNDLE_MAINTAINER` (`bundle_maintainer`). Para compatibilidad con bundles `0.3.0`, `verify_bundle_fs` acepta temporalmente `index.sig.json` sin `"kind": "index"` mientras `sign_index_ed25519` ya lo emite siempre.
2. **Verificación anti-*rollback* y anti-*policy-stripping*:**
   - Comprueba `now >= expires_at` (`SNAPSHOT_EXPIRED`: `ODKN-W008` en `discovery`, `ODKN-E007` en `production`/`regulated`/`require_signed`).
   - Exige igualdad exacta de conjuntos entre `subject[]` y los archivos presentes en `.odkn/access/`, `.odkn/policy/` y `.odkn/attestations/` (excluyendo el propio `snapshot.sig.json`), cerrando *policy-stripping* e inyección de archivos huérfanos.
   - Exige presencia de `snapshot.sig.json` en bundles inmutables (`.tar.gz`/`.zip`) bajo `production`, `regulated` o `require_signed`, y también en directorios si `state_dir` ya registró historial previo para ese `bundle_id`.
   - **Estado monotónico (`state_dir`):** Indexado por `sha256(signer_subject_id + "|" + bundle_id)` (anclado por `index.sig.json`), persistido atómicamente con bloqueo de archivo por proceso. Rechaza con `ODKN-E007` (`SIG_ROLLBACK_DETECTED`) si `generation < prev_generation` o si `generation == prev_generation` con distinto digest de snapshot (equivocación).
3. **Lectura única anti-TOCTOU y topes de memoria:**
   - `verify_bundle_fs` retorna los conceptos ya parseados y `file_bytes` acotado estrictamente a metadatos de control-plane (`index.md`, conceptos `.md`, `.access.json`, `.policy.json`; tope 4 MiB por archivo); los assets locales se hashean por streaming. `BundleVerifier.reload()` consume esos bytes en memoria sin reabrir el disco.
   - `packager.open_bundle()` aplica topes duros de descompresión (máx. 50 MiB totales y 2000 archivos en `.tar.gz`/`.zip`) para mitigar bombas de compresión.

### 4. Composición (`ODKNClient`), Lectura Local Verificada, Publicación CLI y Drift Offline

1. **Composición en lugar de herencia (`client.py` + `verifier.py`):**
   - `ODKNClient(min_trust, node_config, providers, state_dir, allow_default_paths)` encapsula la configuración reusable del nodo (sin `bundle_path` obligatorio) y actúa como fábrica (`client.open(bundle_path) -> BundleVerifier`, `client.validate(bundle_path)`, `client.create_mcp_server(bundle_path)`). Paquetes como `odkn-bolivia` y `datamesh-sdk` se componen inyectando su `NodeTrustConfig` preset y sus plugins sin herencia múltiple.
   - `BundleVerifier.read_verified_asset(concept_id, rel_path, max_bytes=10<<20) -> bytes`: reemplaza el registro de conectores en el core; verifica primero `verify_concept(concept_id).ok`, comprueba que la ruta resuelta esté en `verified_hashes` (incluyendo rutas locales de `distribution_ref` verificadas contra el frontmatter) y valida el `sha256` en memoria antes de devolver los bytes.
2. **Publicación y CLI (`attestation.py` + `cli.py`):**
   - `generate_manifest()` se corrige al esquema exacto de `odkn-manifest.schema.json` (`attestations[]`, `access`, `policy`, `origins` con `{path, sha256}`).
   - `sign_bundle_layers(...)` en `attestation.py` orquesta firmas por mapa `rol -> (llave, key_id)` más `generation` y `now` (con atajo de llave única para desarrollo/tests).
   - `odkn sign <bundle>` (adaptador delgado sobre `attestation.py`): acepta `--key <pem-pkcs8>` (passphrase vía variable de entorno o prompt interactivo, nunca en `argv`), `--key-id`, `--concept`, `--index`, `--access`, `--policy`, `--snapshot`, `--role`, `--expires-at`, `--generation`, `--now`.
   - `odkn trust init --local-only`: genera/actualiza la configuración local de confianza del nodo en `~/.config/odkn/trust_providers.yaml` (o ruta `--output` con permisos `0600`, modo *no-clobber* salvo `--force`; nunca dentro de `<bundle>/.odkn/`) habilitando únicamente `localpubkey` sin peticiones de red.
   - `odkn verify`, `odkn validate --verify` y `odkn mcp serve` añaden `--state-dir` y `--no-default-trust-config` (`allow_default_paths=False`).
3. **Lectura offline de `.odkn/drift/`:**
   - `BundleVerifier.reload()` lee `.odkn/drift/<concept_id>.json` con límite duro de 256 KiB (degradando a `drift_status="unknown"` si excede o es inválido), valida estrictamente contra `#/$defs/conceptDrift` (rechazando `runHeartbeat`), exige `drift["concept_id"] == concept_id`, proyecta solo la lista blanca de campos conocidos pasando `scan_ipi()` sobre `summary` (truncado a 512 chars), `etag` y `target_ref`, y puebla `VerificationReport.drift_status` y `observed_attestation` (conservando `range_probe` dentro de `observed_attestation.distributions[]`, sin duplicar un campo `range_probes` paralelo).

### 5. Empaquetado `wheel` + `sdist` de Esquemas y `conformance/verify-suite.json`

- **Empaquetado (`pyproject.toml` + `schemas.py`):** Sincronizar los 10 esquemas de `usecases/odkn/schema/` en `usecases/odkn/python/src/odkn/_schemas/` (incluidos automáticamente por `packages = ["src/odkn"]` tanto en `wheel` como en `sdist -> wheel`), respaldado por el test de paridad byte-a-byte `test_schemas_in_sync`; cargar vía `importlib.resources.files("odkn").joinpath("_schemas").joinpath(f"{name}.schema.json").read_text(encoding="utf-8")` con fallback al directorio del repo en editable. Registrar en `SCHEMA_NAMES` los 8 esquemas activos en Fase 1 (`odkn-frontmatter`, `odkn-access-descriptor`, `odkn-governance-hint`, `odkn-manifest`, `odkn-verify-result`, `odkn-attestation`, `odkn-drift`, `odkn-provider-cid`); los 2 diferidos (`odkn-origins`, `odkn-status-list`) se empaquetan en `_schemas/` pero quedan fuera de `SCHEMA_NAMES` en Fase 1.
- **Suite *golden* `usecases/odkn/conformance/verify-suite.json`:** Estrictamente independiente del lenguaje (sin mocks Python), ejecutada con `--now` fijo y `allow_default_paths=False`: concepto válido firmado + `snapshot.sig.json`, `INDEX_SIG_INVALID`, política corrupta en `TLP:AMBER`, `SIG_EXPIRED`, `SIG_DUPLICATE_ENVELOPE`, `AUTHORITY_CLAIM_UNAUTHORIZED`, `SIG_ROLLBACK_DETECTED`, degradación Capa 2/3 y lectura offline de `.odkn/drift/`. Los tests de plugins Python (`VerificationProvider` mock) viven en `usecases/odkn/python/tests/`.

---

## Security & Privacy Considerations

Conforme a [`usecases/odkn/STANDARDS_PROCESS.md`](../../usecases/odkn/STANDARDS_PROCESS.md) §4:

1. **Superficie de plugins `entry_points` (Supply Chain / ACE):**
   - Solo existe `entry_points("odkn.providers")` con carga perezosa condicionada a `NodeTrustConfig.providers[id].enabled == True`; se elimina `odkn.connectors` del core para evitar que un `connector_id` no confiable del bundle dispare `ep.load()`.
   - La inversión de autoridad y la eliminación de `claimed_entity_type` impiden que un plugin se auto-otorgue `trusted_by_node=True`, `entity_type="institution"` o roles privilegiados.
2. **Integridad *fail-closed* de roles, firmas y snapshots:**
   - Cerrar el bypass `roles == []` y exigir `ROLE_BUNDLE_MAINTAINER` en `index.sig.json` y `snapshot.sig.json` garantiza separación estricta de roles.
   - `snapshot.sig.json` cubre `subject[]` completo de `.odkn/*`, `bundle_id`, `expires_at` y `generation` dentro del `predicate` DSSE; el bloqueo contra *rollback* monotónico aplica cuando se configura `--state-dir`, y la ventana de expiración `expires_at` aplica siempre.
3. **Interacción con controles de acceso externos (PEP/PDP) y privacidad (PII / TLP / contexto LLM):**
   - `.odkn/policy/<cid>.policy.json` permanece estrictamente no autoritativo (`"authoritative": false`); `odkn` nunca sustituye a un Policy Enforcement Point (PEP) / Policy Decision Point (PDP) externo (RFC 9457), sino que entrega `governance_hint`, `effective_tlp`, `restricted` y `allow_external_llm_context` verificados al consumidor o superset.
   - `BundleVerifier.read_verified_asset()` verifica el `sha256` en memoria y respeta las mismas compuertas *fail-closed* de TLP y `min_trust` que `MCPServer` (incluyendo error uniforme `-32000` en `MCPServer` y bloqueo ante política corrupta en bundles `>= TLP:AMBER`).
   - Los archivos `.odkn/drift/*.json` son no autoritativos, acotados a 256 KiB, validados contra `#/$defs/conceptDrift` y saneados con `scan_ipi()` para mitigar inyección indirecta de prompts y exceso de consumo de memoria/contexto.
4. **Límites operativos y modos de fallo:**

| Componente | Límite operativo | Modo de fallo |
| :--- | :--- | :--- |
| `open_bundle()` (`.tar.gz`/`.zip`) | Máx. 50 MiB descomprimidos / 2000 archivos | Error duro antes de verificar (evita OOM/zip-bomb). |
| `file_bytes` en `BundleVerifyResult` | Solo control-plane (`index.md`, `.md`, `.odkn/*`), máx. 4 MiB/archivo | Error de lectura; assets pesados hasheados por streaming. |
| `.odkn/drift/<cid>.json` | Máx. 256 KiB; `summary` <= 512 chars; escaneo IPI | Degrada a `drift_status="unknown"`, `observed_attestation=None`. |
| `state_dir` anti-*rollback* | Lock de archivo + escritura atómica; clave `sha256(signer\|bundle_id)` | `ODKN-E007` (`SIG_ROLLBACK_DETECTED`) si `gen < prev` o equivocación. |
| Expiración (`expires_at`/`valid_until`) | Frontera estricta `now >= expires_at` | `ODKN-W008` en `discovery`; `ODKN-E007` en `production`/`regulated`. |

---

## Alternatives Considered

### Alternativa A: Carga *eager* de todos los `entry_points("odkn.providers")` confiando en `AttributionResult` del plugin
* **Pros:** Menor código en `ProviderRegistry` y descubrimiento automático sin configuración previa.
* **Cons:** Ejecuta código arbitrario de paquetes transitivos durante `odkn verify`/`odkn mcp`, permite shadowing de `localpubkey` y habilita escalación a `regulated`.
* **Motivo de rechazo:** La carga perezosa condicionada a `enabled=True` en `NodeTrustConfig` más inversión de autoridad mantiene la decisión de confianza exclusivamente en `NodeTrustConfig`.

### Alternativa B: Registro dinámico de conectores (`entry_points("odkn.connectors")`) y herencia `BoliviaODKNClient(ODKNClient)`
* **Pros:** Despacho automático de motores externos desde `.odkn/access/` y personalización por subclase.
* **Cons:** `connector_id` proviene del bundle no confiable (superficie ACE sin allowlist), `read() -> Any` no sirve a motores analíticos reales (DuckDB AST), y la herencia bloquea componer `odkn-bolivia` con `datamesh-sdk` (herencia múltiple).
* **Motivo de rechazo:** `BundleVerifier.read_verified_asset()` cubre lectura local segura sin plugins no confiables, y la composición mediante presets de `NodeTrustConfig` + `ODKNClient` fábrica permite combinar múltiples paquetes downstream sin conflictos de herencia.

### Alternativa C: Incluir proveedores de Bolivia (`firmadigital.bo`, `ciudadaniadigital.bo`) y `odkn check-drift` HTTP en Fase 1
* **Pros:** Un solo paquete cubriría firmas bolivianas y monitoreo HTTP desde el inicio.
* **Cons:** Acopla el estándar agnóstico a un país y obliga a mantener un cliente HTTPS resistente a SSRF más manipulación de ramas Git dentro de un SDK offline-first.
* **Motivo de rechazo:** Bolivia se desacopla en `odkn-bolivia` vía `odkn.providers`, y el sondeo activo `check-drift` se difiere a Fase 2 / extra opcional `odkn[net]`.

### Alternativa D: Adoptar `pluggy` o implementar W3C Bitstring Status List / `.odkn/origins/` criptográfico en Fase 1
* **Pros:** Cadena de hooks multi-etapa (`pluggy`) y paridad con perfiles opcionales de Hito C.
* **Cons:** Añade dependencias externas y decodificadores binarios con límites de descompresión sin emisores activos ni en `localpubkey` ni en `odkn-bolivia` (X.509/CRL).
* **Motivo de rechazo:** `importlib.metadata.entry_points` (stdlib) + `Protocol` bastan sin nuevas dependencias; Bitstring y `.odkn/origins/` se difieren a Fase 2 para evitar complejidad no probada y falsos positivos de verificación de origen.

### Alternativa E: Claves extra libres en raíz de `NodeProviderOverride` y `expires_at` fuera del `predicate` DSSE
* **Pros:** Menor rigidez de esquema y sin cambios en el payload DSSE de snapshots.
* **Cons:** Relajar `additionalProperties: false` oculta errores tipográficos en campos críticos (`revoked_keys` vs. `revoked`); dejar `expires_at` solo fuera de DSSE permite extender expiraciones sin romper la firma.
* **Motivo de rechazo:** Aislar opciones de plugin en `config: {}` mantiene validación estricta en raíz, y firmar `expires_at`, `generation`, `bundle_id` y `subject[]` dentro de DSSE cierra manipulación de snapshots.

---

## Plan de Implementación Detallado

La implementación se realiza íntegramente en `usecases/odkn/`, sin añadir dependencias externas nuevas (runtime ni `dev`) ni tocar [`SPEC.md`](../../SPEC.md) ni `src/reference_agent/`. El trabajo se divide en **4 fases incrementales** con checkpoints verificables en cada entrega.

### Fase 1: Esquemas normativos, empaquetado portable y modelos de dominio

#### 1. Esquemas normativos (Modify)
- `usecases/odkn/schema/odkn-provider-cid.schema.json`
- `usecases/odkn/schema/odkn-attestation.schema.json`
- `usecases/odkn/schema/odkn-verify-result.schema.json`
* **Tipo / Alcance:** JSON Schemas Draft 2020-12.
* **Cambios propuestos:**
  - En `odkn-provider-cid.schema.json`: ampliar `$defs/signerRole` con los 5 roles (`concept_signer`, `bundle_maintainer`, `ops_signer`, `governance_signer`, `cli_executor_signer`); añadir `custodians` (`object`, `additionalProperties: {"type": "string"}`) en `#/$defs/nodeTrustConfig`; añadir `"allowed_subjects": {"type": "array", "items": {"type": "string"}}`, `"trust_provider_verified": {"type": "boolean"}` y `"config": {"type": "object", "additionalProperties": true}` en cada provider override manteniendo `"additionalProperties": false` en el nivel superior.
  - En `odkn-attestation.schema.json`: alinear la descripción de rutas de firmas Capa 2/3 a `.odkn/attestations/{layer}/{concept_id}.{layer}.sig.json`.
  - En `odkn-verify-result.schema.json`: añadir campo opcional `snapshot_valid_end` (`{"type": ["string", "null"], "format": "date-time"}`, RFC 3339 UTC) sin duplicar `range_probes`.
* **Por qué:** Sincronizar los esquemas normativos con los 5 roles, `custodians`, `config` aislado y `snapshot.sig.json`.

#### 2. Empaquetado de esquemas y cargador (Create / Modify)
- `usecases/odkn/python/src/odkn/_schemas/*.schema.json` (Create: copia sincronizada de los 10 esquemas de `usecases/odkn/schema/`)
- `usecases/odkn/python/pyproject.toml` (Modify)
- `usecases/odkn/python/src/odkn/schemas.py` (Modify)
* **Tipo / Alcance:** Empaquetado `wheel` + `sdist -> wheel` (`hatchling`) y cargador `importlib.resources`.
* **Cambios propuestos:**
  - En `pyproject.toml`: mantener `packages = ["src/odkn"]` (que incluye `src/odkn/_schemas/*.schema.json` en `wheel` y `sdist` sin depender de `../schema`). No declarar `localpubkey` en `[project.entry-points."odkn.providers"]`.
  - En `schemas.py`: registrar los 8 esquemas activos en `SCHEMA_NAMES` (`odkn-frontmatter`, `odkn-access-descriptor`, `odkn-governance-hint`, `odkn-manifest`, `odkn-verify-result`, `odkn-attestation`, `odkn-drift`, `odkn-provider-cid`; los 2 diferidos `odkn-origins` y `odkn-status-list` permanecen en `_schemas/` fuera de `SCHEMA_NAMES` en Fase 1); leer vía `importlib.resources.files("odkn").joinpath("_schemas").joinpath(f"{name}.schema.json").read_text(encoding="utf-8")` con caché por nombre de esquema y fallback a `Path(__file__).resolve().parents[3] / "schema"` en modo editable.
* **Por qué:** Garantizar carga funcional de esquemas tanto en `wheel` directo como en `sdist -> wheel` dentro de `site-packages/`.

#### 3. Modelos de dominio (Modify)
- `usecases/odkn/python/src/odkn/models.py`
* **Tipo / Alcance:** Modelos de dominio Python.
* **Cambios propuestos:**
  - Añadir constante `ROLE_BUNDLE_MAINTAINER = "bundle_maintainer"`.
  - Añadir campos `allowed_subjects: list[str] = field(default_factory=list)`, `trust_provider_verified: bool = False` y `config: dict[str, Any] = field(default_factory=dict)` en `NodeProviderOverride`, y actualizar `NodeTrustConfig.from_dict()` para leerlos junto con `custodians: dict[str, str]`.
  - Serializar `valid_until` en `AttributionResult.to_dict()`.
  - Añadir `snapshot_valid_end: str | None = None` a `VerifyConceptResult` (formateado UTC RFC 3339 `%Y-%m-%dT%H:%M:%SZ` desde `BundleVerifyResult.snapshot_valid_end`, emitido en `to_dict()` solo cuando no es `None`).
* **Por qué:** Completar los 5 roles, habilitar configuración tipada de plugins externos y exponer la vigencia del snapshot.

> **Checkpoint Fase 1:** Ejecutar `pytest -v` y `ruff check src tests` en `usecases/odkn/python/` (suite existente en verde).

---

### Fase 2: Streaming, motor de proveedores, firma/verificación DSSE y `snapshot.sig.json`

#### 4. Hashing por streaming en `BundleFS` (Modify)
- `usecases/odkn/python/src/odkn/okf.py`
* **Tipo / Alcance:** Abstracción de lectura del bundle.
* **Cambios propuestos:** Añadir `BundleFS.sha256_file(self, rel_path: str, chunk_size: int = 65536) -> str` para calcular SHA-256 de assets pesados por streaming sin cargarlos completos en RAM.
* **Por qué:** Soportar verificación de digests de assets locales bajo tope estricto de memoria.

#### 5. Motor extensible de proveedores (Create)
- `usecases/odkn/python/src/odkn/providers.py`
* **Tipo / Alcance:** Contratos y registro de proveedores criptográficos.
* **Cambios propuestos:**
  - `@dataclass(frozen=True) class VerificationContext`: `node_config: NodeTrustConfig`, `provider_config: NodeProviderOverride`, `config: MappingProxyType[str, Any]` (vista inmutable de `provider_config.config`), `now: datetime` (UTC-aware), `bundle: BundleFS`.
  - `@dataclass(frozen=True) class ProviderEvidence`: `statement: dict[str, Any] | None`, `subject_id: str | None`, `raw_status: Literal["valid", "invalid", "expired", "revoked", "error"]`, `valid_until: datetime | None` (UTC-aware), `error_subcode: str | None`, `error_message: str | None`.
  - `@runtime_checkable class VerificationProvider(Protocol)`: atributo/propiedad `provider_id: str`, `can_verify(self, entry: dict[str, Any]) -> bool` y `verify(self, entry: dict[str, Any], ctx: VerificationContext) -> list[ProviderEvidence]`.
  - `LocalPubKeyProvider`: built-in reservado (`provider_id = "localpubkey"`) que verifica cada firma de `envelope.signatures[]` sobre Ed25519 DSSE v1.0 y devuelve una `ProviderEvidence` por firma.
  - `ProviderRegistry`: `__init__(self, providers: Mapping[str, VerificationProvider] | None = None)` y `resolve(self, provider_id: str, node_config: NodeTrustConfig) -> VerificationProvider | None`. Carga perezosa vía `importlib.metadata.entry_points(group="odkn.providers")` solo si `provider_id` está en `node_config.providers` con `enabled=True`; `ep.load()` admite una instancia `VerificationProvider` o una clase/fábrica sin argumentos que produzca una. Cualquier colisión o intento de shadowing de `"localpubkey"` lanza `ValueError` (capturado *fail-closed* en `attestation.py` como `ODKN-E007` / `PROVIDER_COLLISION`).
* **Por qué:** Desacoplar proveedores externos (`odkn-bolivia`) manteniendo carga segura, soporte DSSE multi-firma e inversión de autoridad.

#### 6. Atestación, `snapshot.sig.json` y empaquetador acotado (Modify)
- `usecases/odkn/python/src/odkn/attestation.py`
- `usecases/odkn/python/src/odkn/packager.py`
* **Tipo / Alcance:** Firma/verificación DSSE v1.0, anti-*rollback*, `generate_manifest()` y límites de descompresión.
* **Cambios propuestos en `attestation.py`:**
  - **Correcciones de firma y manifiesto:**
    - `sign_index_ed25519()`: emitir `"kind": "index"` en el contenedor JSON externo.
    - `generate_manifest()`: emitir el contrato exacto de `odkn-manifest.schema.json`; poblar el campo obligatorio `attestations[].attestation_roles` extrayendo `predicate.attestation_role` de cada `.sig.json` (o `[]` si está ausente); omitir `origins` en Fase 1.
    - `sign_snapshot_ed25519(bundle_root, private_key, key_id, *, expires_at=None, generation=1, now=None)`: fijar `subject[]` con todos los archivos de `index.md` y `.odkn/{access,policy,attestations}/*` (excluyendo `snapshot.sig.json`); rechazar *fail-closed* (`ValueError`) si `index.md` no define ni `x-odkn.did` ni `x-odkn.base_uri`.
    - `sign_bundle_layers(bundle_root, keys: Ed25519PrivateKey | Mapping[str, tuple[Ed25519PrivateKey, str]], *, key_id: str | None = None, generation: int = 1, expires_at: datetime | None = None, now: datetime | None = None) -> dict[str, Path]`: orquestar firmas por mapa `rol -> (llave, key_id)` (o llave única en desarrollo), lanzando `ValueError` si existe una capa sin llave asignada.
  - **Configuración y verificación de proveedores/roles:**
    - `load_node_trust_config(path: Path | None = None, *, allow_default_paths: bool = True)`: validar el YAML cargado contra `#/$defs/nodeTrustConfig` (cerrando typos *fail-open* como `revoked_keys` en runtime).
    - Reemplazar `_verify_dsse_localpubkey` por `ProviderRegistry` con captura *fail-closed*, iteración sobre `list[ProviderEvidence]` + `SIG_DUPLICATE_ENVELOPE` en `attestations[]` y `signatures[]`, `SIG_EXPIRED` (`now >= expires_at` / `now >= valid_until`), roles *fail-closed* (sin bypass cuando `roles == []`), `SIGNER_UNAUTHORIZED` en Capas 2/3, `ROLE_BUNDLE_MAINTAINER` en `index.sig.json`/`snapshot.sig.json`, y `AUTHORITY_CLAIM_UNAUTHORIZED` contra `NodeTrustConfig.custodians`.
    - Usar `bundle.sha256_file(...)` para hashear assets locales por streaming.
  - **Anti-*rollback*, opciones y lectura única:**
    - Verificar `snapshot.sig.json` (igualdad exacta de conjuntos `subject[]`, `bundle_id` en `predicate`, expiración y persistencia en `state_dir`).
    - Formato en `state_dir`: `<state_dir>/<sha256(signer_subject_id|bundle_id)>.json` con `{"bundle_id", "signer_subject_id", "generation", "snapshot_sha256", "updated_at"}`, bloqueado con `fcntl.flock` sobre `<hash>.lock` y escrito atómicamente vía `tempfile.NamedTemporaryFile` + `os.replace`; rechaza con `ODKN-E007` (`SIG_ROLLBACK_DETECTED`) ante decremento o equivocación.
    - `VerifyOptions`: `providers: ProviderRegistry | Mapping[str, VerificationProvider] | None = None`, `state_dir: Path | None = None`, `now: datetime | None = None` (`allow_default_paths` pertenece a `load_node_trust_config()`, `ODKNClient` y `BundleVerifier`).
    - `BundleVerifyResult`: incluir `concepts: dict[str, ConceptEntry]` y `file_bytes: dict[str, bytes]` (solo control-plane `<= 4 MiB`; exceder `4 MiB` emite `ODKN-E007` / `CONTROL_PLANE_TOO_LARGE`).
* **Cambios propuestos en `packager.py`:**
  - `open_bundle(path, *, max_total_bytes: int = 50 << 20, max_files: int = 2000)`: leer cada miembro por chunks acotados (64 KiB, sin confiar en `member.size`/`info.file_size`) y lanzar `ValueError` si supera `max_total_bytes` o `max_files`.
* **Por qué:** Cerrar los defectos bloqueantes y mitigar rollback, policy-stripping, TOCTOU y zip-bomb.

> **Checkpoint Fase 2:** Ejecutar `pytest -v` y `ruff check src tests` en `usecases/odkn/python/`.

---

### Fase 3: Verificador, servidor MCP, fachada `ODKNClient`, exports y CLI

#### 7. Verificador, MCP, cliente componible y superficie pública (Create / Modify)
- `usecases/odkn/python/src/odkn/verifier.py` (Modify)
- `usecases/odkn/python/src/odkn/mcp_server.py` (Modify)
- `usecases/odkn/python/src/odkn/client.py` (Create)
- `usecases/odkn/python/src/odkn/__init__.py` (Modify)
* **Tipo / Alcance:** API pública de consumo, servidor MCP y lectura offline de deriva.
* **Cambios propuestos:**
  - En `verifier.py`:
    - Ampliar `BundleVerifier.__init__` con `providers: ProviderRegistry | Mapping[str, VerificationProvider] | None = None`, `state_dir: Path | None = None` y `allow_default_paths: bool = True`, cableándolos a `load_node_trust_config()` y `VerifyOptions` en `reload()`.
    - Consumir `concepts`/`file_bytes` de `verify_bundle_fs` sin re-leer disco; propagar `snapshot_valid_end` y rechazar *fail-closed* ante snapshot inválido/rollback.
    - Añadir `read_verified_asset(self, concept_id: str, rel_path: str, max_bytes: int = 10 << 20) -> bytes` (`rel_path` relativo a la raíz del bundle, normalizado POSIX): lanza `PermissionError` si `not verify_concept(concept_id).ok`, `KeyError` si `rel_path` no está en `verified_hashes`, `ValueError` si excede `max_bytes` o falla el `sha256` en memoria.
    - Ingerir `.odkn/drift/<cid>.json` offline (`<= 256 KiB`, validado con `{"$ref": "#/$defs/conceptDrift", "$defs": drift_schema["$defs"]}`, `concept_id` coincidente); proyectar solo la allowlist (`status`, `checked_at`, `summary` truncado a 512 chars, `distributions[].{target_ref, status, http_status, etag, content_length, last_modified, range_probe}`), descartando `tlog_receipt` y `tlsnotary_proof` en Fase 1; cualquier coincidencia de `scan_ipi()` descarta el archivo completo (`drift_status="unknown"`, `observed_attestation=None`).
  - En `mcp_server.py`: ampliar `MCPServer.__init__` con `providers`, `state_dir` y `allow_default_paths`; rechazar *fail-closed* ante snapshot inválido/rollback y exponer `snapshot_valid_end` en `initialize` (`capabilities.experimental.odkn`).
  - En `client.py` (Create): implementar `ODKNClient(min_trust="discovery", node_config=None, providers=None, state_dir=None, allow_default_paths=True)` con `open(bundle_path) -> BundleVerifier`, `validate(bundle_path, *, verify: bool = False, now: datetime | None = None) -> list[Finding]` y `create_mcp_server(bundle_path) -> MCPServer`.
  - En `__init__.py`: exportar explícitamente en `__all__` los nuevos símbolos públicos: `ODKNClient`, `VerificationProvider`, `ProviderEvidence`, `VerificationContext`, `ProviderRegistry`, `LocalPubKeyProvider`, `ROLE_BUNDLE_MAINTAINER`, `sign_snapshot_ed25519`, `sign_bundle_layers`.
* **Por qué:** Consolidar la API pública componible del SDK base sin herencia múltiple ni duplicación de verificadores.

#### 8. CLI de firma, confianza local y verificación (Modify)
- `usecases/odkn/python/src/odkn/cli.py`
* **Tipo / Alcance:** CLI `odkn`.
* **Cambios propuestos:**
  - Añadir `odkn sign <bundle>`: `--key <pem-pkcs8>` (passphrase vía env `ODKN_KEY_PASSPHRASE` o prompt interactivo, nunca en `argv`), `--key-id` opcional (default `ed25519:<pub_hex[:16]>`), `--concept <cid>` (repetible), `--index`, `--access`, `--policy`, `--snapshot`, `--all`, `--role` (`custodian|curator|observer`, default `custodian`), `--expires-at`, `--generation`, `--now`; exige al menos un selector de capa.
  - Añadir grupo `odkn trust init --local-only`: escribe por defecto en `~/.config/odkn/trust_providers.yaml` (o `--output <path>`, permisos `0600`, *no-clobber* salvo `--force`), nunca dentro de `<bundle>/.odkn/`; acepta `--key <pub.pem>` (repetible), `--subject <id>`, `--role <role>` (default `concept_signer`, `bundle_maintainer`), `--entity-type` (default `community`) y `--from-bundle <bundle>` opcional para importar claves públicas existentes.
  - Añadir `--state-dir` y `--no-default-trust-config` en `odkn verify`, `odkn validate --verify` y `odkn mcp serve`; actualizar la acción `reload` de `odkn verify --stdin` para reportar también estado de snapshot inválido/rollback.
* **Por qué:** Completar el flujo CLI de publicación, firma y verificación offline.

> **Checkpoint Fase 3:** Ejecutar `pytest -v` y `ruff check src tests` en `usecases/odkn/python/`.

---

### Fase 4: Suite *golden* de verificación y matriz de pruebas de seguridad

#### 9. Conformidad y tests (Create)
- `usecases/odkn/conformance/verify-suite.json` (Create)
- `usecases/odkn/conformance/verify-cases/` (Create: bundles, claves públicas y `trust_providers.yaml` de fixture deterministas)
- `usecases/odkn/python/tests/test_providers_and_snapshot.py` (Create)
- `usecases/odkn/python/tests/test_sdk_client_and_drift.py` (Create)
* **Tipo / Alcance:** Suite *golden* agnóstica al lenguaje y pruebas unitarias/integración.
* **Cambios propuestos:**
  - `verify-suite.json` y `verify-cases/`: descriptor agnóstico al lenguaje con reloj `now` fijo y carga de rutas por defecto deshabilitada, validando salidas contra `odkn-verify-result.schema.json`.
  - `test_providers_and_snapshot.py`:
    - Paridad byte-a-byte `test_schemas_in_sync` (`src/odkn/_schemas/` vs `usecases/odkn/schema/`).
    - Carga perezosa de `entry_points`, rechazo de shadowing/colisión, inversión de autoridad con plugin mock y validación runtime de `NodeTrustConfig`.
    - `SIG_EXPIRED`, `SIG_DUPLICATE_ENVELOPE` (en `attestations[]` y `signatures[]`), `AUTHORITY_CLAIM_UNAUTHORIZED`, `required_role` con `roles == []`, y `snapshot.sig.json` anti-*rollback* con `state_dir` y anti-*policy-stripping*.
  - `test_sdk_client_and_drift.py`:
    - `odkn pack` + `manifest.json` pasando `odkn validate`, y límites de `open_bundle()` contra zip-bomb.
    - `ODKNClient` con preset compuesto y `read_verified_asset()` (éxito, errores `PermissionError`/`KeyError`/`ValueError` y anti-TOCTOU).
    - `.odkn/drift/` offline (allowlist, `scan_ipi()`, `runHeartbeat` rechazado y tope 256 KiB).
    - Flujos CLI `odkn sign`, `odkn trust init --local-only`, `odkn mcp serve --no-default-trust-config` y runner de `verify-suite.json`.
* **Por qué:** Garantizar conformidad verificable sobre toda la matriz de seguridad antes de construir `odkn-bolivia` y `ckanext-odkn`.

### Plan de Verificación Final

* **Tests unitarios y de conformidad:** `pytest -v` en `usecases/odkn/python/` (todos los casos de `suite.json`, `verify-suite.json`, `lapaz_movilidad`, `test_schemas_in_sync`, `test_providers_and_snapshot.py` y `test_sdk_client_and_drift.py` en verde).
* **Análisis estático y linting:** `ruff check src tests` en `usecases/odkn/python/` (0 errores).
* **Smoke test de empaquetado (`wheel` y `sdist -> wheel`):**
  1. Construir artefactos en `usecases/odkn/python/` (`python -m build --outdir /tmp/odkn-dist` o `pip wheel --no-deps`).
  2. Instalar el `.whl` y luego compilar/instalar el `.tar.gz` (`sdist -> wheel`) en sendos entornos virtuales temporales fuera del repositorio (`/tmp`).
  3. Ejecutar desde `/tmp` `python -c "from odkn.schemas import SCHEMA_NAMES, load_default_validator; [load_default_validator(n) for n in SCHEMA_NAMES]"` verificando que los 8 esquemas se cargan desde `site-packages/` sin rutas relativas del repo.
* **Flujo end-to-end (`sign -> pack -> validate -> verify -> read`):** Firmar por roles con `odkn sign`, empaquetar con `odkn pack`, validar con `odkn validate --verify --now ... --json` (0 errores, incluyendo `.odkn/manifest.json`), verificar con `odkn verify --all --state-dir ...` y leer un asset local con `BundleVerifier.read_verified_asset()`.

---

*Drafted with EGM*
