# Perfiles de Acceso Extensibles en Capa 2 (`.odkn/access/`) — Borrador v0.4

* **Autor:** andreschirinos
* **Estado:** Draft
* **Fecha:** 2026-12-03
* **Prerrequisito:** Contrato *Verified Execution Plan* y hardening `v0.3` completados y validados con al menos 1 SDK ejecutor (`datamesh-sdk` Python) en producción.

---

## 1. Motivación y Criterio de Activación

En ODKN `v0.3`, [`odkn-access-descriptor.schema.json`](../../usecases/odkn/schema/odkn-access-descriptor.schema.json) mantiene un `oneOf` cerrado de 4 primitivos (`tabular-descriptor`, `api-stream`, `server-sql`, `cli-sandbox`). Este borrador captura el diseño extensible revisado por pares para activar únicamente cuando exista al menos un **5.º protocolo o conector dinámico real bloqueante** (p. ej. GeoServer WFS/WMS, GraphQL federado, Kafka/AsyncAPI streaming, Iceberg REST Catalog) que no quepa limpiamente en los 4 primitivos sin abusar de `cli-sandbox`.

---

## 2. Reglas Arquitectónicas Innegociables (Derivadas de Revisión Adversarial)

1. **URIs `https://` estrictamente opacas — Prohibido fetch en red (`MUST NOT`):**
   - Cada perfil de extensión se identifica por una URI `https://` absoluta y versionada (p. ej. `https://odkn.org/profiles/access/geoserver-wfs/v1.json`), cumpliendo **ADR D5** (prohibido `urn:`).
   - **Cero CURIEs en `.odkn/access/`:** No acoplar `.access.json` al parseo de `x-odkn.prefixes` en `index.md` para preservar validación JSON standalone.
   - `odkn validate`, `odkn verify` y los SDKs Nivel 2 `MUST NOT` hacer peticiones HTTP para descargar JSON Schemas de perfiles en tiempo de ejecución (evita SSRF/DNS rebinding en Python/TS/R, protege el modo offline `<10 ms` y bloquea mutación de contratos fuera de las firmas DSSE).
   - La validación estructural profunda de perfiles externos se resuelve únicamente contra un catálogo embebido en el verificador o esquemas vendored en `.odkn/schemas/` anclados por digest `sha256` (mismo patrón que `odrl_policy_ref`).

2. **Segmentación Envelope/Payload + Escaneo Recursivo de Seguridad:**
   - Mantener `additionalProperties: false` en la raíz y en los 4 primitivos core; bump explícito a `schema_version: "0.4"` (no mutar `"0.3"` silenciosamente).
   - Aislar extensiones en un contenedor explícito (p. ej. `extensions: { "<https-uri>": { ... } }` o un 5.º brazo `access_kind: "extension"` con `profile_uri` + `options` + `must_understand`).
   - Aplicar un **pase AST recursivo transversal** sobre todo el árbol JSON de `resources[]` y `options`/`extensions` para prohibir en cualquier profundidad las claves de contrabando de `ODKN-E010` (`env_allowlist`, `secret_ref`, `env`, `binary_sha256`), con límites acotados de profundidad y tamaño.
   - Actualizar los structs Go (`odkn.AccessDescriptor`, `odkn.AccessResource`) con `Extensions map[string]json.RawMessage` / `MustUnderstand []string` para no truncar extensiones al re-serializar en `odkn verify --json`.

3. **Inversión de `must_understand` (RFC 7515 §4.1.11 `crit`) en Nivel 1:**
   - Para evitar que Tier 1 quede acoplado a conectores de Tier 2 o que SDKs omitan el chequeo *fail-closed*:
     - En `odkn validate`: valida integridad estructural de `must_understand` (no vacío, cada URI listada debe existir en el descriptor) y emite `EXTENSION_OPTIONAL_UNVALIDATED_OFFLINE` (`INFO`/`WARNING`) si no existe schema local para una extensión opcional.
     - En `odkn verify --json`: acepta `--supported-profiles <uri,...>` enviado por el SDK ejecutor y computa `must_understand \ supported_profiles`. Si el conjunto resultante no es vacío, falla cerrado en Nivel 1 antes de ejecutar nada con el código normativo **`ODKN-RT004` (`UNKNOWN_CRITICAL_PROFILE`)**.

---

## 3. Consideraciones de Seguridad y Privacidad (*Security & Privacy Considerations*)

- **SSRF y Supply-Chain:** Tratar `profile_uri` como identificador lógico opaco elimina el riesgo de que un bundle malicioso fuerce peticiones HTTP desde SDKs sin `net.Dialer.Control` o altere remotamente un esquema tras la firma DSSE.
- **Contrabando de credenciales/entorno:** El escaneo AST recursivo impide que una extensión personalizada reintroduzca `env_allowlist` o `secret_ref` sorteando `CLI_FORBIDDEN_FIELD`.
- **Fail-Closed determinista:** La intersección `must_understand \ supported_profiles` ejecutada dentro de `odkn verify` garantiza que un SDK desactualizado nunca ignore silenciosamente restricciones críticas de un perfil nuevo.
- **Conformidad *Golden*:** Antes de promover este borrador a `Proposed`/`Implemented`, se `MUST` añadir un tier `access-extensions` en `usecases/odkn/conformance/suite.json` cubriendo: (a) `must_understand` conocido vs. desconocido (`ODKN-RT004`), (b) extensión opcional sin schema local, (c) URI `urn:`/CURIE rechazada, y (d) contrabando de `secret_ref` dentro de `options`.
