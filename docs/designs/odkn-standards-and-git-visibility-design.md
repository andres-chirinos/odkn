# Metodología de Estándar ODKN, Visibilidad Parcial en Federación Git y Hardening MCP (v0.3)

* **Autor:** andreschirinos
* **Estado:** Implemented
* **Fecha:** 2026-12-03

---

## Overview

Open Knowledge Format (OKF v0.3, [`SPEC.md`](../../SPEC.md)) y el perfil Open Data Knowledge Network (ODKN v0.3, [`usecases/odkn/README.md`](../../usecases/odkn/README.md), [`odkn-three-layer-dataspace-design.md`](./odkn-three-layer-dataspace-design.md)) definen un formato Markdown/YAML verificable offline mediante sobres DSSE v1.0, W3C CID v1.0 y perfiles de acceso/gobernanza desacoplados. Para habilitar la adopción por terceros implementadores y la federación con niveles de confidencialidad mixtos, este diseño coordina dos entregables que producen artefactos normativos independientes:

1. **Entregable 1 — Metodología ligera del estándar ODKN y Suite *Golden* de Conformidad:** Separa una rama de seguimiento a upstream OKF v0.3 (`okf-v0.3`, Apache 2.0 / Google CLA) mientras dedica `main` al estándar ODKN. Formaliza `usecases/odkn/STANDARDS_PROCESS.md` (IETF BCP 14, *Security & Privacy Considerations*, versionado `ODKN 0.x` anclado a `OKF 0.3` y graduación escalonada de Core vs. Extensiones), añade ordenamiento determinista de diagnósticos y `--now` en `odkn validate`, y publica una suite *golden* declarativa independiente del lenguaje (`usecases/odkn/conformance/suite.json`).
2. **Entregable 2 — Visibilidad Parcial en Federación Git (`ADR D16`), FIRST TLP 2.0 en `tags[]` y Hardening MCP:** Fija la frontera indivisible de Git (`MUST NOT` confiar en `hidden: true`), combina Patrón D, Patrón A (Bundles Completos Independientes), Patrón B-Verbatim opcional y Patrón E online, estandariza FIRST TLP 2.0 en `tags[]` de conceptos `.md` más `x-odkn.tlp_ceiling` opcional en `index.md`, y cierra las brechas *fail-open* y de oráculo de existencia en `odkn mcp`.

## The Problem

1. **Ausencia de proceso normativo y no-determinismo para terceros implementadores:** `usecases/odkn/README.md` carece de declaración BCP 14 y de sección formal de *Privacy Considerations*; `docs/designs/odkn-three-layer-dataspace-design.md` figura aún como `Proposed` pese a estar implementado; y `odkn validate --json` itera mapas Go sin ordenar, impidiendo comparaciones deterministas en una suite *golden*.
2. **Límites estructurales de Git ante metadatos ocultos:** Git replica árboles e historial completos por rama alcanzable (no soporta ACLs por archivo ni por columna). Alojar columnas o conceptos cuya existencia es confidencial en un repositorio público o confiar en marcas `hidden: true` expone el esquema en el historial y en la ventana de contexto de cualquier agente MCP/RAG.
3. **Incompatibilidad entre redacción de contenido y firmas humanas DSSE:** Cualquier redacción sub-documento en CI (Patrón B destructivo) o parcheo de archivos base (overlays) invalida los hashes `sha256` (`ODKN-E005`) y los sobres DSSE por concepto (`ODKN-E007`), rompiendo la autoría humana verificable.
4. **Riesgo de fuga, brecha *fail-open* y oráculos en sesiones MCP:** Un LLM no garantiza *no write down* (impedir que datos de mayor clasificación fluyan hacia salidas o herramientas de menor nivel): montar bundles públicos (expuestos a inyección indirecta de prompts, IPI) junto con bundles restringidos en la misma sesión permite exfiltrar datos restringidos. Además, `odkn mcp` actualmente sirve el `.md` en `get_concept` incluso cuando `.policy.json` falla (`ODKN-E007`), no expone señalización de clasificación en protocolo para el *host* MCP, y devuelve mensajes de error diferenciados que operan como oráculos de existencia.
5. **Ambigüedad de etiquetas TLP sin validación estática:** Adoptar etiquetas `TLP:*` en `tags[]` sin reglas estáticas permite errores de parseo YAML (listas *flow* sin comillas), múltiples etiquetas contradictorias, uso del valor obsoleto `TLP:WHITE` (TLP 1.0) o commits accidentales de documentos restringidos en repositorios públicos.

## Goals

* **Formalizar la metodología ligera de ODKN y la suite *golden* determinista:** Crear la rama `okf-v0.3` para seguimiento upstream, publicar `usecases/odkn/STANDARDS_PROCESS.md` (BCP 14, *Security & Privacy Considerations*, graduación escalonada Core vs. Extensiones), ordenar determinísticamente `findings` a nivel de librería (`pkg/odkn`), añadir `--now` a `odkn validate` y ejecutar `usecases/odkn/conformance/suite.json` con `ValidateBundleDir` + `VerifyBundleFS`.
* **Fijar el modelo de visibilidad parcial en Git sin invalidar firmas humanas por concepto:** Prohibir `hidden: true` como control de acceso; estandarizar Patrón D (Caso 1), Patrón A (Bundles Completos Independientes, jerarquía lineal máx. 3 niveles, referencias descendentes vía `https://`/CURIE), Patrón B-Verbatim opcional (*default-deny*, copia *byte a byte* de `.md` atómicos) y Patrón E online (ABAC ortogonal/dinámico).
* **Estandarizar FIRST TLP 2.0 en `tags[]` + `x-odkn.tlp_ceiling`:** Validar sintaxis/cardinalidad TLP 2.0, normalizar `tags` escalar o lista (`SPEC.md` §11.2), verificar el techo del bundle en `index.md` (`x-odkn.tlp_ceiling`, conforme a `SPEC.md` §8.1 y ADR D3), prohibir `"TLP:RED"` en Git y exigir coherencia cruzada con `access_tier_hint` y `client_guardrails` (`ODKN-E011`, `ODKN-E012`).
* **Endurecer `odkn mcp` sin circularidad *fail-open* ni oráculos:** Hacer *fail-closed* `GetConcept` ante `ODKN-E007` en `policy` (en `MinTrust != "discovery"` o techo restringido) y ante `INDEX_SIG_INVALID`, unificar el predicado `canServeConcept` en `list_concepts`/`get_concept`/`get_trust_report`, devolver errores JSON-RPC `-32000` uniformes en las 4 herramientas por `concept_id` y señalizar clasificación en `initialize`/`get_concept`.

## Non-Goals

* **No modificar `SPEC.md` ni `CONTRIBUTING.md` de upstream OKF v0.3** ni declarar transferencia legal a Linux Foundation JDF / Community Specification License (CSL 1.0) o W3C Community Group (W3C CG) dentro de este repositorio.
* **No implementar un motor de parcheo de overlays (`OpenAPI Overlay v1.1`) ni `--base-bundle`** sobre archivos parciales que colisionen con `ORPHAN_DESCRIPTOR` o invaliden firmas DSSE locales.
* **No implementar redacción sub-documento en CI (Patrón B destructivo)** que mute bytes de `.md`.
* **No añadir un campo `tlp` a `odkn-governance-hint.schema.json` ni `odkn-manifest.schema.json`:** FIRST TLP 2.0 en conceptos reside exclusivamente en `tags[]` de OKF Core, y el techo del bundle en `index.md` bajo `x-odkn.tlp_ceiling`.
* **No implementar divulgación selectiva criptográfica (Patrón C: `RFC 9901 SD-JWT` / `W3C BBS`) ni adoptar `Bitol ODPS` o `ISO/IEC 11179`** en ODKN v0.3.

## Normative Glossary

| Término / Sigla | Definición operativa en este diseño |
| :--- | :--- |
| **IETF BCP 14 (RFC 2119 + RFC 8174)** | Convención normativa donde las palabras clave `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHOULD`, `SHOULD NOT`, `RECOMMENDED`, `MAY` y `OPTIONAL` tienen fuerza normativa **únicamente cuando aparecen en MAYÚSCULAS** (RFC 8174 §2). |
| **Niveles `L0`–`L3` (`access_tier_hint`)** | Sensibilidad de acceso de Capa 3 (ortogonal a la confianza criptográfica): `L0` público abierto, `L1` autenticado/comunitario, `L2` custodio restringido (microdatos o consultas mediadas por PEP), `L3` regulado con auditoría/escrow. |
| **Perfiles `--min-trust`** | Modos de admisión offline en `odkn`: `discovery` (permite conceptos sin firma, rechaza firmas corruptas `ODKN-E007`), `production` (exige firma válida `human-signed \| institution-signed`) y `regulated` (exige `human-reviewed`, `!is_stale` e `institution-signed`). |
| **Suite *Golden* de Conformidad** | Corpus declarativo de bundles positivos y negativos con `evaluation_time` fijo (UTC RFC 3339), `trust_config_path` opcional y aserciones `(path, code, subcode, severity)` ejecutables contra cualquier implementación independiente de ODKN. |
| **Caso 1 (Secreto de Datos)** | El nombre y semántica de la columna son públicos, pero los valores están restringidos o enmascarados en tiempo de consulta por el PEP/PDP externo mediante *Row-Level Security* (RLS) o enmascaramiento (Patrón D). |
| **Caso 2 (Secreto de Esquema / Metadato)** | La existencia misma de la columna, concepto, linaje o regla de negocio es confidencial para audiencias externas; está prohibido almacenarlo en un repositorio Git de menor nivel de confianza. |
| **Patrón A (Bundles Independientes / Split-Horizon)** | Separación física de audiencias en repositorios Git completos e independientes dispuestos en jerarquía lineal (máx. 3 niveles) con referencias estrictamente descendentes (`restringido -> público`) vía URIs `https://` o CURIEs declarados. |
| **Patrón B-Verbatim** | Proyección opcional en CI (*default-deny*) desde un repositorio interno maestro hacia bundles de audiencia copiando **byte a byte sin mutación** archivos `.md` atómicos (1 archivo = 1 nivel TLP en `tags[]`) junto con sus sobres `.sig.json` y clausura de assets, preservando intactas las firmas humanas DSSE por concepto. |
| **FIRST TLP 2.0 en `tags[]`** | Uso de las etiquetas exactas en mayúsculas `"TLP:CLEAR"`, `"TLP:GREEN"`, `"TLP:AMBER"`, `"TLP:AMBER+STRICT"` (y reconocimiento de `"TLP:RED"` exclusivamente para rechazo en Git) dentro de `tags` de conceptos `.md` (escalar o lista según `SPEC.md` §11.2, máx. 1 por archivo), ordenadas por `RED > AMBER+STRICT > AMBER > GREEN > CLEAR`. |
| **Techo de Bundle (`x-odkn.tlp_ceiling`)** | Propiedad opcional en `index.md` bajo `x-odkn:` (`bundleXOdkn`) que fija la clasificación TLP máxima permitida en un repositorio Git; valida fugas accidentales en `odkn validate` (`ODKN-E011`) y activa el régimen restringido en `odkn mcp`. |
| **IPI / *no write down* / DSP 2025-1** | **IPI**: inyección indirecta de prompts incrustada en datos o documentos externos; ***no write down***: propiedad Bell-LaPadula que impide escribir información de un nivel alto hacia un canal de nivel inferior; **DSP 2025-1**: Eclipse Dataspace Protocol 2025-1 para catálogos y contratos federados online. |

## Technical Plan

### 1. Estrategia de Ramas y Metodología del Estándar ODKN

Para dedicar `main` al estándar ODKN manteniendo compatibilidad y claridad de licenciamiento con upstream OKF:

* **Rama `okf-v0.3` (seguimiento upstream):** Apunta al ancestro base de upstream OKF v0.3 más los 3 parches mínimos de higiene en `src/reference_agent/` (`document.py`, `index.py`, `viewer/generator.py`), excluyendo `usecases/odkn/`. Las mejoras compartidas de `src/reference_agent/` se sincronizan por cherry-pick hacia/desde `okf-v0.3` para facilitar PRs a upstream.
* **Rama `main` (estándar ODKN):** Mantiene [`SPEC.md`](../../SPEC.md) y [`CONTRIBUTING.md`](../../CONTRIBUTING.md) intactos (por lo que toda contribución a `main` sigue cubierta por Apache 2.0 / Google CLA mientras permanezca en este repositorio), y formaliza **`usecases/odkn/STANDARDS_PROCESS.md`** con:
  1. **Cláusula BCP 14 (RFC 2119 + RFC 8174):** Requisitos normativos expresados únicamente mediante palabras clave en MAYÚSCULAS.
  2. **Versionado anclado:** `ODKN 0.x` se versiona explícitamente como perfil sobre `OKF 0.3` (heredando la política pre-1.0 de `SPEC.md` §12, sin autoridad sobre `SPEC.md` upstream).
  3. **Fuente única de verdad del ciclo de vida:** Todo cambio normativo nace en `docs/designs/` (`Draft -> Proposed -> Implemented -> Normative -> Deprecated`), incluye sección obligatoria de **Security & Privacy Considerations** (`Risks & Mitigations`), y se consolida en la tabla ADR (`D1..D16+`) y el catálogo `ODKN-E*/W*/RT*` de `usecases/odkn/README.md`.
  4. **Graduación escalonada (ODKN Core vs. Extensiones):** ODKN Core (validación `x-odkn`, esquemas base, verificación DSSE offline y MCP básico) puede graduar a `v1.0` cuando al menos `2` implementaciones independientes superen los casos `suite_tier: "core"` de la suite *golden*, sin quedar bloqueado por extensiones (`three-layer`, `visibility`, perfiles institucionales). La gobernanza externa (LF JDF / W3C CG) se cita solo como horizonte informativo si ODKN se independiza en repositorio propio.

### 2. Suite *Golden* de Conformidad y Determinismo de Diagnósticos

* **Ordenamiento determinista a nivel de librería:** Un helper compartido `SortFindings` en `pkg/odkn` ordena todos los diagnósticos por `(Path, Code, Subcode, Severity, Message)` y es invocado tanto por la librería de validación como por `odkn validate` CLI.
* **Flag `--now <RFC3339>` en `odkn validate`:** Permite a cualquier implementación o runner externo ejecutar `odkn validate --verify --now <timestamp> --json` con reloj determinista para evitar *bit-rot* en vectores criptográficos.
* **Contrato declarativo en `usecases/odkn/conformance/suite.json`:**
  * Esquema por caso en `cases[]`: `{ id, suite_tier ("core"|"three-layer"|"visibility"), bundle_path, min_trust, evaluation_time, trust_config_path?, verify_crypto, expect_exit_code, expected_findings: [{ path, code, subcode?, severity }], forbidden_codes[] }`.
  * En Fase 1 se incluyen casos `core` y `three-layer` (incluyendo un caso criptográfico `ODKN-E007` con llave Ed25519 efímera ejecutado contra `VerifyBundleFS` con `Now: evaluation_time`). En Fase 2 se incorporan los casos `visibility` (`ODKN-E011`, `ODKN-E012`, `ODKN-W013`) junto con su implementación.
  * El ejecutor de conformidad valida cada caso pasando explícitamente los 4 esquemas JSON (`odkn-frontmatter.schema.json`, `odkn-access-descriptor.schema.json`, `odkn-governance-hint.schema.json`, `odkn-manifest.schema.json`).

### 3. Modelo de Visibilidad Parcial en Federación Git (ADR `D16`)

```mermaid
flowchart TD
    Q{"¿Qué es confidencial?"}
    Q -->|"Caso 1: Solo los valores\n(nombre de columna visible)"| D["Patrón D (Capa 1 + Capa 3)\nodcs.yaml en Git + enmascaramiento/RLS en PEP"]
    Q -->|"Caso 2: Existencia de columna,\nconcepto o linaje"| Q2{"¿Audiencias en jerarquía lineal\n(máx. 3 niveles)?"}
    Q2 -->|"Sí (ej. público -> socios -> interno)"| A["Patrón A: Bundles Completos Independientes\n(1 repo Git = 1 frontera indivisible;\nreferencias solo hacia abajo vía https:// o CURIE)\n+ Patrón B-Verbatim opcional (default-deny, copia byte-a-byte)"]
    Q2 -->|"No (ABAC ortogonal o revocación inmediata)"| E["Patrón E (Online)\nCatálogo / PEP / DSP 2025-1 / Iceberg REST"]
```

Reglas normativas de visibilidad parcial (`ADR D16`, usando BCP 14):

1. **Frontera indivisible de Git:** Un productor `MUST NOT` alojar metadatos cuya existencia sea confidencial en un repositorio Git accesible a audiencias no autorizadas, y `MUST NOT` confiar en flags inline (`hidden: true`, `visibility: private`) para ocultar contenido a agentes MCP/RAG.
2. **Referencias estrictamente descendentes en Patrón A:** En Bundles Independientes (jerarquía lineal de máx. 3 niveles), un bundle de menor confidencialidad `MUST NOT` referenciar `concept_id` ni URIs de un bundle más restringido. Toda referencia descendente (`restringido -> público`) `MUST` expresarse como URI `https://` o CURIE declarado en `x-odkn.prefixes` (nunca rutas relativas fuera de la raíz del bundle, conforme a `SPEC.md` §6).
3. **Reglas *fail-closed* de Patrón B-Verbatim (opcional):** Cuando una organización proyecta audiencias desde un repo maestro interno:
   * *Default-deny:* Todo `.md` sin etiqueta `"TLP:*"` explícita `MUST` excluirse de cualquier proyección.
   * *Inmutabilidad por concepto:* Cada `.md` autorizado y su `.sig.json` se copian **byte a byte sin mutación** (preservando las firmas humanas DSSE de cada concepto), junto con la clausura exacta de sus assets locales (`path:`) y artefactos `.odkn/{access,policy,origins}` correspondientes.
   * *Prevención de fugas de índice e historial:* El proyector `MUST` generar un `index.md` propio por audiencia (con su `x-odkn.tlp_ceiling`), `MUST NOT` copiar `log.md` del repo maestro (se omite o sintetiza solo con conceptos proyectados), `MUST` verificar estáticamente ausencia de referencias ascendentes (`TLP_UPWARD_REFERENCE`), `MUST` emitir commits huérfanos sin propagar el grafo Git del maestro, y `MUST` firmar `index.sig.json`, `.odkn/manifest.json` y `snapshot.sig.json` por audiencia (requiriendo llave `bundle_maintainer` en CI para esos tres artefactos de envoltorio).
4. **Exclusiones:** Patrón B destructivo (redacción sub-documento) queda rechazado; Patrón C (`RFC 9901 SD-JWT` / `W3C BBS`) queda diferido fuera de v0.3.

### 4. FIRST TLP 2.0 en `tags[]`, `x-odkn.tlp_ceiling` y Validación Estática (`pkg/odkn` + `pkg/validator`)

Una retícula compartida en `pkg/odkn` normaliza `tags` escalar o lista (`SPEC.md` §11.2 regla 2) y evalúa el orden estricto:

`TLP:RED (4) > TLP:AMBER+STRICT (3) > TLP:AMBER (2) > TLP:GREEN (1) > TLP:CLEAR (0)`

Reglas normativas de validación estática (ejecutadas sobre `index.md` y sobre **todos** los conceptos `.md`, independientemente de si declaran `x-odkn`):

1. **Techo de bundle en `index.md` (`x-odkn.tlp_ceiling`):** Conforme a `SPEC.md` §8.1 y ADR D3, el techo del bundle se declara opcionalmente en `index.md` bajo `x-odkn.tlp_ceiling` (1 propiedad opcional añadida a `bundleXOdkn` en `odkn-frontmatter.schema.json`, evitando ruido `I203`). Si `x-odkn.tlp_ceiling` es `"TLP:RED"` o inválido, emite `ODKN-E011`.
2. **Sintaxis, cardinalidad y techo (`ODKN-E011`):**
   * En conceptos `.md`, las etiquetas válidas para repositorios Git son `"TLP:CLEAR"`, `"TLP:GREEN"`, `"TLP:AMBER"` y `"TLP:AMBER+STRICT"` (requisito de autoría YAML: entre comillas dobles en listas *flow* para evitar parseo ambiguo).
   * `"TLP:RED"` se reconoce en la retícula únicamente para ser rechazado en todo bundle Git con `ODKN-E011` (`TLP_RED_IN_GIT`), tanto en `index.md` como en conceptos.
   * Cualquier etiqueta con prefijo `tlp:` (insensible a mayúsculas) fuera de la retícula (p. ej. `tlp:amber`, `TLP:WHITE`) emite `ODKN-E011` (`TLP_TAG_INVALID`); 2 o más etiquetas `TLP:*` en un mismo `.md` emiten `ODKN-E011` (`TLP_MULTIPLE_TAGS`).
   * Si un concepto supera el rango de `x-odkn.tlp_ceiling` en `index.md`, emite `ODKN-E011` (`TLP_CEILING_EXCEEDED`).
   * Si un `.md` de menor rango TLP contiene una ruta local estructurada del frontmatter (`x-odkn.*[].path` o `superseded_by`) apuntando a un `.md` del mismo bundle con mayor rango TLP, emite `ODKN-E011` (`TLP_UPWARD_REFERENCE`).
3. **Coherencia cruzada con Capa 3 (`ODKN-E012`, integrada en `validateConceptPolicy` sin releer `.policy.json`):**
   * El rango TLP efectivo del concepto es su etiqueta `TLP:*` propia o, si no declara ninguna, el `x-odkn.tlp_ceiling` heredado de `index.md`.
   * **`POLICY_LLM_CONTEXT_VIOLATION`:** Si `access_tier_hint` es `L2`/`L3` **o** el rango TLP efectivo es `>= TLP:GREEN` (conforme a FIRST TLP 2.0, donde `TLP:GREEN` ya prohíbe canales públicamente accesibles), `client_guardrails.allow_external_llm_context` `MUST` ser `false`.
   * **`POLICY_TIER_TLP_MISMATCH`:** Si el rango TLP efectivo es `>= TLP:AMBER` y `access_tier_hint` es `L0`/`L1`, o inversamente si el concepto declara `"TLP:CLEAR"` y `access_tier_hint` es `L2`/`L3`, emite `ODKN-E012` (`POLICY_TIER_TLP_MISMATCH`).
4. **Advertencia por flags restrictivos inline (`ODKN-W013` / `INLINE_HIDDEN_FLAG`):** Si el frontmatter `.md` declara `hidden: true` o `visibility` con valor distinto de `"public"`, emite `ODKN-W013` (acotado a valores restrictivos para evitar falsos positivos con `visibility: public`).

### 5. Hardening del Servidor MCP (`pkg/mcp`)

1. **Cierre sin circularidad del *fail-open* en `GetConcept` y `reload()`:**
   * Si `index.sig.json` falla verificación (`INDEX_SIG_INVALID`), `reload()` rechaza el bundle en *fail-closed* (impidiendo que un atacante elimine `x-odkn.tlp_ceiling` de `index.md`).
   * Un concepto falla cerrado en `GetConcept` cuando `degraded_layers["policy"] == "ODKN-E007"` (o cuando existe `.odkn/policy/<cid>.policy.json` corrupto/ilegible) en cualquiera de estos casos: (a) `MinTrust != "discovery"`, o (b) el bundle o concepto declara techo restringido (`>= TLP:AMBER` desde `index.md` o `.md` verificados). Nunca se confía en el contenido de un `.policy.json` degradado para clasificar un concepto como no restringido.
2. **Anti-oráculo completo y predicado compartido:** Un único predicado `canServeConcept(entry)` gobierna `ListConcepts`, `GetConcept` y `get_trust_report` (excluyendo de `list_concepts` todo concepto bloqueado por *fail-closed*). Cuando `MinTrust != "discovery"` o el bundle tiene techo `>= TLP:AMBER`, las **cuatro** herramientas por `concept_id` (`get_concept`, `get_trust_report`, `get_access_descriptor`, `get_governance_hint`) devuelven el error JSON-RPC `-32000` uniforme `"resource unavailable or unauthorized"`, escribiendo el diagnóstico detallado únicamente en un `ErrWriter io.Writer` opcional inyectado en `ServerOptions` (sin contaminar `stdout`).
3. **Señalización de protocolo para aislamiento de sesión (*high-water-mark*):** `initialize` expone `capabilities.experimental.odkn: { bundle_tlp_ceiling, restricted }`, y `get_concept` incluye `{ tlp, restricted, allow_external_llm_context }` para permitir que el *host* MCP imponga aislamiento de sesión de forma determinista sin depender únicamente de `SKILL.md`.

### 6. Nuevos Códigos de Diagnóstico (`odkn validate`)

| Código | Subcódigo | `discovery` | `production` / `regulated` | Condición disparadora |
| :--- | :--- | :--- | :--- | :--- |
| `ODKN-E011` *(nuevo)* | `TLP_TAG_INVALID` / `TLP_MULTIPLE_TAGS` / `TLP_CEILING_EXCEEDED` / `TLP_RED_IN_GIT` / `TLP_UPWARD_REFERENCE` | `ERROR` | `ERROR` | Etiqueta `TLP:*` inválida/obsoleta, duplicada, superior a `x-odkn.tlp_ceiling`, `"TLP:RED"` en `index.md` o concepto, o enlace local hacia un concepto de mayor TLP. |
| `ODKN-E012` *(nuevo)* | `POLICY_LLM_CONTEXT_VIOLATION` / `POLICY_TIER_TLP_MISMATCH` | `ERROR` | `ERROR` | `allow_external_llm_context: true` en `L2`/`L3` o `>= TLP:GREEN`; o contradicción entre `access_tier_hint` (`L0`/`L1` vs `L2`/`L3`) y TLP efectivo (`CLEAR` vs `>= AMBER`). |
| `ODKN-W013` *(nuevo)* | `INLINE_HIDDEN_FLAG` | `WARNING` | `WARNING` | Clave `hidden: true` o `visibility` distinto de `"public"` en frontmatter `.md`. |

## Risks & Mitigations

| Riesgo / Modo de fallo | Impacto | Mitigación normativa |
| :--- | :--- | :--- |
| **Fuga accidental de documento restringido en repositorio público** | Exposición permanente en historial Git y clones federados. | Techo `x-odkn.tlp_ceiling` en `index.md` validado en CI (`ODKN-E011`), prohibición `TLP_RED_IN_GIT` y validación `TLP_UPWARD_REFERENCE`. |
| **Bypass *fail-open* manipulando `.policy.json` o `index.md`** | Un atacante rebaja `L2` a `L0` o corrompe el JSON para leer el `.md`. | Nunca confiar en `.policy.json` degradado; *fail-closed* por defecto ante `ODKN-E007` en `policy` (`MinTrust != "discovery"`) y ante `INDEX_SIG_INVALID`. |
| **Contaminación cruzada en sesión LLM multi-bundle (IPI)** | Un documento público con IPI exfiltra datos restringidos en la misma ventana de contexto. | `ODKN-E012` (`allow_external_llm_context: false` desde `TLP:GREEN`/`L2`), señalización en protocolo (`initialize`/`get_concept`) para *high-water-mark* del host MCP y guía en `SKILL.md`. |
| **Oráculo de existencia o degradación en `odkn mcp`** | Un cliente infiere conceptos ocultos o políticas revocadas comparando respuestas. | Predicado compartido `canServeConcept` en `list_concepts`/`get_concept`/`get_trust_report` y error uniforme JSON-RPC `-32000` en las 4 herramientas por `concept_id`. |
| **Deriva de enlaces inter-bundle y desincronización en Patrón A / B-Verbatim** | Renombrar/deprecar conceptos en el bundle público rompe referencias descendentes; CI desincroniza maestro y proyecciones; audiencias no lineales explotan a $2^k$. | Referencias vía URIs `https://`/CURIEs + política *default-deny* y commits huérfanos en B-Verbatim; Patrón A limitado a jerarquías lineales de máx. 3 niveles (ABAC ortogonal -> Patrón E). |
| **Bit-rot en suite *golden* criptográfica** | Los vectores DSSE/snapshot expiran con el reloj del sistema. | `evaluation_time` obligatorio (UTC RFC 3339) + `--now` en CLI + `SortFindings` en `pkg/odkn`. |
| **Ambigüedad de CLA frente a upstream OKF** | Fricción al enviar PRs entre `main` y upstream. | Rama `okf-v0.3` separada para sincronización de archivos compartidos; `CONTRIBUTING.md` (Apache 2.0 / Google CLA) vigente en `main`; `STANDARDS_PROCESS.md` sin reclamos legales LF/W3C. |

## Alternatives Considered

1. **Fusionar gobernanza de estándar y visibilidad parcial en un único documento normativo final**
   * *Mecanismo:* Integrar el proceso de desarrollo del estándar y las reglas de visibilidad/TLP en un solo archivo normativo inseparable (a diferencia de este diseño, que coordina ambos entregables pero produce artefactos normativos separados: `STANDARDS_PROCESS.md` y `ADR D16` en `README.md`).
   * *Razón de descarte:* Acopla la gobernanza de evolución del repositorio con reglas técnicas de validación y MCP.

2. **Reemplazar `CONTRIBUTING.md` y adoptar gobernanza formal de consorcio (TSC, LF JDF/CSL 1.0, W3C CG) hoy**
   * *Mecanismo:* Desconectar el repositorio de upstream OKF con transferencia legal a LF JDF/CSL 1.0 y división inmediata en `odkn-spec` y `odkn-go`.
   * *Razón de descarte:* Crea conflicto con `CONTRIBUTING.md` (Google CLA) y sobrecarga operativa prematura con una sola implementación activa.

3. **Implementar Patrón B destructivo (redacción sub-documento en CI)**
   * *Mecanismo:* Mantener columnas públicas y ocultas en un mismo `.md` u `odcs.yaml` y ejecutar un compilador CI que elimine fragmentos por audiencia y re-firme el `.md` con una llave institucional de CI.
   * *Razón de descarte:* Invalida las firmas humanas DSSE sobre bytes crudos de `.md`. Patrón B-Verbatim evita reemplazar las firmas humanas de cada `.md` (aunque mantiene firma automatizada `bundle_maintainer` en CI únicamente para `index.sig.json` y `snapshot.sig.json`).

4. **Implementar Overlays Sidecar parciales (`--base-bundle` / `OpenAPI Overlay v1.1`)**
   * *Mecanismo:* Permitir repositorios overlay con `.odkn/{access,policy}/` sin `.md` local o parches JSONPath sobre archivos del repo base.
   * *Razón de descarte:* Colisiona con `ORPHAN_DESCRIPTOR` (`ODKN-E003`) y `ACCESS_REF_INVALID`, invalida `sha256` locales si parchea archivos base, y exige añadir composición multi-bundle y snapshots encadenados en `pkg/validator`, `pkg/attestation` y `pkg/mcp`.

5. **Usar `tags[]` top-level en `index.md` raíz o añadir `tlp` a `odkn-governance-hint.schema.json`**
   * *Mecanismo:* Declarar `tags` en `index.md` sin prefijo `x-odkn:` o introducir `tlp` como 4.º eje en los esquemas de Capa 3 y del manifiesto.
   * *Razón de descarte:* `tags` en `index.md` viola `SPEC.md` §8.1 y dispara ruido `I203` (contrario a ADR D3); añadir `tlp` a Capa 3 solapa `access_tier_hint` (`L0`–`L3`) y `client_guardrails`. Usar `x-odkn.tlp_ceiling` en `index.md` + `tags` en conceptos `.md` preserva compatibilidad OKF v0.3 y firma humana sobre la clasificación.

6. **Incluir Patrón C (`RFC 9901 SD-JWT` / `W3C BBS`) o adoptar `Bitol ODPS` / `ISO/IEC 11179` en v0.3**
   * *Mecanismo:* Divulgación selectiva por campo con distribuidor online o envoltorios/registros centrales de metadatos.
   * *Razón de descarte:* SD-JWT no resuelve `git clone` estático ni aplica a Markdown; W3C BBS excede el perfil Ed25519/`CGO_ENABLED=0`; ODPS duplica el bundle ODKN e ISO/IEC 11179 contradice `SPEC.md:7`.

## Detailed Implementation

La implementación se ejecuta en dos fases secuenciales sin dependencias circulares dentro de `open-knowledge-format-1`, manteniendo intactos [`SPEC.md`](../../SPEC.md), [`CONTRIBUTING.md`](../../CONTRIBUTING.md), [`odkn-governance-hint.schema.json`](../../usecases/odkn/schema/odkn-governance-hint.schema.json) y la compilación estática `CGO_ENABLED=0` de `usecases/odkn/go/`.

### Fase 1 — Metodología del Estándar ODKN, Determinismo y Suite *Golden* (`core` + `three-layer`)

1. **Rama de seguimiento upstream `okf-v0.3` (Operación Git):**
   * *Qué:* Crear la rama local `okf-v0.3` a partir del commit base de upstream OKF v0.3 y aplicar por cherry-pick los 3 parches de higiene de `src/reference_agent/` (excluyendo `usecases/odkn/`), manteniendo `main` para ODKN.
   * *Por qué:* Separar la sincronización con upstream OKF (Apache 2.0 / Google CLA) del desarrollo normativo de ODKN en `main`.
2. **`usecases/odkn/STANDARDS_PROCESS.md` (Crear):**
   * *Qué:* Documentar la cláusula BCP 14 (RFC 2119 + RFC 8174 §2), el anclaje `ODKN 0.x` sobre `OKF 0.3`, el ciclo de vida único (`Draft -> Proposed -> Implemented -> Normative -> Deprecated` en `docs/designs/` + tabla ADR en `usecases/odkn/README.md`), la sección obligatoria *Security & Privacy Considerations*, y la graduación escalonada (**ODKN Core** vs. **Extensiones**).
   * *Por qué:* Fijar reglas ligeras y verificables de evolución para terceros implementadores sin duplicar registros ni contradecir `CONTRIBUTING.md`.
3. **`usecases/odkn/README.md` (Modificar) y `docs/designs/odkn-three-layer-dataspace-design.md` (Modificar):**
   * *Qué:* En `README.md`, añadir bloque BCP 14, enlace a `STANDARDS_PROCESS.md`, sección normativa **Security & Privacy Considerations** (frontera indivisible Git, FIRST TLP 2.0 en `tags[]` + `x-odkn.tlp_ceiling`, aislamiento *high-water-mark* MCP), `ADR D16` y los códigos `ODKN-E011`, `ODKN-E012` y `ODKN-W013`. En `odkn-three-layer-dataspace-design.md`, actualizar `* **Estado:** Proposed` a `* **Estado:** Implemented`.
   * *Por qué:* Sincronizar la especificación normativa y el ciclo de vida de diseños.
4. **`usecases/odkn/go/pkg/odkn/models.go` (Modificar), `usecases/odkn/go/pkg/odkn/tlp.go` (Crear) y `usecases/odkn/go/cmd/odkn/main.go` (Modificar):**
   * *Qué:* En `pkg/odkn/models.go`, implementar `SortFindings(findings []Finding)` (ordenando por `Path`, `Code`, `Subcode`, `Severity`, `Message`). En `pkg/odkn/tlp.go`, implementar el helper compartido de retícula FIRST TLP 2.0 (`ParseTLP`, `ExtractTLPTags` normalizando `tags` escalar o lista según `SPEC.md` §11.2, `TLPRank`). En `cmd/odkn/main.go`, añadir el flag `--now <RFC3339>` a `newValidateCmd()` (pasándolo a `attestation.VerifyOptions.Now`) e invocar `odkn.SortFindings(findings)` antes de emitir salida JSON/texto.
   * *Por qué:* Garantizar salida determinista tanto en librería Go como en CLI y habilitar pruebas criptográficas con reloj fijo desde implementaciones externas.
5. **`usecases/odkn/conformance/suite.json`, `usecases/odkn/conformance/cases/` (Crear) y `usecases/odkn/go/pkg/validator/conformance_test.go` (Crear):**
   * *Qué:* Crear `suite.json` con `suite_tier` por caso, `evaluation_time` fijo (`"2026-12-03T12:00:00Z"`), `trust_config_path` opcional y aserciones `(path, code, subcode, severity)`. Poblar Fase 1 con casos `core` y `three-layer`: (a) `core-valid` (`L0` válido), (b) `policy-authoritative-true` (`ODKN-E009`), (c) `cli-forbidden-env` (`ODKN-E010`), y (d) `crypto-tampered-sig` (`ODKN-E007` verificado con `attestation.VerifyBundleFS` y llave Ed25519 efímera). En `conformance_test.go`, ejecutar `ValidateBundleDir` con los 4 esquemas JSON (`odkn-frontmatter`, `odkn-access-descriptor`, `odkn-governance-hint`, `odkn-manifest`) más `VerifyBundleFS` cuando `verify_crypto: true`, y verificar `odkn.SortFindings`.
   * *Por qué:* Proveer una suite *golden* que pase al 100% al cierre de Fase 1 sin depender de código de Fase 2.

*Checkpoint de cierre de Fase 1:* Ejecutar `go test -race ./pkg/validator -run TestConformanceSuite` (todos los casos `core` y `three-layer` en verde) y verificar salida idéntica en dos ejecuciones de `odkn validate --verify --now 2026-12-03T12:00:00Z --json`.

### Fase 2 — `x-odkn.tlp_ceiling`, Validación FIRST TLP 2.0, Tier `visibility` y Hardening MCP

6. **`usecases/odkn/schema/odkn-frontmatter.schema.json` (Modificar):**
   * *Qué:* Añadir la propiedad opcional `tlp_ceiling` en `$defs/bundleXOdkn` (`anyOf: [{ "type": "null" }, { "type": "string", "enum": ["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT"] }]`) y añadir `{ "required": ["tlp_ceiling"] }` a `$defs/conceptXOdkn.not.anyOf` para simetría con el resto de claves exclusivas de bundle, sin modificar `SPEC.md`.
   * *Por qué:* Permitir declarar el techo de clasificación del bundle en `index.md` cumpliendo `SPEC.md` §8.1 y ADR D3 (cero ruido `I203`).
7. **`usecases/odkn/go/pkg/validator/tlp_visibility.go` (Crear), `usecases/odkn/go/pkg/validator/validator.go` (Modificar) y `usecases/odkn/go/pkg/validator/access_governance.go` (Modificar):**
   * *Qué:* En `tlp_visibility.go`, implementar `validateTLPAndVisibility(bundleFS, idxFrontmatter, concepts)` reutilizando `pkg/odkn/tlp.go` sobre `index.md` y **todos** los conceptos `.md` (fuera del retorno temprano de `x-odkn`): emitir `ODKN-E011` (`TLP_TAG_INVALID`, `TLP_MULTIPLE_TAGS`, `TLP_CEILING_EXCEEDED`, `TLP_RED_IN_GIT`, `TLP_UPWARD_REFERENCE`) y `ODKN-W013` (`INLINE_HIDDEN_FLAG` solo cuando `hidden: true` o `visibility != "public"`). En `access_governance.go`, extender `validateConceptPolicy()` recibiendo el rango TLP efectivo (concepto o herencia de `x-odkn.tlp_ceiling`) para emitir `ODKN-E012` (`POLICY_LLM_CONTEXT_VIOLATION` y `POLICY_TIER_TLP_MISMATCH`) en una sola lectura de `.policy.json`. En `validator.go`, invocar `validateTLPAndVisibility`, pasar el techo del bundle a `validateAccessAndGovernanceFS` y ordenar con `odkn.SortFindings`.
   * *Por qué:* Prevenir fugas accidentales, cerrar bypass por falta de `x-odkn` o `tags` escalar, y evitar lecturas duplicadas de `.policy.json`.
8. **`usecases/odkn/go/pkg/validator/tlp_visibility_test.go` (Crear) y `usecases/odkn/conformance/suite.json` + `cases/` (Modificar / Crear):**
   * *Qué:* Añadir pruebas unitarias para `ODKN-E011` (los 5 subcódigos incluyendo `tags` escalar y conceptos sin `x-odkn`), `ODKN-E012` (ambos subcódigos bidireccionales y `TLP:GREEN`) y `ODKN-W013` (sin falso positivo en `visibility: public`). Agregar el tier `visibility` a `usecases/odkn/conformance/suite.json`.
   * *Por qué:* Garantizar cobertura completa y conformidad *golden* de las reglas de visibilidad.
9. **`usecases/odkn/go/pkg/mcp/server.go` (Modificar) y `usecases/odkn/go/pkg/mcp/access_governance_test.go` (Modificar):**
   * *Qué:* En `server.go`: (a) añadir `ErrWriter io.Writer` opcional en `ServerOptions`; (b) si `index.sig.json` falla (`INDEX_SIG_INVALID`), rechazar el bundle en *fail-closed*; (c) extraer `canServeConcept(entry)` compartido por `ListConcepts`, `GetConcept` y `get_trust_report`, fallando cerrado ante `degraded_layers["policy"] == "ODKN-E007"` (o `.policy.json` ilegible) cuando `MinTrust != "discovery"` o el bundle/concepto tiene techo restringido verificado (`>= TLP:AMBER`) sin leer contenido de `.policy.json` adulterado; (d) devolver error JSON-RPC `-32000` uniforme `"resource unavailable or unauthorized"` en las 4 herramientas por `concept_id` cuando `MinTrust != "discovery"` o techo `>= TLP:AMBER` (escribiendo detalle en `ErrWriter` si está configurado); y (e) exponer `capabilities.experimental.odkn` en `initialize` y `{ tlp, restricted, allow_external_llm_context }` en `get_concept`. En `access_governance_test.go`, cubrir *fail-closed* sin circularidad (incluyendo `.policy.json` adulterado a `L0` o JSON inválido), consistencia de `list_concepts` y error uniforme en las 4 herramientas.
   * *Por qué:* Cerrar las brechas *fail-open* y de oráculo de existencia y habilitar aislamiento *high-water-mark* determinista en *hosts* MCP.
10. **`skills/odkn-consume/SKILL.md` (Modificar):**
    * *Qué:* Documentar la frontera indivisible de Git (`hidden: true` no es control de acceso), la retícula FIRST TLP 2.0 en `tags[]` + `x-odkn.tlp_ceiling`, el uso de metadatos `capabilities.experimental.odkn` / `get_concept` para *high-water-mark* en sesiones MCP, y las reglas de Patrón A y Patrón B-Verbatim.
    * *Por qué:* Alinear el comportamiento de los agentes consumidores con las nuevas reglas normativas.

*Checkpoint de cierre de Fase 2:* Ejecutar `CGO_ENABLED=0 go build ./cmd/odkn` y `go test -race -cover ./...` en `usecases/odkn/go/`, confirmando compilación estática limpia, cero data races y conformidad completa de los 3 tiers (`core`, `three-layer`, `visibility`) de `usecases/odkn/conformance/suite.json`.
