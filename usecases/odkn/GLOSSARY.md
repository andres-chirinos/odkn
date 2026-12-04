---
type: Reference
title: "Glosario Canónico de Lenguaje Ubicuo — OKF / ODKN (DDD)"
description: "Fuente única de verdad terminológica (Domain-Driven Design) para actores, roles, capas, artefactos, niveles de acceso/confianza y relaciones del ecosistema OKF v0.3 y ODKN v0.3/v0.4."
tags:
  - odkn
  - okf
  - glossary
  - ddd
  - "TLP:CLEAR"
---

# Glosario Canónico de Lenguaje Ubicuo (OKF / ODKN)

Este documento constituye la única fuente de verdad terminológica (*Ubiquitous Language*) del ecosistema **Open Knowledge Format (OKF v0.3)** y **Open Data Knowledge Network (ODKN v0.3 / v0.4)**, anclada directamente a los `$defs` y `enum` de [`usecases/odkn/schema/`](./schema/).

---

## 1. Actores y Roles

| Término | Valores / Enums en Esquema | Definición operativa |
| :--- | :--- | :--- |
| **Custodian (`custodian`)** | `attestation_roles`: `custodian` ([`odkn-manifest.schema.json`](./schema/odkn-manifest.schema.json)) | Publicador o institución propietaria oficial del dato. Su autoridad sobre un `concept_id` o prefijo se verifica contra `NodeTrustConfig.custodians` (`AUTHORITY_CLAIM_UNAUTHORIZED`). |
| **Curator (`curator`)** | `attestation_roles`: `curator` | Tercero o comunidad que documenta, enriquece o empaqueta metadatos/contratos sin ser el custodio oficial del dato fuente. |
| **Observer (`observer`)** | `attestation_roles`: `observer` | Sistema o actor externo que ejecuta sondas de disponibilidad, perfilado (`observed_profile`) o auditoría de deriva (`.odkn/drift/`). |
| **Node Operator** | [`odkn-provider-cid.schema.json`](./schema/odkn-provider-cid.schema.json) (`#/$defs/nodeTrustConfig`) | Operador local que controla `~/.config/odkn/trust_providers.yaml`, decide qué proveedores están habilitados (`enabled: true`), qué claves/sujetos son confiables y qué perfil `--min-trust` exigir. |
| **Roles de Firma (`signerRole`)** | `concept_signer`, `bundle_maintainer`, `ops_signer`, `governance_signer`, `cli_executor_signer` ([`odkn-provider-cid.schema.json`](./schema/odkn-provider-cid.schema.json)) | Roles operativos separados criptográficamente: `concept_signer` firma Capa 1; `bundle_maintainer` firma `index.sig.json` y `snapshot.sig.json`; `ops_signer` firma Capa 2 (salvo `cli-sandbox`); `governance_signer` firma Capa 3; `cli_executor_signer` firma descriptores `cli-sandbox`. |
| **Procedencia de Wrapper (`wrapper_provenance`)** | `official-custodian`, `third-party-adapter` ([`odkn-access-descriptor.schema.json`](./schema/odkn-access-descriptor.schema.json)) | Distingue si un descriptor `cli-sandbox` proviene del custodio oficial (`official-custodian`) o de un adaptador comunitario (`third-party-adapter`). |
| **Tipo de Entidad (`entity_type`)** | `individual`, `institution`, `automation` ([`odkn-provider-cid.schema.json`](./schema/odkn-provider-cid.schema.json)) | Clasificación asignada exclusivamente por `NodeTrustConfig` (inversión de autoridad) que determina `crypto_tier` (`human-signed`, `institution-signed`, `automation-signed`). |

---

## 2. Capas y Artefactos del Bundle

| Término | Ubicación / Esquema | Definición operativa |
| :--- | :--- | :--- |
| **OKF v0.3 Core** | [`SPEC.md`](../../SPEC.md) | Formato base de bundles de conocimiento en Markdown + YAML frontmatter (`index.md`, `log.md`, conceptos `.md` y assets locales), agnóstico al runtime. |
| **`concept_id`** | POSIX relativo sin `.md` (ej. `datasets/censo-2024`) | Identificador jerárquico único de un concepto dentro del bundle, compartido en `.odkn/attestations/`, `.odkn/access/`, `.odkn/policy/` y `.odkn/drift/`. |
| **Capa 1 — Intención Normativa (`x-odkn`)** | `index.md`, `<concept_id>.md` ([`odkn-frontmatter.schema.json`](./schema/odkn-frontmatter.schema.json)) | Documentación semántica estable y firmada en `main` mediante DSSE v1.0 (`contracts`, `distributions`, `lineage`, `relations`, `coverage` estático opcional). |
| **Capa 2 — Descriptor de Acceso (`access_kind`)** | `.odkn/access/<concept_id>.access.json` ([`odkn-access-descriptor.schema.json`](./schema/odkn-access-descriptor.schema.json)) | Contrato declarativo de consumo en `schema_version` `0.3`/`0.4`. Valores de `access_kind`: `tabular-descriptor`, `server-sql`, `api-stream`, `cli-sandbox` y `data-service` (`v0.4`, con `conforms_to`, `resource_selector`, `supported_formats` y `capabilities`). |
| **Capa 3 — Governance Hint** | `.odkn/policy/<concept_id>.policy.json` ([`odkn-governance-hint.schema.json`](./schema/odkn-governance-hint.schema.json)) | Pista de gobernanza firmada con `"authoritative": false`, `access_tier_hint` (`L0`–`L3`), `client_guardrails` y puntero opcional a ODRL 2.2 JSON-LD. Nunca sustituye a un PEP/PDP externo. |
| **Evidencia Observada (`evidence_class`)** | `.odkn/drift/<concept_id>.json`, `_run.json` ([`odkn-drift.schema.json`](./schema/odkn-drift.schema.json)) | Estado CI no autoritativo en `refs/heads/odkn-drift` (`evidence_class`: `observed_attestation`), incluyendo `status` (`ok`, `drifted`, `network_error`, `skipped_deprecated`), `range_probe`, `observed_profile` (perfil compilado de filas, peso, rango observado, `gap_intervals` y `checks` con `status`: `pass` \| `warn` \| `fail` y `severity`: `info` \| `warning` \| `error`) y `runHeartbeat` (`_run.json`). |
| **Snapshot (`snapshot.sig.json`)** | `.odkn/attestations/snapshot.sig.json` ([`odkn-attestation.schema.json`](./schema/odkn-attestation.schema.json)) | Sobre DSSE v1.0 firmado por `bundle_maintainer` que fija el conjunto exacto de digests de `index.md` y `.odkn/{access,policy,attestations}/*`, `bundle_id`, `generation` y `expires_at` para mitigación anti-*rollback* y anti-*policy-stripping*. |
| **Manifiesto (`.odkn/manifest.json`)** | `.odkn/manifest.json` ([`odkn-manifest.schema.json`](./schema/odkn-manifest.schema.json)) | Índice generado por `odkn pack` que enumera conceptos, artefactos Capa 2/3 y sus sobres de atestación con `sha256` y `attestation_roles`. Alias web opcional: `.well-known/odkn.json`. |
| **Origen (`.odkn/origins/`)** | `.odkn/origins/` ([`odkn-origin.schema.json`](./schema/odkn-origin.schema.json)) | Prueba criptográfica del publicador origen (OCI / RFC 9421) para establecer `origin_verified` independientemente de la firma de curación. |

---

## 3. Niveles de Acceso, Visibilidad y Confianza

| Eje | Valores canónicos | Significado |
| :--- | :--- | :--- |
| **Visibilidad (`tlp_ceiling` / FIRST TLP 2.0)** | `TLP:CLEAR`, `TLP:GREEN`, `TLP:AMBER`, `TLP:AMBER+STRICT` (prohibido en Git: `TLP:RED`) | Techo de distribución del bundle (`x-odkn.tlp_ceiling`) y etiquetas por concepto (`tags[]`). Controla el aislamiento de sesión y la prohibición de contexto LLM externo (`ODKN-E011`/`E012`). |
| **Sensibilidad de Acceso (`access_tier_hint`)** | `L0` (público abierto), `L1` (autenticado), `L2` (custodio restringido / PEP), `L3` (regulado con auditoría) | Clasificación no autoritativa del recurso en Capa 3; complementa al PEP/PDP externo (RFC 9457 `401`/`403`/`428`). |
| **Perfiles `--min-trust`** | `discovery`, `production`, `regulated` | Política local de admisión offline en `BundleVerifier` y `MCPServer`. |
| **Matriz Ortogonal de Confianza** | `trust_tier` (`unverified` \| `machine-confirmed` \| `human-reviewed`), `crypto_tier` (`unsigned` \| `automation-signed` \| `human-signed` \| `institution-signed`), `origin_verified`, `drift_status` | Cuatro señales independientes que evitan *trust-washing* entre revisión humana, firma criptográfica, procedencia del origen y observación externa. |

---

## 4. Relaciones y Reglas

| Predicado / Convención | Uso canónico |
| :--- | :--- |
| **`dct:spatial`, `dcat:theme`, `dct:conformsTo`** | Relaciones discretas en `x-odkn.relations` para cobertura geográfica/temática (p. ej. enlazar a un concepto país/municipio o vocabulario Wikidata/GeoNames) sin duplicar polígonos. |
| **`skos:broader`, `skos:narrower`, `skos:related`, `skos:exactMatch`, `skos:closeMatch`, `skos:broadMatch`, `skos:narrowMatch`, `skos:relatedMatch`** | Relaciones semánticas entre conceptos y tesauros controlados en `x-odkn.relations` junto con `x-odkn.labels` (`pref_label`, `alt_label`). |
| **`prov:wasDerivedFrom`, `prov:wasGeneratedBy`, `prov:used`** | Linaje declarativo en `x-odkn.lineage`. |
| **`rule_ref` y `type: Rule`** | En `observed_profile.checks[]`, `rule_ref` enlaza (por ruta local `.md` dentro del bundle o CURIE no descargable) a un concepto OKF `type: Rule` / `Policy` firmado en Capa 1 que explica la justificación y referencias normativas de una regla de calidad (`rule_id`). |
| **PEP / PDP (Externo)** | *Policy Enforcement Point* / *Policy Decision Point* autoritativo operado fuera de `odkn` que emite decisiones vinculantes de acceso (`200`/`401`/`403`/`428` RFC 9457). |
