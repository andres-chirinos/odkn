# Proceso de Estandarización de ODKN (`STANDARDS_PROCESS.md`)

Este documento define las reglas normativas ligeras para redactar, evolucionar, versionar y verificar conformidad del perfil **Open Data Knowledge Network (ODKN)** sobre **Open Knowledge Format (OKF v0.3)**.

> **Relación con `CONTRIBUTING.md`:** Las contribuciones a este repositorio se rigen por la licencia Apache 2.0 y los requisitos de contribución de [`CONTRIBUTING.md`](../../CONTRIBUTING.md). Este proceso regula únicamente la calidad normativa, compatibilidad y pruebas de conformidad de la especificación ODKN dentro de `usecases/odkn/`; no establece acuerdos legales de patentes ni gobernanza institucional externa (Linux Foundation / W3C).

---

## 1. Semántica Normativa (IETF BCP 14)

Las palabras clave `"MUST"`, `"MUST NOT"`, `"REQUIRED"`, `"SHALL"`, `"SHALL NOT"`, `"SHOULD"`, `"SHOULD NOT"`, `"RECOMMENDED"`, `"NOT RECOMMENDED"`, `"MAY"` y `"OPTIONAL"` en las especificaciones ODKN (`usecases/odkn/README.md`, documentos en `docs/designs/` en estado `Normative` y sus perfiles asociados) deben interpretarse según lo descrito en **BCP 14** ([RFC 2119](https://www.rfc-editor.org/info/rfc2119/), [RFC 8174 §2](https://www.rfc-editor.org/info/rfc8174/)) **cuando, y solo cuando, aparecen en mayúsculas**, tal como se muestra aquí.

---

## 2. Anclaje de Versiones y Rama de Seguimiento Upstream

1. **Anclaje normativo `ODKN 0.x` sobre `OKF 0.3`:**
   - Todo cambio normativo de `ODKN 0.x` `MUST` preservar compatibilidad hacia atrás con [`SPEC.md`](../../SPEC.md) (OKF v0.3) sin modificar [`SPEC.md`](../../SPEC.md) ni introducir ruido `I203` en validadores estrictos OKF v0.3 (`ADR D3`).
   - Las claves de extensión ODKN en frontmatter `MUST` residir bajo `x-odkn:` o en metadatos desacoplados bajo `.odkn/`.
2. **Separación de ramas:**
   - La rama `okf-v0.3` rastrea el commit base de upstream OKF v0.3 más únicamente los parches de higiene en `src/reference_agent/` (excluyendo `usecases/odkn/`), para facilitar sincronización y PRs hacia upstream.
   - La rama `main` aloja la evolución normativa y la implementación de referencia de ODKN (`usecases/odkn/`, `docs/designs/`, `skills/odkn-consume/`).
   - Las convenciones operativas de ramas cortas, Pull Requests `--no-ff`, tags `odkn-spec-v*` / `odkn-py-v*` y ejecución multi-agente con `git worktree` se detallan en [`docs/GIT_AND_AGENT_WORKFLOW.md`](../../docs/GIT_AND_AGENT_WORKFLOW.md).

---

## 3. Ciclo de Vida Único de Propuestas de Diseño

Para evitar registros duplicados, ODKN usa un único ciclo de vida sobre los documentos en `docs/designs/` y la tabla consolidada de decisiones en [`usecases/odkn/README.md`](./README.md#10-registro-consolidado-de-decisiones-adr-v03):

```text
Draft -> Proposed -> Implemented -> Normative -> Deprecated
```

| Estado | Significado | Criterio de transición |
| :--- | :--- | :--- |
| **`Draft`** | Propuesta técnica en exploración o revisión inicial. | Creación del documento en `docs/designs/` con plantilla estándar. |
| **`Proposed`** | Diseño revisado y acordado para implementación. | Aprobación del diseño incluyendo sección obligatoria **Security & Privacy Considerations**. |
| **`Implemented`** | Implementado y verificado en la referencia Python (`usecases/odkn/python/`). | Pruebas unitarias (`pytest`), linter (`ruff check`) y casos correspondientes en `usecases/odkn/conformance/suite.json` en verde. |
| **`Normative`** | Parte estable del perfil ODKN v0.3 / v1.0. | Reglas y códigos incorporados en [`usecases/odkn/README.md`](./README.md), decisión registrada en tabla ADR (`D*`), y cumplimiento de criterios de graduación (§5). |
| **`Deprecated`** | Reemplazado por una especificación posterior. | Referencia explícita al documento sucesor y estrategia de migración/compatibilidad. |

---

## 4. Sección Obligatoria: *Security & Privacy Considerations*

Siguiendo la práctica de [IETF RFC 2360](https://www.rfc-editor.org/info/rfc2360/), todo documento de diseño (`docs/designs/odkn-*.md`) y la especificación principal (`usecases/odkn/README.md`) `MUST` incluir una sección dedicada de **Security & Privacy Considerations** que analice explícitamente:

1. Modelo de amenazas y frontera de confianza (p. ej. indivisibilidad de repositorios Git, modo *fail-closed* en verificación offline).
2. Exposición y fuga de metadatos (*metadata leakage*, oráculos de existencia, inyección indirecta de prompts IPI).
3. Interacción con controles de acceso externos (PEP/PDP autoritativo) y privacidad (PII, TLP, contexto LLM).

---

## 5. Graduación Escalonada: ODKN Core vs. Extensiones

Para equilibrar interoperabilidad real con velocidad de iteración:

1. **ODKN Core** (frontmatter `x-odkn`, validación estructural, firmas DSSE v1.0 / `localpubkey`, verificación offline, y visibilidad FIRST TLP 2.0):
   - Para promover de `0.x` a `1.0` `Normative`, `MUST` contar con:
     - Suite *golden* de conformidad independiente del lenguaje (`usecases/odkn/conformance/suite.json`) con casos positivos y negativos deterministas.
     - Al menos **2 implementaciones independientes** (p. ej. `usecases/odkn/python/` y un validador independiente en TypeScript/Rust/Go) que pasen el 100% de los casos del tier `core` y `visibility`.
2. **Extensiones y Perfiles Institucionales** (Capa 2 `.odkn/access/`, Capa 3 `.odkn/policy/`, proveedores `firmadigital.bo` / `oidcsession` / `did-webvh`, `gittuf`, proyecciones RDF/SHACL y extensiones de proyección para consumidores estáticos como `odkn-catalog-export.schema.json`):
   - Pueden alcanzar estado `Implemented` y `Normative` dentro de `0.x` con **1 implementación de referencia verificada** más vectores de conformidad en `usecases/odkn/conformance/suite.json` (`suite_tier` específico) y revisión de seguridad documentada.
   - La extensión de proyección `odkn-catalog-export.schema.json` (contrato agnóstico de UI para compilación de catálogos estáticos) se versiona mediante SemVer independiente `catalog_format_version` (iniciando en `"1.0.0"`), desacoplado de `SCHEMA_VERSION = "0.3"` del núcleo ODKN sobre OKF v0.3.

---

## 6. Suite *Golden* de Conformidad Independiente del Lenguaje

La conformidad de cualquier implementación de `odkn validate` se verifica contra [`usecases/odkn/conformance/suite.json`](./conformance/suite.json):

- **Tiers:** `core`, `three-layer`, `visibility`.
- **Reloj determinista:** Cada caso declara `evaluation_time` (UTC RFC 3339). Las implementaciones `MUST` aceptar reloj inyectado (en CLI: `--now <RFC3339>`) para evitar *bit-rot* en pruebas criptográficas.
- **Orden determinista:** Los diagnósticos emitidos `MUST` ordenarse lexicográficamente por `(path, code, subcode, severity, message)` antes de compararse contra `expected_findings`.
- **Alcance:** Un implementador conforme `MUST` igualar los campos `(path, code, subcode, severity)` esperados en cada caso del tier declarado (los mensajes de texto son informativos, salvo que una regla indique lo contrario).
