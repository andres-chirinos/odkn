# Firmas Criptográficas para Conceptos, Revisiones y Datos en ODKN

* **Author:** andreschirinos
* **Date:** 2026-12-01

## Overview

Open Knowledge Format (OKF v0.3) y el perfil Open Data Knowledge Network (ODKN v0.2) definen señales de confianza (`generated`, `verified[]`, `stale_after`) y verificación local por digest (`ODKN-E005`) para documentar portales públicos sin acceso de escritura. Sin embargo, el mecanismo actual de confianza depende de cadenas de texto planas (`by: "human:<id>"`) en frontmatter YAML, no prueba quién autorizó un cambio ni vincula criptográficamente el dominio institucional (`datos.lapaz.bo`, `datos.ine.gob.bo`) con el repositorio Git o con los datos descargados del portal origen.

Los usuarios objetivo son equipos cívicos y académicos que curan catálogos sobre portales CKAN sin permisos de administración (Decisión D2), publicadores municipales o nacionales con capacidades heterogéneas de identidad (desde llaves SSH hasta PKI institucional), pipelines automatizados de verificación de deriva (`check-drift`) y consumidores de agentes de IA vía servidores MCP locales (`<10 ms` en caliente, sin tráfico de red en tiempo de consulta).

La propuesta de valor consiste en añadir una capa criptográfica portátil, opcional para la lectura básica y verificable sin acceso a red, que separa tres afirmaciones hoy mezcladas: quién aprobó la definición y contratos locales (`human-signed`), quién publicó los bytes originales del dataset (`origin_signature`) y qué observador externo constató un digest en un instante dado (`observed_attestation`). Para lograrlo sin romper firmas sobre bytes crudos ni inflar la ventana de contexto de los agentes, el estado mutable de `check-drift` y los sobres firmados se externalizan del frontmatter `.md` hacia `.odkn/`.

## Analysis

### Síntesis de las 7 Lentes (EGM / Goldfish)

1. **Fronteras de diseño (`egm-design`):** Desacoplar el formato único de sobre (**in-toto Statement v1 + DSSE v1.0**) de las raíces de identidad impide reescribir la capa de atestación cuando cambia el proveedor de confianza. Asimismo, diseñar un canonicalizador YAML propio o desplegar toda la pila criptográfica antes de completar M1–M2 introduce complejidad innecesaria.
2. **Realidad del código y esquema (`egm-codebase-details`):** En el repositorio actual, `x-odkn.drift` reside dentro del frontmatter del concepto ([`usecases/odkn/README.md#L169-L178`](../../usecases/odkn/README.md#L169-L178), [`odkn-frontmatter.schema.json#L228-L258`](../../usecases/odkn/schema/odkn-frontmatter.schema.json#L228-L258), [`#L497-L501`](../../usecases/odkn/schema/odkn-frontmatter.schema.json#L497-L501) y [`rutas-puma.md#L65-L68`](../../usecases/odkn/samples/lapaz_movilidad/datasets/rutas-puma.md#L65-L68)), heredado de la propuesta `x-odkn.drift_*` planteada en la auditoría SOTA previa de ODKN v0.1 (§7.2). Además, [`validate.py#L76-L97`](../../skills/okf-generate/scripts/validate.py#L76-L97) usa PyYAML (YAML 1.1) rechazando claves duplicadas, mientras [`document.py#L48-L154`](../../src/reference_agent/bundle/document.py#L48-L154) no rechaza duplicados y re-serializa mediante `yaml.dump`, alterando estilos *flow* y comentarios.
3. **Economía, tokens e infraestructura (`egm-zoom-out`):** Incrustar un bundle Sigstore X.509 con prueba Rekor y sello TSA dentro del frontmatter de cada `.md` agrega varios kilobytes de ruido por archivo y consume ventana de contexto de LLMs. Replicar snapshots semanales multi-GB en registros propios multiplica el costo de almacenamiento y acarrea riesgos legales de redistribución (`CC-BY-NC`) y fijación de datos personales (PII). Exigir IdP OIDC municipal o tokens USB físicos (Bs 70 certificado + Bs 175 token en ADSIB/AGETIC) resulta inviable para municipios pequeños y equipos cívicos.
4. **Ergonomía y modelo mental (`egm-comprehension`):** Exigir una firma interactiva por archivo cuando un PR actualiza 30 conceptos tras `ckan extract` genera fatiga operativa; se necesita firma en lote por PR mediante un `Statement` multi-sujeto. Al mismo tiempo, las salidas CLI y MCP deben distinguir explícitamente entre curación de concepto y autenticidad de datos para evitar falsas equivalencias.
5. **Observabilidad y preparación (`egm-implementation-readiness`):** Los consumidores offline requieren códigos diagnósticos deterministas que distingan cinco fallos distintos: digest alterado del `.md`, digest alterado de asset hermano, `trusted_root.json` o `did.jsonl` caducado o ausente, identidad criptográfica válida pero no autorizada, y borrado del archivo de firma (*signature stripping*). En MCP, la verificación no debe lanzar subprocesos CLI por consulta para cumplir el presupuesto de `<10 ms` en caliente.
6. **Conformidad estructural OKF (`egm-structural`):** Según OKF §3.2 ([`SPEC.md#L115`](../../SPEC.md#L115)), las rutas que comienzan con `.` (`.odkn/`) no forman parte del árbol de conceptos, lo que evita falsos positivos en `scan.py` y `validate.py`. Sin embargo, empaquetadores de tarballs o zips pueden omitir directorios ocultos si no se exige preservar `.odkn/` explícitamente.
7. **Contradicciones TRIZ e Ideal Final Result (`egm-inventive-catalyst`):** La arquitectura resuelve tres contradicciones sin compromisos opacos:
   - **Mutabilidad vs. inmutabilidad del `.md` (TRIZ Principios 1 y 2 — Segmentación y Extracción):** Extraer el estado volátil de `check-drift` (`.odkn/drift/`) y las atestaciones (`.odkn/attestations/`) fuera del `.md` permite que el concepto permanezca inmutable bit a bit entre corridas nocturnas.
   - **Costo cero vs. verificabilidad sin cooperación (TRIZ Principios 15 y 25 — Dinamicidad y Autoservicio por huella):** Almacenar digests, Merkle roots o rangos Thrift en lugar de copias físicas semanales evita costos de almacenamiento y pasivos legales, reservando snapshots completos únicamente para `status: deprecated` con licencia redistribuible.
   - **Autonomía offline vs. revocación instantánea (TRIZ Principios 9 y 10 — Acción previa y Caducidad corta):** Combinar certificados efímeros (~10 min en CI con sello RFC 3161) con estado de revocación versionado en la misma unidad de sincronización (`git pull` o release del bundle).
   - **Ideal Final Result:** El bundle OKF transporta conocimiento legible en Markdown puro, separa físicamente el estado volátil de la capa curada y permite a cualquier consumidor local verificar sin acceso a red quién aprobó la definición y qué nivel real de evidencia respalda los datos subyacentes, sin exigir PKI ni cambios a los portales origen ni ocultar cuándo una afirmación carece de respaldo criptográfico.

### Contraste de los 3 Modelos de Garantía para "Los Datos en Sí"

1. **Modelo (a) — Firma institucional obligatoria:** Exige que el publicador origen firme cada dataset o respuesta HTTP (C2PA, OCI+Cosign, RFC 9421+9530). Bloquea más del 95 % de los portales CKAN municipales que no cooperan ni otorgan permisos de escritura (contradice D2).
2. **Modelo (b) — Atestación notarial externa única:** Un observador externo firma el digest descargado (y opcionalmente una prueba TLSNotary). Falla en archivos multi-GB (TLSNotary MPC-TLS consume ~30.08 MB de tráfico de protocolo en un benchmark pequeño y exige TLS 1.2 en `v0.1.0-beta.1`), multiplica el costo y exposición PII/copyright si almacena copias semanales, e induce *trust-washing* si presenta una descarga observada como certificación institucional.
3. **Modelo (c) — Doble nivel híbrido (seleccionado):** Separa en campos disjuntos la firma directa del publicador cuando coopera (`origin_signature`: OCI v1.1.1/ORAS, RFC 9421+9530 en APIs, CIDv1/Iceberg) de la cadena de custodia de un observador externo cuando no coopera (`observed_attestation`: digest/rango Thrift en `.odkn/drift/` o log `tlog-tiles`, más TLSNotary acotado a muestras `<1 MiB`).

### Contraste de las 4 Raíces de Confianza (Offline vs. Revocación)

Ningún sistema offline sin sincronización ofrece revocación instantánea; la ventana de exposición queda acotada por el intervalo de sincronización (`last_synced_at`).

| Raíz de Confianza | Verificación Offline (`<10 ms`) | Revocación y Ventana | Restricción Operativa Real |
| :--- | :--- | :--- | :--- |
| **`did:webvh` v1.0 + RFC 9727 (`/.well-known`)** | Sí, replicando `did.jsonl` y `did-witness.json` en `.odkn/trust/`. | Nueva entrada en `did.jsonl` con `prerotationHashes` + quórum de *witnesses*. | Resuelve secuestro DNS mediante SCID y *pre-rotation*; requiere hosting JSON estático y acuerdos de *witnesses*. |
| **Sigstore OIDC + Rekor v2 (Tessera) + TUF** | Sí, con `trusted_root.json` empaquetado (`--offline`). | Certificado Fulcio dura ~10 min (elimina revocación de hoja); TUF rota raíces. | Ideal para CI/CD; inviable como requisito humano en municipios LATAM sin IdP OIDC propio y con restricciones de privacidad (GDPR) en Rekor público. |
| **PKI X.509 (eIDAS 2.0 / ADSIB-AGETIC / RFC 3161)** | Parcial: firma offline, revocación fresca exige CRL o Mozilla CRLite local. | CRL/CRLite sincronizado (horas–1 día); OCSP online rompe D4 (apagado en Let's Encrypt desde 6 ago 2025). | Única vía con valor legal directo (Ley 164 / Reg. UE 2024/1183); tokens USB físicos son inviables en CI headless. Apta solo como perfil opt-in sobre releases. |
| **Git `allowed_signers` / OpenPGP RFC 9580 / `gittuf`** | Completa en clon Git; inoperante en tarballs sin `.git/` si usa commits. | Commit firmado en rama protegida / `refs/gittuf/*`. | `allowed_signers` en la misma rama sufre bootstrap circular; `gittuf` resuelve umbrales y ventanas históricas pero requiere herramientas específicas. |

### Contraste de las 3 Políticas de Fallo frente a OKF §5.3 y §11.2

1. ***Hard-fail* obligatorio (rechazar todo lo no firmado):** Viola directamente [`SPEC.md#L335`](../../SPEC.md#L335) y [`#L671`](../../SPEC.md#L671) (*"Consumers MUST NOT reject"* por falta de señales de confianza) y bloquea borradores y bundles comunitarios.
2. **Degradación gradual:** Mantiene consumibles los conceptos sin firma distinguiendo `human-claimed` de `human-signed`, pero sufre *signature stripping* si un atacante borra el sobre `.dsse.json`/`.sigstore.json` y degrada el estado en silencio.
3. **Política configurable por consumidor / agente MCP (`--min-trust`):** Permite perfiles (`discovery`, `production`, `regulated`), pero sin una invariante dura podría permitir silenciar firmas corruptas.
- **Combinación resultante:** Degradación gradual como base conforme a OKF + *hard-fail* invariante ante firma corrupta o revocada (`ODKN-E007` propuesto v0.3) + umbral configurable `--min-trust` y bandera `trust_policy: signed-required` en `index.md` (`ODKN-E008` opt-in en perfil estricto) para detectar *signature stripping*.

### Reconciliación de Contradicciones C1–C5

- **C1 (Ubicación de `drift`):** Tanto la propuesta previa `x-odkn.drift_*` planteada en la auditoría SOTA previa de ODKN v0.1 (§7.2) como la implementación actual `x-odkn.drift` en [`usecases/odkn/README.md#L169-L178`](../../usecases/odkn/README.md#L169-L178), [`odkn-frontmatter.schema.json#L228-L258`](../../usecases/odkn/schema/odkn-frontmatter.schema.json#L228-L258) y [`#L497-L501`](../../usecases/odkn/schema/odkn-frontmatter.schema.json#L497-L501) viven dentro del `.md`. Toda corrida de `check-drift` que actualiza `checked_at` rompe firmas sobre bytes crudos del `.md`. **Resolución:** Mover `drift` fuera del `.md` hacia `.odkn/drift/<concept_id>.json` (o log `tlog-tiles` en escala alta) y prohibir `yaml.dump` destructivo en `document.py`.
- **C2 (Identidad humana sin OIDC):** Exigir Sigstore OIDC a revisores municipales sin IdP propio empujaría al uso de cuentas personales y exposición de correos en Rekor. **Resolución:** Mantener un único formato de sobre (`in-toto Statement v1 + DSSE v1.0`), aceptando llaves Ed25519/SSH (`gittuf` / `did:webvh`) para humanos sin OIDC y Sigstore Bundle v0.3 (Rekor v2 + TSA) para CI/CD y entidades con IdP federado.
- **C3 (Portabilidad fuera de `.git/` y enlace OCI):** Los commits Git firmados se pierden en *squash/rebase merge* y desaparecen en tarballs o zips sin `.git/` ([`SPEC.md#L91-L95`](../../SPEC.md#L91-L95)). **Resolución:** Guardar sobres *detached* por concepto en `.odkn/attestations/<concept_id>.dsse.json` (o `.sigstore.json`) vinculando en `subject[]` el `.md`, los assets locales y los digests OCI/CIDv1, y replicar `.odkn/trust/` (`did.jsonl`, `trusted_root.json`, políticas `gittuf`) dentro del tarball de release.
- **C4 (Logs públicos vs. soberanía y GDPR):** Operar redes aisladas o cumplir GDPR restringe publicar identidades en Rekor público o mantener Tessera propio. **Resolución:** Tratar `tlog-tiles` (Rekor v2 / Tessera) como perfil opcional; entornos privados usan DSSE + TSA RFC 3161 privado o política versionada en `gittuf` / `did:webvh`.
- **C5 (Catálogo de errores y OKF §11.2):** En [`usecases/odkn/README.md#L230-L246`](../../usecases/odkn/README.md#L230-L246) solo existen `ODKN-E001..E006` y `W001..W006`. **Resolución:** Reservar `ODKN-E007` (firma corrupta) y `ODKN-E008` (ausencia de firma esperada) explícitamente para v0.3 (M4), activando `ODKN-E008` solo bajo perfil estricto opt-in del consumidor.

## Goals vs. Non-Goals

### In-Scope Goals

- **Externalizar el estado mutable de `check-drift`:** Trasladar `x-odkn.drift` fuera del frontmatter `.md` hacia `.odkn/drift/` antes de activar firmas en v0.3, evitando invalidación automática de hashes y conflictos de merge.
- **Autenticar definiciones y contratos locales offline:** Usar sobres *detached* **in-toto Statement v1 + DSSE v1.0** que vinculen por `sha256` cada `.md` con sus assets hermanos (`odcs.yaml`, `openapi.yaml`, `datapackage.json`) y snapshots OCI/CIDv1.
- **Soportar doble raíz de firmante sin OIDC obligatorio:** Permitir Ed25519/SSH anclado a `gittuf` / `did:webvh` v1.0 para curadores humanos y Sigstore Bundle v0.3 (Rekor v2 + TSA RFC 3161 + `trusted_root.json` local) para CI/CD y entidades con IdP OIDC.
- **Preservar compatibilidad con OKF v0.3 y presupuesto MCP `<10 ms`:** Mantener legibles los `.md` sin firma (`human-claimed`), rechazar siempre firmas corruptas (`ODKN-E007`), separar `origin_signature` de `observed_attestation` y cachear verificaciones en memoria.

### Out-of-Scope Non-Goals

- **No construir un canonicalizador YAML propietario:** No se definirá una normalización AST YAML+Markdown personalizada; se firman bytes crudos de `.md` y assets tras extraer el estado mutable de `drift`.
- **No exigir cooperación ni PKI a portales CKAN:** Ningún portal público necesita instalar extensiones, operar OCI ni emitir RFC 9421 para que un bundle ODKN sea válido.
- **No acoplar CI/CD a tokens USB físicos ni obligar OIDC municipal:** No se exigirán smartcards/tokens FIPS 140-2 ni cuentas OIDC institucionales para firmar revisiones en M1–M3.
- **No implementar la pila criptográfica completa en M1–M2:** La firma, verificación DSSE/Sigstore y federación `did:webvh` pertenecen a ODKN v0.3 (M4), limitando v0.2 (M1–M3) a preparar el terreno estructural y de esquema.

## Alternatives Weighed

- **Firmas embebidas en frontmatter YAML (`x-odkn.signature`):** Rechazada. Introduce circularidad de hash al requerir exclusión de campos antes de calcular el digest, carece de canonicalización YAML estándar, choca con la re-serialización de `document.py` (`yaml.dump`), rompe compatibilidad con herramientas estándar (`cosign`, verificadores DSSE), contamina la ventana de contexto de LLMs y provoca conflictos de merge ante co-firmas.
- **Commits y tags Git firmados como único mecanismo (`git verify-commit` / `gitsign`):** Rechazada como mecanismo único. Los commits firmados se destruyen en flujos *squash* o *rebase merge*, dejan de funcionar cuando el bundle se distribuye sin `.git/` (tarballs, zips, OCI), y `gitsign` falla fuera de un repositorio Git o con `git verify-commit`.
- **W3C Verifiable Credentials 2.0 + RDFC-1.0 como formato principal de concepto:** Rechazada para `.md`. Solo cubre grafos RDF/JSON-LD, omite la prosa Markdown y notas al pie `[^id]`, requiere resolución de `@context` y añade sobrecarga de canonicalización innecesaria frente a sobres DSSE sobre bytes crudos. Queda acotada a exportaciones derivadas DCAT/Croissant.
- **IETF SCITT (RFC 9942 / 9943) como requisito inicial en M1–M4:** Diferida. Sus RFCs de arquitectura y recibos COSE son recientes (junio de 2026), el perfil SCRAPI sigue en borrador y su ecosistema Python/CLI carece aún de la madurez operativa de Sigstore/DSSE. Se mantiene compatible para integraciones institucionales futuras.
- **C2PA 2.x para datos tabulares:** Rechazada. Los *soft bindings* perceptuales no operan sobre CSV o Parquet, los *hard bindings* se rompen al re-empaquetar y el ecosistema tabular/Lakehouse carece de soporte C2PA frente a OCI v1.1.1, CIDv1 e Iceberg.
- **TLSNotary como verificador masivo de datasets:** Rechazada fuera de auditorías puntuales `<1 MiB`. El protocolo MPC-TLS (~30.08 MB de tráfico en benchmark estándar y límites de RAM en transcripción) y la transición pendiente a TLS 1.3 en `v0.1.0-beta.1` impiden verificar archivos tabulares medianos o multi-GB.
- **Rechazo obligatorio de conceptos sin firma (*hard-fail* universal):** Rechazada. Contradice directamente OKF §5.3 y §11.2 (`MUST NOT reject`) y bloquea la adopción incremental en municipios y equipos cívicos.

## Key Decisions & Staging for Next Steps

### Decisiones Concretas para `/egm-draft`

1. **Retirar `x-odkn.drift` del frontmatter `.md` en v0.2:** Reemplazar `x-odkn.drift` en `usecases/odkn/README.md`, `odkn-frontmatter.schema.json` y `rutas-puma.md` por estado externo en `.odkn/drift/<concept_id>.json` (o artefacto CI), eliminando `yaml.dump` destructivo en `document.py`.
2. **Adoptar `in-toto Statement v1 + DSSE v1.0` como sobre único en `.odkn/attestations/` (v0.3):** Enumerar en `subject[]` el `.md`, los assets locales declarados con `path:` y los digests/CIDs de distribuciones externas o OCI Referrers, con soporte para `Statement` multi-sujeto por lotes en PRs.
3. **Soportar doble raíz de firmante y anclaje web desacoplado:** Aceptar DSSE Ed25519/SSH (`gittuf` / `did:webvh`) para autores sin OIDC y Sigstore Bundle v0.3 (Rekor v2 / TSA RFC 3161 + `trusted_root.json` empaquetado) para CI/CD y entidades con IdP; anclar prefijos institucionales vía `/.well-known/odkn` / `api-catalog` (RFC 9727) + `did:webvh` v1.0; mantener X.509 (eIDAS QSeal / ADSIB) + CRLite como perfil regulatorio opt-in.
4. **Separar semánticas de evidencia y aplicar política de fallo dual:** Nunca mezclar `human-signed`, `origin_signature` y `observed_attestation` en el esquema ni en MCP. Aplicar degradación gradual como base + *hard-fail* invariante ante firma corrupta (`ODKN-E007` v0.3) + perfil estricto opt-in (`--min-trust` y `ODKN-E008` anti-*stripping*).
5. **Preservar `.odkn/` en distribuciones de bundles:** Documentar que aunque OKF §3.2 excluye dot-paths del escaneo de conceptos, todo tarball/zip u OCI de release ODKN debe conservar `.odkn/attestations/`, `.odkn/drift/` y `.odkn/trust/`.

### Secuencia Escalonada ODKN v0.2 $\rightarrow$ v0.3

1. **Pre-M1 / M1 (v0.2 — Preparación estructural sin firmas):** Mover `x-odkn.drift` a `.odkn/drift/` en la spec y esquema RE2-safe; activar `ODKN-E005` (`sha256` local obligatorio en `path:`+`ref:`), `ODKN-W006`, escáner IPI Unicode/HTML y preservación AST en lectura/escritura YAML (`ruamel.yaml`).
2. **M2 (v0.2 — MCP local y exportadores):** Exponer en `pkg/mcp` los campos estructurados `trust_tier`, `crypto_verified: false` (para `human-claimed`), `origin_verified: false` y `--min-trust` configurable, manteniendo latencia `<10 ms` en caliente; entregar `skills/odkn-consume/SKILL.md` y exportadores DCAT-AP 3.0.1 / Croissant 1.1.
3. **M3 (v0.2 — `check-drift` externo e ingesta segura):** Ejecutar `check-drift` escribiendo exclusivamente en `.odkn/drift/` (y opcionalmente `tlog-tiles` en despliegues de alta frecuencia) con validación SSRF en socket post-DNS, rango Thrift Parquet y FAIR Signposting, sin mutar nunca `.md`, `verified[]` ni `stale_after`.
4. **M4 (v0.3 — Capa criptográfica y federación):** Implementar `odkn sign` (por concepto y en lote por PR) y `odkn verify` 100% offline con caché en memoria sobre `.odkn/attestations/` + `.odkn/trust/`, activar `ODKN-E007` y `ODKN-E008` (opt-in), habilitar enlace OCI v1.1.1/ORAS + RFC 9421/9530 para datos cooperativos y anclaje institucional `did:webvh` v1.0 + `/.well-known/odkn`.
