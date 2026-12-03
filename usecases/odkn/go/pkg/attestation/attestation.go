package attestation

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/open-knowledge-format/odkn/pkg/odkn"
	"github.com/open-knowledge-format/odkn/pkg/okf"
	"github.com/open-knowledge-format/odkn/pkg/providers"
)

// InTotoSubject is a normalized relative POSIX file path (without leading "/") and its sha256 digest.
type InTotoSubject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// InTotoStatement is the in-toto Attestation Framework v1 Statement.
type InTotoStatement struct {
	Type          string          `json:"_type"`
	Subject       []InTotoSubject `json:"subject"`
	PredicateType string          `json:"predicateType"`
	Predicate     map[string]any  `json:"predicate"`
}

// SignConceptOptions configures signing a concept into .odkn/attestations/concepts/<concept_id>.sig.json.
type SignConceptOptions struct {
	ProviderID       string
	KeyID            string
	PrivateKey       ed25519.PrivateKey
	Generation       int
	SupersedesDigest *string
	Now              time.Time
}

// SignConceptEd25519 signs a concept .md and all its local path: assets into a DSSE v1.0 attestation
// and writes (or appends a co-signature to) .odkn/attestations/concepts/<concept_id>.sig.json.
func SignConceptEd25519(bundleRoot, conceptRelPath string, opts SignConceptOptions) (string, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if opts.ProviderID == "" {
		opts.ProviderID = "localpubkey"
	}
	if opts.Generation < 1 {
		opts.Generation = 1
	}

	root, err := os.OpenRoot(bundleRoot)
	if err != nil {
		return "", err
	}
	defer root.Close()

	cleanRel := strings.TrimPrefix(path.Clean(filepath.ToSlash(conceptRelPath)), "./")
	rawMD, err := fs.ReadFile(root.FS(), cleanRel)
	if err != nil {
		return "", fmt.Errorf("read concept %s: %w", cleanRel, err)
	}
	doc, err := okf.ParseDocument(rawMD)
	if err != nil {
		return "", err
	}
	conceptID := strings.TrimSuffix(cleanRel, ".md")
	if err := okf.ValidateConceptID(conceptID); err != nil {
		return "", err
	}

	subjects := []InTotoSubject{{
		Name:   cleanRel,
		Digest: map[string]string{"sha256": sha256Hex(rawMD)},
	}}
	for _, assetRel := range collectLocalAssetPaths(cleanRel, doc.Frontmatter) {
		rawAsset, err := fs.ReadFile(root.FS(), assetRel)
		if err != nil {
			return "", fmt.Errorf("read local asset %s: %w", assetRel, err)
		}
		subjects = append(subjects, InTotoSubject{
			Name:   assetRel,
			Digest: map[string]string{"sha256": sha256Hex(rawAsset)},
		})
	}

	stmt := InTotoStatement{
		Type:          "https://in-toto.io/Statement/v1",
		Subject:       subjects,
		PredicateType: providers.PredicateConceptV03,
		Predicate: map[string]any{
			"signed_at":         now.UTC().Format(time.RFC3339),
			"provider_id":       opts.ProviderID,
			"generation":        opts.Generation,
			"supersedes_digest": opts.SupersedesDigest,
		},
	}

	entry, err := signStatementDSSE(stmt, opts.ProviderID, opts.KeyID, opts.PrivateKey)
	if err != nil {
		return "", err
	}

	sigRel := path.Join(".odkn", "attestations", "concepts", conceptID+".sig.json")
	sigAbs := filepath.Join(bundleRoot, filepath.FromSlash(sigRel))
	if err := os.MkdirAll(filepath.Dir(sigAbs), 0o755); err != nil {
		return "", err
	}

	fileObj := odkn.ConceptAttestationFile{
		SchemaVersion: "0.3",
		ConceptID:     conceptID,
		Attestations:  []odkn.AttestationEntry{entry},
	}
	if existing, err := os.ReadFile(sigAbs); err == nil {
		var prev odkn.ConceptAttestationFile
		if json.Unmarshal(existing, &prev) == nil && prev.ConceptID == conceptID {
			kept := make([]odkn.AttestationEntry, 0, len(prev.Attestations)+1)
			for _, a := range prev.Attestations {
				if a.ProviderID != opts.ProviderID {
					kept = append(kept, a)
				}
			}
			kept = append(kept, entry)
			fileObj.Attestations = kept
		}
	}

	outBytes, err := json.MarshalIndent(fileObj, "", "  ")
	if err != nil {
		return "", err
	}
	outBytes = append(outBytes, '\n')
	if err := os.WriteFile(sigAbs, outBytes, 0o644); err != nil {
		return "", err
	}
	return sigRel, nil
}

// SignIndexEd25519 signs root index.md (did, prefixes, trust_policy) into .odkn/attestations/index.sig.json.
func SignIndexEd25519(bundleRoot, providerID, keyID string, priv ed25519.PrivateKey, now time.Time) (string, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if providerID == "" {
		providerID = "localpubkey"
	}
	rawIdx, err := os.ReadFile(filepath.Join(bundleRoot, "index.md"))
	if err != nil {
		return "", err
	}
	doc, err := okf.ParseDocument(rawIdx)
	if err != nil {
		return "", err
	}
	xodkn, _ := doc.Frontmatter["x-odkn"].(map[string]any)
	trustPolicy, _ := xodkn["trust_policy"].(string)
	did, _ := xodkn["did"].(string)

	stmt := InTotoStatement{
		Type:          "https://in-toto.io/Statement/v1",
		Subject:       []InTotoSubject{{Name: "index.md", Digest: map[string]string{"sha256": sha256Hex(rawIdx)}}},
		PredicateType: providers.PredicateIndexV03,
		Predicate: map[string]any{
			"signed_at":    now.UTC().Format(time.RFC3339),
			"did":          did,
			"trust_policy": trustPolicy,
		},
	}
	entry, err := signStatementDSSE(stmt, providerID, keyID, priv)
	if err != nil {
		return "", err
	}

	payload := map[string]any{
		"schema_version": "0.3",
		"kind":           "index",
		"attestation":    entry,
	}
	out, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return "", err
	}
	out = append(out, '\n')
	sigAbs := filepath.Join(bundleRoot, ".odkn", "attestations", "index.sig.json")
	if err := os.MkdirAll(filepath.Dir(sigAbs), 0o755); err != nil {
		return "", err
	}
	return ".odkn/attestations/index.sig.json", os.WriteFile(sigAbs, out, 0o644)
}

// SignSnapshotEd25519 seals all concept .sig.json container hashes into .odkn/attestations/snapshot.sig.json.
// Invoked strictly at release/pack time (never as a CI auto-commit to main).
func SignSnapshotEd25519(bundleRoot, providerID, keyID string, priv ed25519.PrivateKey, now, expiresAt time.Time) ([]byte, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if expiresAt.IsZero() {
		expiresAt = now.Add(30 * 24 * time.Hour)
	}
	if providerID == "" {
		providerID = "localpubkey"
	}

	root, err := os.OpenRoot(bundleRoot)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	conceptsMap := map[string]odkn.SnapshotConceptAnchor{}
	conceptsDir := ".odkn/attestations/concepts"
	_ = fs.WalkDir(root.FS(), conceptsDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() || !strings.HasSuffix(p, ".sig.json") {
			return nil
		}
		raw, err := fs.ReadFile(root.FS(), p)
		if err != nil {
			return err
		}
		rel := strings.TrimPrefix(p, conceptsDir+"/")
		cid := strings.TrimSuffix(rel, ".sig.json")
		conceptsMap[cid] = odkn.SnapshotConceptAnchor{FileSHA256: sha256Hex(raw)}
		return nil
	})

	accessFiles := hashFilesUnder(root.FS(), ".odkn/access", ".access.json")
	policyFiles := hashFilesUnder(root.FS(), ".odkn/policy", ".policy.json")
	accessAtts := hashFilesUnder(root.FS(), ".odkn/attestations/access", ".sig.json")
	policyAtts := hashFilesUnder(root.FS(), ".odkn/attestations/policy", ".sig.json")

	manifestSHA := ""
	if manifestBytes, merr := GenerateManifest(root.FS(), now); merr == nil {
		manifestSHA = sha256Hex(manifestBytes)
	}

	stmt := InTotoStatement{
		Type:          "https://in-toto.io/Statement/v1",
		Subject:       []InTotoSubject{},
		PredicateType: providers.PredicateSnapshotV03,
		Predicate: map[string]any{
			"signed_at":           now.UTC().Format(time.RFC3339),
			"expires_at":          expiresAt.UTC().Format(time.RFC3339),
			"concepts":            conceptsMap,
			"manifest_sha256":     manifestSHA,
			"access_files":        accessFiles,
			"policy_files":        policyFiles,
			"access_attestations": accessAtts,
			"policy_attestations": policyAtts,
		},
	}
	entry, err := signStatementDSSE(stmt, providerID, keyID, priv)
	if err != nil {
		return nil, err
	}
	snapObj := map[string]any{
		"schema_version": "0.3",
		"kind":           "snapshot",
		"expires_at":     expiresAt.UTC().Format(time.RFC3339),
		"attestation":    entry,
	}
	out, err := json.MarshalIndent(snapObj, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

func signStatementDSSE(stmt InTotoStatement, providerID, keyID string, priv ed25519.PrivateKey) (odkn.AttestationEntry, error) {
	payloadBytes, err := json.Marshal(stmt)
	if err != nil {
		return odkn.AttestationEntry{}, err
	}
	pae := providers.DSSEPAE(providers.InTotoPayloadType, payloadBytes)
	sig := ed25519.Sign(priv, pae)
	env := providers.DSSEEnvelope{
		PayloadType: providers.InTotoPayloadType,
		Payload:     base64.StdEncoding.EncodeToString(payloadBytes),
		Signatures: []providers.DSSESignature{{
			KeyID: keyID,
			Sig:   base64.StdEncoding.EncodeToString(sig),
		}},
	}
	rawEnv, err := json.Marshal(env)
	if err != nil {
		return odkn.AttestationEntry{}, err
	}
	return odkn.AttestationEntry{
		ProviderID: providerID,
		MediaType:  providers.MediaTypeDSSE,
		Envelope:   rawEnv,
	}, nil
}

// VerifyOptions configures offline bundle verification.
type VerifyOptions struct {
	Registry      *providers.Registry
	NodeConfig    *odkn.NodeTrustConfig
	RequireSigned bool
	MinTrust      string // discovery | production | regulated
	Now           time.Time
}

// VerifyResult contains per-concept VerificationReports, Layer 2/3 reports, and bundle-wide findings.
type VerifyResult struct {
	Reports          map[string]*odkn.VerificationReport
	AccessReports    map[string]*odkn.VerificationReport
	PolicyReports    map[string]*odkn.VerificationReport
	DegradedLayers   map[string]map[string]string
	BundleFindings   []odkn.Finding
	SnapshotValidEnd time.Time
	StrictRequired   bool
}

// VerifyBundleFS performs 100% offline verification of index.sig.json, snapshot.sig.json,
// and all concept attestations in .odkn/attestations/concepts/.
func VerifyBundleFS(bundleFS fs.FS, opts VerifyOptions) (*VerifyResult, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	reg := opts.Registry
	if reg == nil {
		reg = providers.NewCoreRegistry()
	}
	minTrust := opts.MinTrust
	if minTrust == "" {
		minTrust = "discovery"
	}
	isStrictProfile := opts.RequireSigned || minTrust == "production" || minTrust == "regulated"

	trustFS, _ := fs.Sub(bundleFS, ".odkn/trust")
	res := &VerifyResult{
		Reports: make(map[string]*odkn.VerificationReport),
	}

	// 1. Inspect root index.md & index.sig.json.
	trustPolicy := "gradual"
	if rawIdx, err := fs.ReadFile(bundleFS, "index.md"); err == nil {
		if idxDoc, err := okf.ParseDocument(rawIdx); err == nil {
			if xodkn, ok := idxDoc.Frontmatter["x-odkn"].(map[string]any); ok {
				if tp, ok := xodkn["trust_policy"].(string); ok && tp != "" {
					trustPolicy = tp
				}
			}
		}
		if rawIdxSig, err := fs.ReadFile(bundleFS, ".odkn/attestations/index.sig.json"); err == nil {
			var idxSig struct {
				Attestation odkn.AttestationEntry `json:"attestation"`
			}
			if err := json.Unmarshal(rawIdxSig, &idxSig); err != nil {
				res.BundleFindings = append(res.BundleFindings, odkn.Finding{
					Code: "ODKN-E007", Subcode: "INDEX_SIG_INVALID", Severity: odkn.SeverityError,
					Path: ".odkn/attestations/index.sig.json", Message: "malformed index.sig.json",
				})
			} else {
				stmt, attr, err := verifyEntry(idxSig.Attestation, reg, trustFS, opts.NodeConfig, now)
				if err != nil || !hasRole(attr.Roles, "bundle_maintainer") || !subjectMatches(stmt, "index.md", sha256Hex(rawIdx)) {
					res.BundleFindings = append(res.BundleFindings, odkn.Finding{
						Code: "ODKN-E007", Subcode: "INDEX_SIG_INVALID", Severity: odkn.SeverityError,
						Path: ".odkn/attestations/index.sig.json", Message: "index.sig.json verification or role check failed",
					})
				}
			}
		}
	}

	strictSigned := opts.RequireSigned || trustPolicy == "signed-required"
	res.StrictRequired = strictSigned

	// 2. Inspect snapshot.sig.json if present (anti-rollback in tarballs).
	snapshotAnchors := map[string]string{}
	if rawSnap, err := fs.ReadFile(bundleFS, ".odkn/attestations/snapshot.sig.json"); err == nil {
		var snapFile struct {
			ExpiresAt   string                `json:"expires_at"`
			Attestation odkn.AttestationEntry `json:"attestation"`
		}
		if err := json.Unmarshal(rawSnap, &snapFile); err != nil {
			res.BundleFindings = append(res.BundleFindings, odkn.Finding{
				Code: "ODKN-E007", Subcode: "SIG_INVALID_CRYPTO", Severity: odkn.SeverityError,
				Path: ".odkn/attestations/snapshot.sig.json", Message: "malformed snapshot.sig.json",
			})
		} else {
			stmt, attr, err := verifyEntry(snapFile.Attestation, reg, trustFS, opts.NodeConfig, now)
			if err != nil || !hasRole(attr.Roles, "bundle_maintainer") {
				res.BundleFindings = append(res.BundleFindings, odkn.Finding{
					Code: "ODKN-E007", Subcode: "SIG_INVALID_CRYPTO", Severity: odkn.SeverityError,
					Path: ".odkn/attestations/snapshot.sig.json", Message: "snapshot.sig.json signature or bundle_maintainer role invalid",
				})
			} else {
				if expStr, ok := stmt.Predicate["expires_at"].(string); ok {
					if exp, err := time.Parse(time.RFC3339, expStr); err == nil {
						res.SnapshotValidEnd = exp.UTC()
						if !now.Before(res.SnapshotValidEnd) {
							code := "ODKN-W008"
							sev := odkn.SeverityWarning
							if strictSigned || isStrictProfile {
								code = "ODKN-E007"
								sev = odkn.SeverityError
							}
							res.BundleFindings = append(res.BundleFindings, odkn.Finding{
								Code: code, Subcode: "SNAPSHOT_EXPIRED", Severity: sev,
								Path: ".odkn/attestations/snapshot.sig.json", Message: "snapshot.sig.json expired at " + expStr,
							})
						}
					}
				}
				if cm, ok := stmt.Predicate["concepts"].(map[string]any); ok {
					for cid, v := range cm {
						if m, ok := v.(map[string]any); ok {
							if h, ok := m["file_sha256"].(string); ok {
								snapshotAnchors[cid] = h
							}
						}
					}
				}
				verifySnapshotLayerAnchors(bundleFS, stmt.Predicate, res)
			}
		}
	} else if strictSigned {
		// In strict mode, missing snapshot.sig.json in a tarball without .git/ triggers ODKN-E008.
		if _, gitErr := fs.Stat(bundleFS, ".git"); gitErr != nil {
			res.BundleFindings = append(res.BundleFindings, odkn.Finding{
				Code: "ODKN-E008", Subcode: "ATTESTATION_MISSING_STRICT", Severity: odkn.SeverityError,
				Path: ".odkn/attestations/snapshot.sig.json", Message: "missing snapshot.sig.json under strict signed policy",
			})
		}
	}

	// 3. Detect duplicate sibling envelopes under .odkn/attestations/concepts/.
	dupConcepts := detectDuplicateEnvelopes(bundleFS)

	// 4. Verify every discovered concept.
	concepts, err := okf.WalkConceptsFS(bundleFS)
	if err != nil {
		return nil, err
	}

	for _, c := range concepts {
		tier, stale := okf.DeriveTrustTier(c.Doc.Frontmatter, now)
		rep := &odkn.VerificationReport{
			ConceptID:            c.ConceptID,
			TrustTier:            tier,
			IsStale:              stale,
			CryptoTier:           "unsigned",
			CryptoVerified:       false,
			OriginVerified:       false,
			DriftStatus:          odkn.DriftUnknown,
			VerifiedAttributions: []odkn.AttributionResult{},
			Diagnostics:          []odkn.Finding{},
		}

		// Attach external drift observation if materialized in .odkn/drift/<concept_id>.json.
		if rawDrift, err := fs.ReadFile(bundleFS, path.Join(".odkn/drift", c.ConceptID+".json")); err == nil {
			var dr odkn.DriftRecord
			if json.Unmarshal(rawDrift, &dr) == nil {
				rep.DriftStatus = dr.Status
				rep.ObservedAttestation = &odkn.ObservedAttestation{
					EvidenceClass: dr.EvidenceClass,
					CheckedAt:     dr.CheckedAt,
					Distributions: dr.Distributions,
				}
			}
		}

		if dupConcepts[c.ConceptID] {
			rep.Diagnostics = append(rep.Diagnostics, odkn.Finding{
				Code: "ODKN-E007", Subcode: "SIG_DUPLICATE_ENVELOPE", Severity: odkn.SeverityError,
				ConceptID: c.ConceptID, Message: "duplicate attestation envelope detected",
			})
		}

		sigRel := path.Join(".odkn/attestations/concepts", c.ConceptID+".sig.json")
		rawSig, err := fs.ReadFile(bundleFS, sigRel)
		if err != nil {
			if strictSigned {
				rep.Diagnostics = append(rep.Diagnostics, odkn.Finding{
					Code: "ODKN-E008", Subcode: "ATTESTATION_MISSING_STRICT", Severity: odkn.SeverityError,
					ConceptID: c.ConceptID, Path: sigRel, Message: "missing concept attestation under strict policy",
				})
			}
			res.Reports[c.ConceptID] = rep
			continue
		}

		// Anti-rollback check against snapshot.sig.json if anchored.
		if expectedHash, anchored := snapshotAnchors[c.ConceptID]; anchored {
			if !strings.EqualFold(sha256Hex(rawSig), expectedHash) {
				rep.Diagnostics = append(rep.Diagnostics, odkn.Finding{
					Code: "ODKN-E007", Subcode: "SIG_ROLLBACK_DETECTED", Severity: odkn.SeverityError,
					ConceptID: c.ConceptID, Path: sigRel, Message: "concept attestation hash does not match snapshot.sig.json",
				})
			}
		}

		var sigFile odkn.ConceptAttestationFile
		if err := json.Unmarshal(rawSig, &sigFile); err != nil || len(sigFile.Attestations) == 0 {
			rep.Diagnostics = append(rep.Diagnostics, odkn.Finding{
				Code: "ODKN-E007", Subcode: "SIG_INVALID_CRYPTO", Severity: odkn.SeverityError,
				ConceptID: c.ConceptID, Path: sigRel, Message: "malformed concept .sig.json container",
			})
			res.Reports[c.ConceptID] = rep
			continue
		}

		localAssets := collectLocalAssetPaths(c.RelPath, c.Doc.Frontmatter)
		mdDigest := sha256Hex(c.Raw)
		hasTrustedHardErr := false

		for _, att := range sigFile.Attestations {
			stmt, attr, verifyErr := verifyEntry(att, reg, trustFS, opts.NodeConfig, now)
			if stmt != nil {
				// Always verify subject integrity (MD + all local assets) regardless of provider trust.
				if !subjectMatches(stmt, c.RelPath, mdDigest) {
					rep.Diagnostics = append(rep.Diagnostics, odkn.Finding{
						Code: "ODKN-E007", Subcode: "SIG_MD_MISMATCH", Severity: odkn.SeverityError,
						ConceptID: c.ConceptID, Path: c.RelPath, Message: "concept .md sha256 does not match signed subject",
					})
					hasTrustedHardErr = true
				}
				for _, assetRel := range localAssets {
					rawAsset, aErr := fs.ReadFile(bundleFS, assetRel)
					if aErr != nil {
						continue
					}
					if !subjectContainsName(stmt, assetRel) {
						rep.Diagnostics = append(rep.Diagnostics, odkn.Finding{
							Code: "ODKN-E007", Subcode: "SIG_ASSET_OMITTED", Severity: odkn.SeverityError,
							ConceptID: c.ConceptID, Path: assetRel, Message: "local path: asset omitted from signed subject[]",
						})
						hasTrustedHardErr = true
					} else if !subjectMatches(stmt, assetRel, sha256Hex(rawAsset)) {
						rep.Diagnostics = append(rep.Diagnostics, odkn.Finding{
							Code: "ODKN-E007", Subcode: "SIG_ASSET_MISMATCH", Severity: odkn.SeverityError,
							ConceptID: c.ConceptID, Path: assetRel, Message: "local asset sha256 does not match signed subject",
						})
						hasTrustedHardErr = true
					}
				}
			}

			if verifyErr != nil {
				switch {
				case errors.Is(verifyErr, providers.ErrProviderNotTrusted):
					code := "ODKN-W010"
					sev := odkn.SeverityWarning
					if isStrictProfile {
						code = "ODKN-E007"
						sev = odkn.SeverityError
					}
					rep.Diagnostics = append(rep.Diagnostics, odkn.Finding{
						Code: code, Subcode: "SIGNER_UNAUTHORIZED", Severity: sev,
						ConceptID: c.ConceptID, Path: sigRel, Message: verifyErr.Error(),
					})
				case errors.Is(verifyErr, providers.ErrStatusRevoked):
					if attr.TrustedByNode {
						rep.Diagnostics = append(rep.Diagnostics, odkn.Finding{
							Code: "ODKN-E007", Subcode: "SIG_REVOKED_OR_SUSPENDED", Severity: odkn.SeverityError,
							ConceptID: c.ConceptID, Path: sigRel, Message: verifyErr.Error(),
						})
						hasTrustedHardErr = true
					}
				case errors.Is(verifyErr, providers.ErrStatusExpired):
					if attr.TrustedByNode {
						rep.Diagnostics = append(rep.Diagnostics, odkn.Finding{
							Code: "ODKN-E007", Subcode: "SIG_EXPIRED", Severity: odkn.SeverityError,
							ConceptID: c.ConceptID, Path: sigRel, Message: verifyErr.Error(),
						})
						hasTrustedHardErr = true
					}
				default:
					rep.Diagnostics = append(rep.Diagnostics, odkn.Finding{
						Code: "ODKN-E007", Subcode: "SIG_INVALID_CRYPTO", Severity: odkn.SeverityError,
						ConceptID: c.ConceptID, Path: sigRel, Message: verifyErr.Error(),
					})
					hasTrustedHardErr = true
				}
			}
			rep.VerifiedAttributions = append(rep.VerifiedAttributions, attr)
		}

		// Derive crypto_tier strictly from valid + node-trusted attributions.
		rep.CryptoTier = deriveCryptoTier(rep.VerifiedAttributions)
		hasAnyE007 := hasTrustedHardErr
		for _, d := range rep.Diagnostics {
			if d.Code == "ODKN-E007" && d.Severity == odkn.SeverityError {
				hasAnyE007 = true
				break
			}
		}
		rep.CryptoVerified = rep.CryptoTier != "unsigned" && !hasAnyE007
		res.Reports[c.ConceptID] = rep
	}

	verifyAccessAndPolicyLayers(bundleFS, concepts, reg, trustFS, opts, strictSigned, now, res)

	return res, nil
}

func verifyEntry(
	att odkn.AttestationEntry,
	reg *providers.Registry,
	trustFS fs.FS,
	nodeCfg *odkn.NodeTrustConfig,
	now time.Time,
) (*InTotoStatement, odkn.AttributionResult, error) {
	var stmt *InTotoStatement
	switch att.MediaType {
	case providers.MediaTypeDSSE:
		_, payload, err := providers.ParseDSSE(att.Envelope)
		if err == nil {
			var s InTotoStatement
			if json.Unmarshal(payload, &s) == nil {
				stmt = &s
			}
		}
	case providers.MediaTypeSigstoreV03:
		var bundle providers.SigstoreBundleV03
		if json.Unmarshal(att.Bundle, &bundle) == nil {
			if payload, err := base64.StdEncoding.DecodeString(bundle.DSSEEnvelope.Payload); err == nil {
				var s InTotoStatement
				if json.Unmarshal(payload, &s) == nil {
					stmt = &s
				}
			}
		}
	}

	prov, ok := reg.Get(att.ProviderID)
	if !ok {
		return stmt, odkn.AttributionResult{
			ProviderID:    att.ProviderID,
			Status:        "unknown_stale",
			TrustedByNode: false,
		}, providers.ErrProviderNotTrusted
	}
	attr, err := prov.Verify(att, trustFS, nodeCfg, now)
	return stmt, attr, err
}

func deriveCryptoTier(attrs []odkn.AttributionResult) string {
	rank := map[string]int{
		"unsigned":           0,
		"automation-signed":  1,
		"human-signed":       2,
		"institution-signed": 3,
	}
	best := "unsigned"
	for _, a := range attrs {
		if a.Status != "valid" || !a.TrustedByNode {
			continue
		}
		cand := "unsigned"
		switch a.EntityType {
		case "automation":
			cand = "automation-signed"
		case "individual":
			cand = "human-signed"
		case "institution":
			cand = "institution-signed"
		}
		if rank[cand] > rank[best] {
			best = cand
		}
	}
	return best
}

func hasRole(roles []string, want string) bool {
	for _, r := range roles {
		if r == want {
			return true
		}
	}
	return false
}

func subjectContainsName(stmt *InTotoStatement, name string) bool {
	if stmt == nil {
		return false
	}
	for _, s := range stmt.Subject {
		if s.Name == name {
			return true
		}
	}
	return false
}

func subjectMatches(stmt *InTotoStatement, name, expectedSHA256 string) bool {
	if stmt == nil {
		return false
	}
	for _, s := range stmt.Subject {
		if s.Name == name && strings.EqualFold(s.Digest["sha256"], expectedSHA256) {
			return true
		}
	}
	return false
}

func detectDuplicateEnvelopes(bundleFS fs.FS) map[string]bool {
	dups := map[string]bool{}
	seenLower := map[string]string{}
	baseDir := ".odkn/attestations/concepts"
	_ = fs.WalkDir(bundleFS, baseDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".json") {
			return nil
		}
		rel := strings.TrimPrefix(p, baseDir+"/")
		if !strings.HasSuffix(rel, ".sig.json") {
			// Sibling .json file for a concept (e.g. .dsse.json alongside .sig.json).
			cid := strings.Split(rel, ".")[0]
			dups[cid] = true
			return nil
		}
		cid := strings.TrimSuffix(rel, ".sig.json")
		low := strings.ToLower(cid)
		if prev, ok := seenLower[low]; ok {
			dups[cid] = true
			dups[prev] = true
		}
		seenLower[low] = cid
		return nil
	})
	return dups
}

func collectLocalAssetPaths(conceptRelPath string, fm map[string]any) []string {
	xodkn, ok := fm["x-odkn"].(map[string]any)
	if !ok {
		return nil
	}
	seen := map[string]struct{}{}
	var out []string
	for _, section := range []string{"metadata", "contracts", "distributions"} {
		raw := xodkn[section]
		var items []map[string]any
		switch t := raw.(type) {
		case map[string]any:
			items = []map[string]any{t}
		case []any:
			for _, it := range t {
				if m, ok := it.(map[string]any); ok {
					items = append(items, m)
				}
			}
		}
		for _, m := range items {
			pVal, _ := m["path"].(string)
			if pVal == "" {
				continue
			}
			var resolved string
			if strings.HasPrefix(pVal, "/") {
				resolved = path.Clean(strings.TrimPrefix(pVal, "/"))
			} else {
				resolved = path.Clean(path.Join(path.Dir(conceptRelPath), pVal))
			}
			if strings.HasPrefix(resolved, "../") || resolved == ".." {
				continue
			}
			if _, ok := seen[resolved]; !ok {
				seen[resolved] = struct{}{}
				out = append(out, resolved)
			}
		}
	}
	sort.Strings(out)
	return out
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
