package mcp

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/open-knowledge-format/odkn/pkg/attestation"
	"github.com/open-knowledge-format/odkn/pkg/odkn"
	"github.com/open-knowledge-format/odkn/pkg/okf"
	"github.com/open-knowledge-format/odkn/pkg/packager"
	"github.com/open-knowledge-format/odkn/pkg/providers"
)

// ServerOptions configures the offline ODKN MCP server.
type ServerOptions struct {
	BundlePath string
	MinTrust   string // discovery | production | regulated
	NodeConfig *odkn.NodeTrustConfig
	Registry   *providers.Registry
	NowFunc    func() time.Time
	ErrWriter  io.Writer
}

const uniformMCPErrorMessage = "resource unavailable or unauthorized"

type cachedConcept struct {
	Report           *odkn.VerificationReport
	Body             string
	Title            string
	EffectiveTLP     string
	Restricted       bool
	AllowExternalLLM bool
	PolicyCorrupted  bool
	RecheckAt        time.Time
	AccessDescriptor *odkn.AccessDescriptor
	AccessReport     *odkn.VerificationReport
	GovernanceHint   *odkn.GovernanceHint
	PolicyReport     *odkn.VerificationReport
	DegradedLayers   map[string]string
	RangeProbes      map[string]*odkn.RangeProbe
}

// Server implements a 100% offline, <10ms hot-path MCP server with 2-level caching and recheck_at.
type Server struct {
	opts        ServerOptions
	bundleFS    fs.FS
	isImmutable bool
	cleanup     func() error

	mu               sync.RWMutex
	epochStamp       string
	bundleTLPCeiling string
	bundleRestricted bool
	cache            map[string]*cachedConcept
	initialized      bool
}

// NewServer initializes an offline MCP Server over a directory or immutable tarball/zip bundle.
func NewServer(opts ServerOptions) (*Server, error) {
	if opts.MinTrust == "" {
		opts.MinTrust = "discovery"
	}
	if opts.Registry == nil {
		opts.Registry = providers.NewCoreRegistry()
	}
	if opts.NowFunc == nil {
		opts.NowFunc = func() time.Time { return time.Now().UTC() }
	}

	bfs, imm, cleanup, err := packager.OpenBundleFS(opts.BundlePath)
	if err != nil {
		return nil, err
	}
	s := &Server{
		opts:        opts,
		bundleFS:    bfs,
		isImmutable: imm,
		cleanup:     cleanup,
		cache:       make(map[string]*cachedConcept),
	}
	if err := s.reload(); err != nil {
		_ = cleanup()
		return nil, err
	}
	return s, nil
}

// Close releases underlying filesystem handles.
func (s *Server) Close() error {
	if s.cleanup != nil {
		return s.cleanup()
	}
	return nil
}

func (s *Server) reload() error {
	now := s.opts.NowFunc()
	res, err := attestation.VerifyBundleFS(s.bundleFS, attestation.VerifyOptions{
		Registry:   s.opts.Registry,
		NodeConfig: s.opts.NodeConfig,
		MinTrust:   s.opts.MinTrust,
		Now:        now,
	})
	if err != nil {
		return err
	}
	for _, bf := range res.BundleFindings {
		if bf.Subcode == "INDEX_SIG_INVALID" && bf.Severity == odkn.SeverityError {
			return fmt.Errorf("bundle rejected fail-closed: %s (%s)", bf.Subcode, bf.Message)
		}
	}

	var bundleCeiling string
	if rawIdx, err := fs.ReadFile(s.bundleFS, "index.md"); err == nil {
		if idxDoc, err := okf.ParseDocument(rawIdx); err == nil {
			if rawC, present := odkn.ExtractBundleTLPCeiling(idxDoc.Frontmatter); present {
				if canon, _, ok := odkn.ParseTLP(rawC); ok {
					bundleCeiling = canon
				}
			}
		}
	}
	bundleRestricted := odkn.IsRestrictedTLP(bundleCeiling)

	concepts, err := okf.WalkConceptsFS(s.bundleFS)
	if err != nil {
		return err
	}

	nextCache := make(map[string]*cachedConcept, len(concepts))
	for _, c := range concepts {
		rep := res.Reports[c.ConceptID]
		if rep == nil {
			continue
		}
		title, _ := c.Doc.Frontmatter["title"].(string)
		recheck := computeRecheckAt(c.Doc.Frontmatter, res.SnapshotValidEnd, rep.VerifiedAttributions)

		validTLPs, _ := odkn.ExtractTLPTags(c.Doc.Frontmatter)
		effectiveTLP := bundleCeiling
		highestRank := 0
		for _, t := range validTLPs {
			if r := odkn.TLPRank(t); r > highestRank {
				highestRank = r
				effectiveTLP = t
			}
		}

		entry := &cachedConcept{
			Report:         rep,
			Body:           c.Doc.Body,
			Title:          title,
			EffectiveTLP:   effectiveTLP,
			Restricted:     bundleRestricted || odkn.IsRestrictedTLP(effectiveTLP),
			RecheckAt:      recheck,
			AccessReport:   res.AccessReports[c.ConceptID],
			PolicyReport:   res.PolicyReports[c.ConceptID],
			DegradedLayers: map[string]string{},
			RangeProbes:    map[string]*odkn.RangeProbe{},
		}
		if deg, ok := res.DegradedLayers[c.ConceptID]; ok {
			for k, v := range deg {
				entry.DegradedLayers[k] = v
			}
		}
		if rawAcc, err := fs.ReadFile(s.bundleFS, path.Join(".odkn/access", c.ConceptID+".access.json")); err == nil {
			var acc odkn.AccessDescriptor
			if json.Unmarshal(rawAcc, &acc) == nil {
				entry.AccessDescriptor = &acc
			}
		}
		policyPath := path.Join(".odkn/policy", c.ConceptID+".policy.json")
		if _, statErr := fs.Stat(s.bundleFS, policyPath); statErr == nil {
			rawPol, readErr := fs.ReadFile(s.bundleFS, policyPath)
			if readErr != nil {
				entry.PolicyCorrupted = true
			} else {
				var pol odkn.GovernanceHint
				if json.Unmarshal(rawPol, &pol) != nil {
					entry.PolicyCorrupted = true
				} else {
					entry.GovernanceHint = &pol
				}
			}
		}
		if entry.GovernanceHint != nil && entry.DegradedLayers["policy"] == "" && !entry.PolicyCorrupted {
			entry.AllowExternalLLM = entry.GovernanceHint.ClientGuardrails.AllowExternalLLMContext
		} else {
			entry.AllowExternalLLM = odkn.TLPRank(entry.EffectiveTLP) < odkn.TLPRank(odkn.TLPGreen)
		}
		if rep.ObservedAttestation != nil {
			for _, d := range rep.ObservedAttestation.Distributions {
				if d.TargetRef != "" && d.RangeProbe != nil {
					entry.RangeProbes[d.TargetRef] = d.RangeProbe
				}
			}
		}
		nextCache[c.ConceptID] = entry
	}

	s.mu.Lock()
	s.cache = nextCache
	s.bundleTLPCeiling = bundleCeiling
	s.bundleRestricted = bundleRestricted
	s.epochStamp = s.computeDirEpoch()
	s.initialized = true
	s.mu.Unlock()
	return nil
}

// computeRecheckAt computes min(concept.stale_after, snapshot.expires_at, min(att.ValidUntil)).
func computeRecheckAt(fm map[string]any, snapExp time.Time, attrs []odkn.AttributionResult) time.Time {
	best := time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
	if staleAt, ok := okf.ParseTimestamp(fm["stale_after"]); ok && staleAt.Before(best) {
		best = staleAt
	}
	if !snapExp.IsZero() && snapExp.Before(best) {
		best = snapExp
	}
	for _, a := range attrs {
		if !a.ValidUntil.IsZero() && a.ValidUntil.Before(best) {
			best = a.ValidUntil
		}
	}
	return best
}

// computeDirEpoch builds a fast stat(mtime, size) guard for Level-2 mutable local directories.
func (s *Server) computeDirEpoch() string {
	if s.isImmutable {
		return "immutable"
	}
	var b strings.Builder
	_ = filepath.WalkDir(s.opts.BundlePath, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if strings.Contains(p, "/.git/") {
			return nil
		}
		if info, err := d.Info(); err == nil {
			fmt.Fprintf(&b, "%s:%d:%d;", p, info.Size(), info.ModTime().UnixNano())
		}
		return nil
	})
	return b.String()
}

func (s *Server) ensureFresh(conceptID string) error {
	now := s.opts.NowFunc()
	s.mu.RLock()
	entry := s.cache[conceptID]
	epoch := s.epochStamp
	s.mu.RUnlock()

	if !s.isImmutable && s.computeDirEpoch() != epoch {
		return s.reload()
	}
	if entry != nil && !now.Before(entry.RecheckAt) {
		return s.reload()
	}
	return nil
}

// canServeConcept is the unified fail-closed gate shared by ListConcepts, GetConcept, and get_trust_report.
// It never trusts the contents of a degraded or corrupted .policy.json to classify a concept as unrestricted.
func (s *Server) canServeConcept(entry *cachedConcept) (bool, string) {
	if entry == nil || entry.Report == nil {
		return false, "concept unavailable"
	}
	if !passesMinTrust(entry.Report, s.opts.MinTrust) {
		return false, fmt.Sprintf("concept %q does not satisfy --min-trust %s", entry.Report.ConceptID, s.opts.MinTrust)
	}
	policyDegraded := entry.DegradedLayers["policy"] == "ODKN-E007" || entry.PolicyCorrupted
	if policyDegraded && (s.opts.MinTrust != "discovery" || entry.Restricted) {
		return false, fmt.Sprintf("concept %q blocked fail-closed: policy layer degraded or unreadable", entry.Report.ConceptID)
	}
	return true, ""
}

func (s *Server) isUniformErrorMode() bool {
	s.mu.RLock()
	restricted := s.bundleRestricted
	s.mu.RUnlock()
	return (s.opts.MinTrust != "" && s.opts.MinTrust != "discovery") || restricted
}

func (s *Server) formatToolError(toolName, conceptID string, err error) string {
	if s.opts.ErrWriter != nil && err != nil {
		fmt.Fprintf(s.opts.ErrWriter, "odkn-mcp %s(%q): %v\n", toolName, conceptID, err)
	}
	if s.isUniformErrorMode() {
		return uniformMCPErrorMessage
	}
	if err == nil {
		return uniformMCPErrorMessage
	}
	return err.Error()
}

// GetConcept returns the trust report and content for a concept, applying --min-trust and fail-closed enforcement.
func (s *Server) GetConcept(conceptID string) (*odkn.VerificationReport, string, error) {
	if err := s.ensureFresh(conceptID); err != nil {
		return nil, "", err
	}
	s.mu.RLock()
	entry, ok := s.cache[conceptID]
	s.mu.RUnlock()
	if !ok {
		return nil, "", fmt.Errorf("concept %q not found", conceptID)
	}
	if ok, reason := s.canServeConcept(entry); !ok {
		return entry.Report, "", fmt.Errorf("%s", reason)
	}
	return entry.Report, entry.Body, nil
}

// GetConceptDegradedLayers returns the graceful layer degradation map for a concept.
func (s *Server) GetConceptDegradedLayers(conceptID string) map[string]string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := map[string]string{}
	if entry, ok := s.cache[conceptID]; ok {
		for k, v := range entry.DegradedLayers {
			out[k] = v
		}
	}
	return out
}

// AccessDescriptorResponse is returned by the get_access_descriptor MCP tool.
type AccessDescriptorResponse struct {
	Descriptor    *odkn.AccessDescriptor      `json:"descriptor"`
	ConceptReport *odkn.VerificationReport    `json:"concept_report"`
	AccessReport  *odkn.VerificationReport    `json:"access_report"`
	RangeProbes   map[string]*odkn.RangeProbe `json:"range_probes"`
}

// GovernanceHintResponse is returned by the get_governance_hint MCP tool.
type GovernanceHintResponse struct {
	Hint          *odkn.GovernanceHint     `json:"hint"`
	ConceptReport *odkn.VerificationReport `json:"concept_report"`
	PolicyReport  *odkn.VerificationReport `json:"policy_report"`
}

// GetAccessDescriptor returns the verified Layer 2 descriptor subject to passesMinTrust and graceful degradation.
func (s *Server) GetAccessDescriptor(conceptID string) (*AccessDescriptorResponse, error) {
	if err := s.ensureFresh(conceptID); err != nil {
		return nil, err
	}
	s.mu.RLock()
	entry, ok := s.cache[conceptID]
	s.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("concept %q not found", conceptID)
	}
	if !passesMinTrust(entry.Report, s.opts.MinTrust) {
		return nil, fmt.Errorf("concept %q does not satisfy --min-trust %s", conceptID, s.opts.MinTrust)
	}
	if entry.AccessDescriptor == nil {
		return nil, fmt.Errorf("concept %q has no access descriptor", conceptID)
	}
	if code, degraded := entry.DegradedLayers["policy"]; degraded {
		return nil, fmt.Errorf("concept %q policy layer degraded (%s): active consumption blocked fail-closed", conceptID, code)
	}
	if code, degraded := entry.DegradedLayers["access"]; degraded {
		return nil, fmt.Errorf("concept %q access layer degraded (%s)", conceptID, code)
	}
	hasCLISandbox := false
	for _, r := range entry.AccessDescriptor.Resources {
		if r.AccessKind == "cli-sandbox" {
			hasCLISandbox = true
			break
		}
	}
	if !passesDescriptorMinTrust(entry.AccessReport, s.opts.MinTrust, hasCLISandbox) {
		return nil, fmt.Errorf("access descriptor for %q does not satisfy --min-trust %s", conceptID, s.opts.MinTrust)
	}
	return &AccessDescriptorResponse{
		Descriptor:    entry.AccessDescriptor,
		ConceptReport: entry.Report,
		AccessReport:  entry.AccessReport,
		RangeProbes:   entry.RangeProbes,
	}, nil
}

// GetGovernanceHint returns the verified Layer 3 governance hint subject to passesMinTrust and graceful degradation.
func (s *Server) GetGovernanceHint(conceptID string) (*GovernanceHintResponse, error) {
	if err := s.ensureFresh(conceptID); err != nil {
		return nil, err
	}
	s.mu.RLock()
	entry, ok := s.cache[conceptID]
	s.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("concept %q not found", conceptID)
	}
	if !passesMinTrust(entry.Report, s.opts.MinTrust) {
		return nil, fmt.Errorf("concept %q does not satisfy --min-trust %s", conceptID, s.opts.MinTrust)
	}
	if entry.GovernanceHint == nil {
		return nil, fmt.Errorf("concept %q has no governance hint", conceptID)
	}
	if code, degraded := entry.DegradedLayers["policy"]; degraded {
		return nil, fmt.Errorf("concept %q policy layer degraded (%s)", conceptID, code)
	}
	if !passesDescriptorMinTrust(entry.PolicyReport, s.opts.MinTrust, false) {
		return nil, fmt.Errorf("governance hint for %q does not satisfy --min-trust %s", conceptID, s.opts.MinTrust)
	}
	return &GovernanceHintResponse{
		Hint:          entry.GovernanceHint,
		ConceptReport: entry.Report,
		PolicyReport:  entry.PolicyReport,
	}, nil
}

func passesDescriptorMinTrust(rep *odkn.VerificationReport, minTrust string, requireHumanOrInst bool) bool {
	if rep != nil {
		for _, d := range rep.Diagnostics {
			if d.Code == "ODKN-E007" && d.Severity == odkn.SeverityError {
				return false
			}
		}
	}
	switch minTrust {
	case "discovery", "":
		return true
	case "production":
		if rep == nil || !rep.CryptoVerified {
			return false
		}
		if requireHumanOrInst {
			return rep.CryptoTier == "human-signed" || rep.CryptoTier == "institution-signed"
		}
		return rep.CryptoTier == "automation-signed" || rep.CryptoTier == "human-signed" || rep.CryptoTier == "institution-signed"
	case "regulated":
		if rep == nil || !rep.CryptoVerified {
			return false
		}
		return rep.CryptoTier == "human-signed" || rep.CryptoTier == "institution-signed"
	default:
		return false
	}
}

// ListConcepts returns all concept IDs satisfying --min-trust and fail-closed policy checks.
func (s *Server) ListConcepts() []string {
	if !s.isImmutable {
		_ = s.ensureFresh("")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var ids []string
	for id, entry := range s.cache {
		if ok, _ := s.canServeConcept(entry); ok {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

func passesMinTrust(rep *odkn.VerificationReport, minTrust string) bool {
	for _, d := range rep.Diagnostics {
		if d.Code == "ODKN-E007" && d.Severity == odkn.SeverityError {
			return false
		}
	}
	switch minTrust {
	case "discovery", "":
		return true
	case "production":
		return rep.CryptoVerified && (rep.CryptoTier == "human-signed" || rep.CryptoTier == "institution-signed")
	case "regulated":
		return rep.TrustTier == "human-reviewed" && !rep.IsStale && rep.CryptoVerified && rep.CryptoTier == "institution-signed"
	default:
		return false
	}
}

// ServeStdio serves JSON-RPC 2.0 MCP requests over r/w (initialize, tools/list, tools/call).
func (s *Server) ServeStdio(r io.Reader, w io.Writer) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64<<10), 4<<20)
	enc := json.NewEncoder(w)

	for scanner.Scan() {
		var req struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      any             `json:"id"`
			Method  string          `json:"method"`
			Params  json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &req); err != nil {
			continue
		}
		resp := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		switch req.Method {
		case "initialize":
			s.mu.RLock()
			ceiling := s.bundleTLPCeiling
			restricted := s.bundleRestricted
			s.mu.RUnlock()
			resp["result"] = map[string]any{
				"protocolVersion": "2024-11-05",
				"serverInfo":      map[string]any{"name": "odkn-mcp", "version": "0.3.0"},
				"capabilities": map[string]any{
					"tools": map[string]any{},
					"experimental": map[string]any{
						"odkn": map[string]any{
							"bundle_tlp_ceiling": ceiling,
							"restricted":         restricted,
						},
					},
				},
			}
		case "tools/list":
			resp["result"] = map[string]any{
				"tools": []map[string]any{
					{"name": "list_concepts", "description": "List concepts passing --min-trust"},
					{"name": "get_concept", "description": "Get concept content, trust report, and degraded_layers"},
					{"name": "get_trust_report", "description": "Get offline cryptographic trust report"},
					{"name": "get_access_descriptor", "description": "Get verified Layer 2 access descriptor and range_probes"},
					{"name": "get_governance_hint", "description": "Get verified Layer 3 governance hint (non-authoritative)"},
				},
			}
		case "tools/call":
			var call struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			}
			_ = json.Unmarshal(req.Params, &call)
			switch call.Name {
			case "list_concepts":
				resp["result"] = map[string]any{"concepts": s.ListConcepts()}
			case "get_concept", "get_trust_report":
				cid, _ := call.Arguments["concept_id"].(string)
				rep, body, err := s.GetConcept(cid)
				if err != nil {
					resp["error"] = map[string]any{"code": -32000, "message": s.formatToolError(call.Name, cid, err)}
				} else if call.Name == "get_trust_report" {
					resp["result"] = rep
				} else {
					s.mu.RLock()
					entry := s.cache[cid]
					var tlp string
					var restricted, allowLLM bool
					if entry != nil {
						tlp = entry.EffectiveTLP
						restricted = entry.Restricted
						allowLLM = entry.AllowExternalLLM
					}
					s.mu.RUnlock()
					resp["result"] = map[string]any{
						"report":                     rep,
						"body":                       body,
						"degraded_layers":            s.GetConceptDegradedLayers(cid),
						"tlp":                        tlp,
						"restricted":                 restricted,
						"allow_external_llm_context": allowLLM,
					}
				}
			case "get_access_descriptor":
				cid, _ := call.Arguments["concept_id"].(string)
				out, err := s.GetAccessDescriptor(cid)
				if err != nil {
					resp["error"] = map[string]any{"code": -32000, "message": s.formatToolError(call.Name, cid, err)}
				} else {
					resp["result"] = out
				}
			case "get_governance_hint":
				cid, _ := call.Arguments["concept_id"].(string)
				out, err := s.GetGovernanceHint(cid)
				if err != nil {
					resp["error"] = map[string]any{"code": -32000, "message": s.formatToolError(call.Name, cid, err)}
				} else {
					resp["result"] = out
				}
			default:
				resp["error"] = map[string]any{"code": -32601, "message": "unknown tool"}
			}
		default:
			resp["error"] = map[string]any{"code": -32601, "message": "method not found"}
		}
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return scanner.Err()
}
