package mcp

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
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
}

type cachedConcept struct {
	Report    *odkn.VerificationReport
	Body      string
	Title     string
	RecheckAt time.Time
}

// Server implements a 100% offline, <10ms hot-path MCP server with 2-level caching and recheck_at.
type Server struct {
	opts        ServerOptions
	bundleFS    fs.FS
	isImmutable bool
	cleanup     func() error

	mu          sync.RWMutex
	epochStamp  string
	cache       map[string]*cachedConcept
	initialized bool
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
		nextCache[c.ConceptID] = &cachedConcept{
			Report:    rep,
			Body:      c.Doc.Body,
			Title:     title,
			RecheckAt: recheck,
		}
	}

	s.mu.Lock()
	s.cache = nextCache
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

// GetConcept returns the trust report and content for a concept, applying --min-trust enforcement.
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
	if !passesMinTrust(entry.Report, s.opts.MinTrust) {
		return entry.Report, "", fmt.Errorf("concept %q does not satisfy --min-trust %s", conceptID, s.opts.MinTrust)
	}
	return entry.Report, entry.Body, nil
}

// ListConcepts returns all concept IDs satisfying --min-trust.
func (s *Server) ListConcepts() []string {
	if !s.isImmutable {
		_ = s.ensureFresh("")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	var ids []string
	for id, entry := range s.cache {
		if passesMinTrust(entry.Report, s.opts.MinTrust) {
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
			resp["result"] = map[string]any{
				"protocolVersion": "2024-11-05",
				"serverInfo":      map[string]any{"name": "odkn-mcp", "version": "0.3.0"},
				"capabilities":    map[string]any{"tools": map[string]any{}},
			}
		case "tools/list":
			resp["result"] = map[string]any{
				"tools": []map[string]any{
					{"name": "list_concepts", "description": "List concepts passing --min-trust"},
					{"name": "get_concept", "description": "Get concept content and trust report"},
					{"name": "get_trust_report", "description": "Get offline cryptographic trust report"},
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
					resp["error"] = map[string]any{"code": -32000, "message": err.Error()}
				} else if call.Name == "get_trust_report" {
					resp["result"] = rep
				} else {
					resp["result"] = map[string]any{"report": rep, "body": body}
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
