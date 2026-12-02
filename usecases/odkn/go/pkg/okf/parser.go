package okf

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

var (
	// ErrDuplicateYAMLKey is returned when a YAML mapping contains duplicate keys (OKF §4).
	ErrDuplicateYAMLKey = errors.New("duplicate YAML key")
	// ErrUnterminatedFrontmatter is returned when opening --- has no closing ---.
	ErrUnterminatedFrontmatter = errors.New("unterminated YAML frontmatter block")
	// ErrInvalidFrontmatter is returned when frontmatter is not a YAML mapping.
	ErrInvalidFrontmatter = errors.New("frontmatter must be a YAML mapping")
	// ErrInvalidConceptID is returned when a concept_id violates OKF §6.2 path safety rules.
	ErrInvalidConceptID = errors.New("invalid concept_id")
	// ErrInvalidProviderID is returned when a provider_id violates the flat ASCII grammar.
	ErrInvalidProviderID = errors.New("invalid provider_id")
)

var (
	providerIDRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
	yaml11OctalRe   = regexp.MustCompile(`^0[0-7]+$`)
	yaml11BoolWords = map[string]struct{}{
		"y": {}, "Y": {}, "yes": {}, "Yes": {}, "YES": {},
		"n": {}, "N": {}, "no": {}, "No": {}, "NO": {},
		"on": {}, "On": {}, "ON": {},
		"off": {}, "Off": {}, "OFF": {},
	}
	reservedFilenames = map[string]struct{}{
		"index.md": {},
		"log.md":   {},
	}
)

// Document represents a parsed OKF Markdown document with YAML frontmatter.
type Document struct {
	Frontmatter         map[string]any
	Body                string
	AmbiguousYAML11Keys []string
}

// ConceptEntry holds a discovered concept path and its raw bytes.
type ConceptEntry struct {
	ConceptID string
	RelPath   string
	Raw       []byte
	Doc       *Document
}

// ParseDocument parses an OKF Markdown document using go.yaml.in/yaml/v3 on yaml.Node.
// It rejects duplicate YAML keys, keeps !!timestamp scalars as strings (matching PyYAML's
// disabled timestamp resolver in validate.py/document.py), and flags unquoted YAML 1.1
// ambiguous scalars for cross-language parity checks.
func ParseDocument(raw []byte) (*Document, error) {
	// Strip UTF-8 BOM if present.
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) != "---" {
		return &Document{Frontmatter: map[string]any{}, Body: text}, nil
	}

	endIdx := -1
	for i := 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "---" {
			endIdx = i
			break
		}
	}
	if endIdx == -1 {
		return nil, ErrUnterminatedFrontmatter
	}

	fmText := strings.Join(lines[1:endIdx], "\n")
	var root yaml.Node
	if err := yaml.Unmarshal([]byte(fmText), &root); err != nil {
		return nil, fmt.Errorf("invalid YAML in frontmatter: %w", err)
	}

	var ambiguous []string
	fm := map[string]any{}
	if root.Kind != 0 && len(root.Content) > 0 {
		docNode := root.Content[0]
		if docNode.Kind == yaml.ScalarNode && docNode.Tag == "!!null" {
			fm = map[string]any{}
		} else if docNode.Kind != yaml.MappingNode {
			return nil, ErrInvalidFrontmatter
		} else {
			val, err := decodeNode(docNode, &ambiguous)
			if err != nil {
				return nil, err
			}
			m, ok := val.(map[string]any)
			if !ok {
				return nil, ErrInvalidFrontmatter
			}
			fm = m
		}
	}

	body := strings.Join(lines[endIdx+1:], "\n")
	body = strings.TrimPrefix(body, "\n")
	return &Document{
		Frontmatter:         fm,
		Body:                body,
		AmbiguousYAML11Keys: ambiguous,
	}, nil
}

func decodeNode(node *yaml.Node, ambiguous *[]string) (any, error) {
	if node == nil {
		return nil, nil
	}
	if node.Kind == yaml.AliasNode {
		return decodeNode(node.Alias, ambiguous)
	}

	switch node.Kind {
	case yaml.MappingNode:
		out := make(map[string]any, len(node.Content)/2)
		seen := make(map[string]struct{}, len(node.Content)/2)
		for i := 0; i+1 < len(node.Content); i += 2 {
			kNode := node.Content[i]
			vNode := node.Content[i+1]
			key := kNode.Value
			if _, exists := seen[key]; exists {
				return nil, fmt.Errorf("%w: %q (line %d)", ErrDuplicateYAMLKey, key, kNode.Line)
			}
			seen[key] = struct{}{}
			val, err := decodeNode(vNode, ambiguous)
			if err != nil {
				return nil, err
			}
			out[key] = val
		}
		return out, nil

	case yaml.SequenceNode:
		out := make([]any, 0, len(node.Content))
		for _, item := range node.Content {
			val, err := decodeNode(item, ambiguous)
			if err != nil {
				return nil, err
			}
			out = append(out, val)
		}
		return out, nil

	case yaml.ScalarNode:
		// Preserve !!timestamp scalars as strings (OKF parity with validate.py/document.py).
		if node.Tag == "!!timestamp" {
			return node.Value, nil
		}
		// Flag unquoted YAML 1.1 ambiguous scalars (yes/no/on/off/y/n, 0-prefixed octals).
		if node.Style == 0 && node.Tag == "!!str" {
			if _, isBoolWord := yaml11BoolWords[node.Value]; isBoolWord || yaml11OctalRe.MatchString(node.Value) {
				*ambiguous = append(*ambiguous, fmt.Sprintf("line %d: unquoted YAML 1.1 ambiguous scalar %q", node.Line, node.Value))
			}
		}
		var v any
		if err := node.Decode(&v); err != nil {
			return nil, err
		}
		// Ensure time.Time never leaks if yaml/v3 still decoded a timestamp.
		if _, isTime := v.(time.Time); isTime {
			return node.Value, nil
		}
		return v, nil

	default:
		return nil, nil
	}
}

// ValidateProviderID enforces the flat ASCII grammar for provider_id.
func ValidateProviderID(id string) error {
	if !providerIDRe.MatchString(id) {
		return fmt.Errorf("%w: %q must match ^[a-z0-9][a-z0-9._-]*$", ErrInvalidProviderID, id)
	}
	return nil
}

// ValidateConceptID enforces OKF §6.2 path safety on UTF-8 concept_id segments:
// rejects empty IDs, leading/trailing slashes, backslashes, control chars,
// "." / ".." segments, and hidden dot-prefixed segments.
func ValidateConceptID(id string) error {
	if id == "" || !utf8.ValidString(id) {
		return fmt.Errorf("%w: empty or invalid UTF-8", ErrInvalidConceptID)
	}
	if strings.HasPrefix(id, "/") || strings.HasSuffix(id, "/") || strings.Contains(id, "\\") {
		return fmt.Errorf("%w: %q contains invalid slash or backslash", ErrInvalidConceptID, id)
	}
	for _, r := range id {
		if unicode.IsControl(r) {
			return fmt.Errorf("%w: %q contains control character", ErrInvalidConceptID, id)
		}
	}
	segments := strings.Split(id, "/")
	for _, seg := range segments {
		if seg == "" || seg == "." || seg == ".." || strings.HasPrefix(seg, ".") {
			return fmt.Errorf("%w: invalid segment %q in %q", ErrInvalidConceptID, seg, id)
		}
	}
	return nil
}

// ParseTimestamp parses OKF §5 RFC 3339 timestamps (full-date or date-time).
func ParseTimestamp(raw any) (time.Time, bool) {
	s, ok := raw.(string)
	if !ok || s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// DeriveTrustTier computes OKF §5.3 trust_tier and §5.5 is_stale strictly from frontmatter.
func DeriveTrustTier(fm map[string]any, now time.Time) (string, bool) {
	isStale := false
	if staleAt, ok := ParseTimestamp(fm["stale_after"]); ok && !now.Before(staleAt) {
		isStale = true
	}

	var genAt time.Time
	hasGen := false
	if genMap, ok := fm["generated"].(map[string]any); ok {
		genAt, hasGen = ParseTimestamp(genMap["at"])
	}

	var events []map[string]any
	switch v := fm["verified"].(type) {
	case []any:
		for _, item := range v {
			if m, ok := item.(map[string]any); ok {
				events = append(events, m)
			}
		}
	case map[string]any:
		events = append(events, v)
	}

	tier := "unverified"
	for _, ev := range events {
		evAt, ok := ParseTimestamp(ev["at"])
		if !ok {
			continue
		}
		if hasGen && evAt.Before(genAt) {
			continue
		}
		by, _ := ev["by"].(string)
		if strings.HasPrefix(by, "human:") {
			return "human-reviewed", isStale
		}
		tier = "machine-confirmed"
	}
	return tier, isStale
}

// WalkConceptsFS walks an fs.FS (e.g. os.OpenRoot.FS() or a tarball fs.FS), skipping hidden
// dot-prefixed paths (OKF §3.2) and reserved files (index.md, log.md), and rejects
// case-insensitive concept_id collisions.
func WalkConceptsFS(bundleFS fs.FS) ([]ConceptEntry, error) {
	var entries []ConceptEntry
	lowerSeen := make(map[string]string)

	err := fs.WalkDir(bundleFS, ".", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == "." {
			return nil
		}
		clean := path.Clean(p)
		for _, seg := range strings.Split(clean, "/") {
			if strings.HasPrefix(seg, ".") {
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
		}
		if d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(clean, ".md") {
			return nil
		}
		base := path.Base(clean)
		if _, reserved := reservedFilenames[base]; reserved {
			return nil
		}

		conceptID := strings.TrimSuffix(clean, ".md")
		if err := ValidateConceptID(conceptID); err != nil {
			return err
		}
		lower := strings.ToLower(conceptID)
		if prev, dup := lowerSeen[lower]; dup {
			return fmt.Errorf("%w: case-insensitive collision between %q and %q", ErrInvalidConceptID, prev, conceptID)
		}
		lowerSeen[lower] = conceptID

		raw, err := fs.ReadFile(bundleFS, clean)
		if err != nil {
			return err
		}
		doc, err := ParseDocument(raw)
		if err != nil {
			return fmt.Errorf("%s: %w", clean, err)
		}
		entries = append(entries, ConceptEntry{
			ConceptID: conceptID,
			RelPath:   clean,
			Raw:       raw,
			Doc:       doc,
		})
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].ConceptID < entries[j].ConceptID
	})
	return entries, nil
}

// WalkConceptsDir confines bundle reading to bundleRoot using Go 1.24 os.OpenRoot.
func WalkConceptsDir(bundleRoot string) ([]ConceptEntry, error) {
	root, err := os.OpenRoot(bundleRoot)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return WalkConceptsFS(root.FS())
}
