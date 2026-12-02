package okf

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestParseDocument_DuplicateKeysAndTimestamps(t *testing.T) {
	dup := []byte("---\ntype: Dataset\ntitle: A\ntitle: B\n---\nBody\n")
	if _, err := ParseDocument(dup); !errors.Is(err, ErrDuplicateYAMLKey) {
		t.Fatalf("expected ErrDuplicateYAMLKey, got %v", err)
	}

	nestedDup := []byte("---\ntype: Dataset\nx-odkn:\n  class: data\n  class: service\n---\nBody\n")
	if _, err := ParseDocument(nestedDup); !errors.Is(err, ErrDuplicateYAMLKey) {
		t.Fatalf("expected ErrDuplicateYAMLKey for nested key, got %v", err)
	}

	tsDoc := []byte("---\ntype: Metric\nstale_after: 2026-09-23T00:00:00Z\ncountry: NO\n---\nBody\n")
	doc, err := ParseDocument(tsDoc)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if s, ok := doc.Frontmatter["stale_after"].(string); !ok || s != "2026-09-23T00:00:00Z" {
		t.Fatalf("expected timestamp preserved as string, got %T (%v)", doc.Frontmatter["stale_after"], doc.Frontmatter["stale_after"])
	}
	if len(doc.AmbiguousYAML11Keys) != 1 {
		t.Fatalf("expected 1 YAML 1.1 ambiguous scalar warning, got %v", doc.AmbiguousYAML11Keys)
	}
}

func TestValidateIDs(t *testing.T) {
	for _, valid := range []string{"datasets/rutas-puma", "datasets/utf8-ñandú", "a/b/c"} {
		if err := ValidateConceptID(valid); err != nil {
			t.Errorf("expected valid concept_id %q, got %v", valid, err)
		}
	}
	for _, bad := range []string{"", "/abs", "a/../b", ".odkn/x", "a/.hidden", `a\b`, "a/\x00b"} {
		if err := ValidateConceptID(bad); !errors.Is(err, ErrInvalidConceptID) {
			t.Errorf("expected ErrInvalidConceptID for %q, got %v", bad, err)
		}
	}

	for _, valid := range []string{"localpubkey", "github", "firmadigital.bo", "oidcsession", "did-webvh"} {
		if err := ValidateProviderID(valid); err != nil {
			t.Errorf("expected valid provider_id %q, got %v", valid, err)
		}
	}
	for _, bad := range []string{"", "did:webvh", "a/b", "UPPER", ".hidden"} {
		if err := ValidateProviderID(bad); !errors.Is(err, ErrInvalidProviderID) {
			t.Errorf("expected ErrInvalidProviderID for %q, got %v", bad, err)
		}
	}
}

func TestDeriveTrustTierAndGoldenCorpus(t *testing.T) {
	goldenDir := filepath.Join("..", "..", "testdata", "golden", "yaml_parity")
	entries, err := WalkConceptsDir(goldenDir)
	if err != nil {
		t.Fatalf("WalkConceptsDir failed: %v", err)
	}
	if len(entries) != 1 || entries[0].ConceptID != "datasets/utf8-ñandú" {
		t.Fatalf("expected 1 concept (ignoring .odkn/), got %d: %+v", len(entries), entries)
	}

	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	tier, stale := DeriveTrustTier(entries[0].Doc.Frontmatter, now)
	if tier != "human-reviewed" || stale {
		t.Fatalf("expected human-reviewed fresh, got tier=%s stale=%v", tier, stale)
	}
	future := time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC)
	_, stale = DeriveTrustTier(entries[0].Doc.Frontmatter, future)
	if !stale {
		t.Fatalf("expected stale=true after stale_after")
	}
}
