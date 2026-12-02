package providers

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"path"

	"github.com/open-knowledge-format/odkn/pkg/odkn"
	"github.com/open-knowledge-format/odkn/pkg/okf"
)

// LoadProviderCID loads a W3C Controlled Identifier v1.0 document from .odkn/trust/providers/<provider_id>.cid.json.
// Per ODKN v0.3 trust boundary rules, bundle CID files are untrusted hints and never grant trusted_by_node alone.
func LoadProviderCID(trustFS fs.FS, providerID string) (*odkn.ProviderCID, error) {
	if err := okf.ValidateProviderID(providerID); err != nil {
		return nil, err
	}
	rel := path.Join("providers", providerID+".cid.json")
	raw, err := fs.ReadFile(trustFS, rel)
	if err != nil {
		return nil, fmt.Errorf("read provider CID %s: %w", rel, err)
	}
	var cid odkn.ProviderCID
	if err := json.Unmarshal(raw, &cid); err != nil {
		return nil, fmt.Errorf("parse provider CID %s: %w", rel, err)
	}
	if cid.ID == "" {
		return nil, fmt.Errorf("provider CID %s missing required id", rel)
	}
	return &cid, nil
}
