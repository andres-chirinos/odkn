package odkn

import "strings"

// FIRST TLP 2.0 classification levels recognized by ODKN v0.3.
const (
	TLPClear       = "TLP:CLEAR"
	TLPGreen       = "TLP:GREEN"
	TLPAmber       = "TLP:AMBER"
	TLPAmberStrict = "TLP:AMBER+STRICT"
	TLPRed         = "TLP:RED"
)

var tlpRankTable = map[string]int{
	TLPClear:       1,
	TLPGreen:       2,
	TLPAmber:       3,
	TLPAmberStrict: 4,
	TLPRed:         5,
}

// ParseTLP strictly validates a FIRST TLP 2.0 uppercase label and returns its lattice rank (1..5).
func ParseTLP(raw string) (string, int, bool) {
	rank, ok := tlpRankTable[raw]
	if !ok {
		return "", 0, false
	}
	return raw, rank, true
}

// TLPRank returns the FIRST TLP 2.0 lattice rank (1..5), or 0 if unset/invalid.
func TLPRank(level string) int {
	return tlpRankTable[level]
}

// IsRestrictedTLP reports whether level is TLP:AMBER or higher.
func IsRestrictedTLP(level string) bool {
	return TLPRank(level) >= TLPRank(TLPAmber)
}

// IsTLPPrefixed reports whether a tag starts with "tlp:" (case-insensitive).
func IsTLPPrefixed(raw string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(raw)), "tlp:")
}

// ExtractTLPTags inspects OKF frontmatter tags (scalar string or list per SPEC.md §11.2)
// and partitions TLP-prefixed entries into valid FIRST TLP 2.0 labels and invalid labels.
func ExtractTLPTags(fm map[string]any) (valid []string, invalid []string) {
	if fm == nil {
		return nil, nil
	}
	raw, exists := fm["tags"]
	if !exists || raw == nil {
		return nil, nil
	}
	var items []string
	switch v := raw.(type) {
	case string:
		if v != "" {
			items = []string{v}
		}
	case []string:
		items = v
	case []any:
		for _, elem := range v {
			if s, ok := elem.(string); ok && s != "" {
				items = append(items, s)
			}
		}
	}
	for _, tag := range items {
		if !IsTLPPrefixed(tag) {
			continue
		}
		if canon, _, ok := ParseTLP(tag); ok {
			valid = append(valid, canon)
		} else {
			invalid = append(invalid, tag)
		}
	}
	return valid, invalid
}

// ExtractBundleTLPCeiling returns x-odkn.tlp_ceiling from root index.md frontmatter when set.
func ExtractBundleTLPCeiling(idxFrontmatter map[string]any) (string, bool) {
	if idxFrontmatter == nil {
		return "", false
	}
	xodkn, ok := idxFrontmatter["x-odkn"].(map[string]any)
	if !ok || xodkn == nil {
		return "", false
	}
	raw, exists := xodkn["tlp_ceiling"]
	if !exists || raw == nil {
		return "", false
	}
	s, ok := raw.(string)
	if !ok || s == "" {
		return "", false
	}
	return s, true
}
