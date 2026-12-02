package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"
)

type PolicyRule struct {
	PathGlob  string   `json:"path_glob"`
	PubKeys   []string `json:"pubkeys"`
	Roles     []string `json:"roles"`
	Threshold int      `json:"threshold"`
}

type RevokedKey struct {
	KeyID     string `json:"key_id"`
	RevokedAt string `json:"revoked_at"`
	Reason    string `json:"reason"`
}

type PolicyLock struct {
	SchemaVersion string       `json:"schema_version"`
	RSLEntryID    string       `json:"rsl_entry_id"`
	CompiledAt    string       `json:"compiled_at"`
	ExpiresAt     string       `json:"expires_at"`
	Rules         []PolicyRule `json:"rules"`
	RevokedKeys   []RevokedKey `json:"revoked_keys,omitempty"`
}

type DSSEEnvelope struct {
	PayloadType string `json:"payloadType"`
	Payload     string `json:"payload"`
	Signatures  []struct {
		KeyID string `json:"keyid"`
		Sig   string `json:"sig"`
	} `json:"signatures"`
}

// CompilePolicyLock compiles policy rules into a signed DSSE .odkn/trust/policy.lock.dsse.json.
// Runs strictly in CI / build-time in an isolated Go submodule so the offline `odkn` binary stays lean.
func CompilePolicyLock(rslEntryID string, rules []PolicyRule, revoked []RevokedKey, keyID string, priv ed25519.PrivateKey, now time.Time, ttl time.Duration) ([]byte, error) {
	payload := PolicyLock{
		SchemaVersion: "0.3",
		RSLEntryID:    rslEntryID,
		CompiledAt:    now.UTC().Format(time.RFC3339),
		ExpiresAt:     now.UTC().Add(ttl).Format(time.RFC3339),
		Rules:         rules,
		RevokedKeys:   revoked,
	}
	pBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	const payloadType = "application/vnd.odkn.policy-lock+json"
	pae := []byte(fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(pBytes)))
	pae = append(pae, pBytes...)
	sig := ed25519.Sign(priv, pae)

	env := DSSEEnvelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(pBytes),
		Signatures: []struct {
			KeyID string `json:"keyid"`
			Sig   string `json:"sig"`
		}{{KeyID: keyID, Sig: base64.StdEncoding.EncodeToString(sig)}},
	}
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

func main() {
	rsl := flag.String("rsl", "head", "RSL entry ID")
	keyHex := flag.String("privkey-hex", "", "Ed25519 private key hex")
	outPath := flag.String("out", ".odkn/trust/policy.lock.dsse.json", "Output lockfile path")
	flag.Parse()

	if *keyHex == "" {
		fmt.Fprintln(os.Stderr, "error: --privkey-hex is required")
		os.Exit(2)
	}
	rawKey, err := hex.DecodeString(*keyHex)
	if err != nil || len(rawKey) != ed25519.PrivateKeySize {
		fmt.Fprintln(os.Stderr, "error: invalid Ed25519 private key hex")
		os.Exit(2)
	}
	out, err := CompilePolicyLock(*rsl, []PolicyRule{}, nil, "gittuf-root", ed25519.PrivateKey(rawKey), time.Now().UTC(), 7*24*time.Hour)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(*outPath, out, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}
