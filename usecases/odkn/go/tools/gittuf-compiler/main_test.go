package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"
)

func TestCompilePolicyLock(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)

	out, err := CompilePolicyLock("rsl-42", []PolicyRule{{
		PathGlob:  "datasets/**",
		PubKeys:   []string{"ed25519:deadbeef"},
		Roles:     []string{"concept_signer"},
		Threshold: 1,
	}}, nil, "root", priv, now, 7*24*time.Hour)
	if err != nil {
		t.Fatalf("CompilePolicyLock failed: %v", err)
	}
	var env DSSEEnvelope
	if err := json.Unmarshal(out, &env); err != nil || len(env.Signatures) != 1 {
		t.Fatalf("unexpected lockfile DSSE: %s", string(out))
	}
}
