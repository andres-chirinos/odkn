package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"testing"
)

func TestExecuteVerifyExitCodesAndJSON(t *testing.T) {
	sampleDir := filepath.Join("..", "..", "..", "samples", "lapaz_movilidad")

	// Missing --concept -> exit code 2.
	var buf bytes.Buffer
	code, err := executeVerify(sampleDir, "", "discovery", "", true, &buf)
	if err == nil || code != 2 {
		t.Fatalf("expected code=2 and error when --concept missing, got code=%d err=%v", code, err)
	}

	// Valid concept in discovery mode -> exit code 0 and JSON includes access_descriptor + governance_hint.
	buf.Reset()
	code, err = executeVerify(sampleDir, "datasets/rutas-puma", "discovery", "", true, &buf)
	if err != nil || code != 0 {
		t.Fatalf("expected code=0 in discovery, got code=%d err=%v", code, err)
	}
	var out verifyConceptOutput
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatalf("invalid verify JSON output: %v", err)
	}
	if out.ConceptReport == nil || out.AccessDescriptor == nil || out.GovernanceHint == nil {
		t.Fatalf("expected concept_report, access_descriptor, and governance_hint in JSON output: %+v", out)
	}

	// Unsigned concept under production -> exit code 1.
	buf.Reset()
	code, err = executeVerify(sampleDir, "datasets/rutas-puma", "production", "", true, &buf)
	if err != nil || code != 1 {
		t.Fatalf("expected code=1 under production for unsigned concept, got code=%d err=%v", code, err)
	}
}
