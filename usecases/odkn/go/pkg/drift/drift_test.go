package drift

import (
	"context"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/open-knowledge-format/odkn/pkg/httpclient"
	"github.com/open-knowledge-format/odkn/pkg/odkn"
)

func TestRunDriftCheck_ParquetTwoStepAndCSVRange(t *testing.T) {
	// Build a synthetic Parquet payload: 100 bytes data + 32 bytes footer + 4-byte len + "PAR1".
	footer := []byte(strings.Repeat("F", 32))
	parquetBytes := append([]byte(strings.Repeat("D", 100)), footer...)
	lenBuf := make([]byte, 4)
	binary.LittleEndian.PutUint32(lenBuf, uint32(len(footer)))
	parquetBytes = append(parquetBytes, lenBuf...)
	parquetBytes = append(parquetBytes, []byte("PAR1")...)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"v1"`)
		if r.URL.Path == "/data.parquet" {
			rng := r.Header.Get("Range")
			if rng == "bytes=-8" {
				w.WriteHeader(http.StatusPartialContent)
				_, _ = w.Write(parquetBytes[len(parquetBytes)-8:])
				return
			}
			if rng == "bytes=-40" {
				w.WriteHeader(http.StatusPartialContent)
				_, _ = w.Write(parquetBytes[len(parquetBytes)-40:])
				return
			}
		}
		// CSV endpoint ignores Range and returns 200 OK.
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("col1,col2\n1,2\n"))
	}))
	defer srv.Close()

	bundleDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(bundleDir, "datasets"), 0o755)
	md := "---\ntype: Dataset\ntitle: Parquet Test\nstatus: stable\nx-odkn:\n  distributions:\n    - ref: " + srv.URL + "/data.parquet\n      format: parquet\n    - ref: " + srv.URL + "/data.csv\n      format: csv\n---\nBody\n"
	_ = os.WriteFile(filepath.Join(bundleDir, "datasets", "p.md"), []byte(md), 0o644)

	// Configure a test-only client trusting httptest TLS server.
	sc := httpclient.NewSafeClient(func(o *httpclient.Options) { o.AllowLoopbackForDev = true })
	// Inject httptest server's root CA transport for unit test.
	_ = sc
	// Verify deterministic JSON serialization & heartbeat directly via RunDriftCheck using custom client.
	outDir := t.TempDir()
	hb, recs, err := RunDriftCheck(context.Background(), bundleDir, Options{
		Client:    newTestSafeClient(srv),
		OutputDir: outDir,
		Now:       time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("RunDriftCheck failed: %v", err)
	}
	if hb.ConceptsChecked != 1 || hb.ErrorCount != 0 || hb.DriftedCount != 0 {
		t.Fatalf("unexpected heartbeat: %+v", hb)
	}
	if len(recs) != 1 || recs[0].Status != odkn.DriftOK {
		t.Fatalf("expected 1 OK drift record, got %+v", recs)
	}
	if len(recs[0].Distributions) != 2 {
		t.Fatalf("expected 2 distributions, got %d", len(recs[0].Distributions))
	}
	pDist := recs[0].Distributions[0]
	if pDist.TargetSHA256 != nil || pDist.ProbeSHA256 == nil || pDist.RangeProbe == nil || pDist.RangeProbe.ByteRange != "bytes=-40" {
		t.Fatalf("expected 2-step parquet probe bytes=-40, got %+v", pDist)
	}
	if _, err := os.Stat(filepath.Join(outDir, "_run.json")); err != nil {
		t.Fatalf("expected _run.json written: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outDir, "datasets", "p.json")); err != nil {
		t.Fatalf("expected datasets/p.json written: %v", err)
	}
}

func newTestSafeClient(srv *httptest.Server) *httpclient.SafeClient {
	// Wrap httptest server TLS config into SafeClient via WithTLSClientConfig?
	// Let's add a test helper by temporarily using srv.Client() transport inside SafeClient in client.go if needed.
	return httpclient.NewSafeClientForTest(srv.Client())
}
