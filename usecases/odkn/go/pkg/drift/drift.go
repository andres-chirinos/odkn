package drift

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/open-knowledge-format/odkn/pkg/httpclient"
	"github.com/open-knowledge-format/odkn/pkg/odkn"
	"github.com/open-knowledge-format/odkn/pkg/okf"
)

const (
	// MaxParquetFooterBytes caps the second Range read for Parquet footers (4 MiB).
	MaxParquetFooterBytes int64 = 4 << 20
	// MaxCSVHeaderBytes caps the partial Range read for CSV headers (64 KiB).
	MaxCSVHeaderBytes int64 = 64 << 10
)

// Options configures RunDriftCheck execution.
type Options struct {
	Client       *httpclient.SafeClient
	OutputDir    string // Optional local directory to materialize drift JSON files
	WriteBranch  string // e.g. "refs/heads/odkn-drift" (uses git plumbing in CI)
	Now          time.Time
	GitMainSHA   string
	SchemaBreak  func(conceptID string, body []byte) (bool, string)
}

// RunDriftCheck probes remote HTTPS distributions of all concepts in bundleRoot without
// modifying main or any .md file.
func RunDriftCheck(ctx context.Context, bundleRoot string, opts Options) (*odkn.RunHeartbeat, []odkn.DriftRecord, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	client := opts.Client
	if client == nil {
		client = httpclient.NewSafeClient()
	}

	concepts, err := okf.WalkConceptsDir(bundleRoot)
	if err != nil {
		return nil, nil, err
	}

	var records []odkn.DriftRecord
	heartbeat := &odkn.RunHeartbeat{
		RunAt:      now.UTC().Format(time.RFC3339),
		GitMainSHA: opts.GitMainSHA,
	}
	if heartbeat.GitMainSHA == "" {
		heartbeat.GitMainSHA = strings.Repeat("0", 40)
	}

	for _, c := range concepts {
		heartbeat.ConceptsChecked++
		status, _ := c.Doc.Frontmatter["status"].(string)
		if status == "deprecated" {
			records = append(records, odkn.DriftRecord{
				ConceptID:     c.ConceptID,
				CheckedAt:     now.UTC().Format(time.RFC3339),
				Status:        odkn.DriftSkippedDeprecated,
				EvidenceClass: "observed_attestation",
				Distributions: []odkn.DistributionDrift{},
			})
			continue
		}

		dists := extractDistributions(c.Doc.Frontmatter)
		if len(dists) == 0 {
			continue
		}

		rec := odkn.DriftRecord{
			ConceptID:     c.ConceptID,
			CheckedAt:     now.UTC().Format(time.RFC3339),
			Status:        odkn.DriftOK,
			EvidenceClass: "observed_attestation",
			Distributions: make([]odkn.DistributionDrift, 0, len(dists)),
		}

		for _, d := range dists {
			distDrift, body, err := probeDistribution(ctx, client, d.Ref, d.Format)
			if err != nil {
				rec.Status = odkn.DriftNetworkError
				msg := err.Error()
				rec.Summary = &msg
				heartbeat.ErrorCount++
				rec.Distributions = append(rec.Distributions, odkn.DistributionDrift{
					TargetRef: d.Ref,
				})
				continue
			}
			rec.Distributions = append(rec.Distributions, distDrift)
			if opts.SchemaBreak != nil {
				if broken, reason := opts.SchemaBreak(c.ConceptID, body); broken {
					rec.Status = odkn.DriftDrifted
					rec.Summary = &reason
				}
			}
		}

		if rec.Status == odkn.DriftDrifted {
			heartbeat.DriftedCount++
		}
		records = append(records, rec)
	}

	if opts.OutputDir != "" {
		if err := writeRecordsToDir(opts.OutputDir, heartbeat, records); err != nil {
			return nil, nil, err
		}
	}
	if opts.WriteBranch != "" {
		if err := commitToOrphanBranch(ctx, bundleRoot, opts.WriteBranch, heartbeat, records); err != nil {
			return nil, nil, err
		}
	}

	return heartbeat, records, nil
}

type distTarget struct {
	Ref    string
	Format string
}

func extractDistributions(fm map[string]any) []distTarget {
	xodkn, ok := fm["x-odkn"].(map[string]any)
	if !ok {
		return nil
	}
	var rawList []any
	switch v := xodkn["distributions"].(type) {
	case []any:
		rawList = v
	case map[string]any:
		rawList = []any{v}
	}
	var out []distTarget
	for _, item := range rawList {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		ref, _ := m["ref"].(string)
		if !strings.HasPrefix(ref, "https://") {
			continue
		}
		format, _ := m["format"].(string)
		out = append(out, distTarget{Ref: ref, Format: strings.ToLower(format)})
	}
	return out
}

func probeDistribution(ctx context.Context, client *httpclient.SafeClient, ref, format string) (odkn.DistributionDrift, []byte, error) {
	out := odkn.DistributionDrift{TargetRef: ref}

	if format == "parquet" || strings.HasSuffix(strings.ToLower(ref), ".parquet") {
		return probeParquetTwoStep(ctx, client, ref)
	}

	// CSV / generic: bounded Range read of first 64 KiB with safe 200 OK truncation.
	rangeHdr := fmt.Sprintf("bytes=0-%d", MaxCSVHeaderBytes-1)
	resp, err := client.Do(ctx, http.MethodGet, ref, map[string]string{"Range": rangeHdr}, MaxCSVHeaderBytes)
	if err != nil {
		return out, nil, err
	}
	if resp.StatusCode >= 400 {
		return out, nil, fmt.Errorf("HTTP %d for %s", resp.StatusCode, ref)
	}

	if etag := resp.Headers.Get("ETag"); etag != "" {
		out.ETag = &etag
	}
	sum := sha256.Sum256(resp.Body)
	digest := hex.EncodeToString(sum[:])

	if resp.StatusCode == http.StatusPartialContent || resp.Truncated {
		out.ProbeSHA256 = &digest
		out.RangeProbe = &odkn.RangeProbe{
			Format:    "csv",
			ByteRange: rangeHdr,
			BytesRead: int64(len(resp.Body)),
		}
	} else {
		out.TargetSHA256 = &digest
	}
	return out, resp.Body, nil
}

// probeParquetTwoStep reads the last 8 bytes (footer_len + "PAR1"), then issues an exact
// second Range request capped at MaxParquetFooterBytes (4 MiB).
func probeParquetTwoStep(ctx context.Context, client *httpclient.SafeClient, ref string) (odkn.DistributionDrift, []byte, error) {
	out := odkn.DistributionDrift{TargetRef: ref}
	tailResp, err := client.Do(ctx, http.MethodGet, ref, map[string]string{"Range": "bytes=-8"}, MaxParquetFooterBytes)
	if err != nil {
		return out, nil, err
	}
	if tailResp.StatusCode >= 400 {
		return out, nil, fmt.Errorf("HTTP %d for %s", tailResp.StatusCode, ref)
	}
	if etag := tailResp.Headers.Get("ETag"); etag != "" {
		out.ETag = &etag
	}

	// If server ignored Range and returned full small file (200 OK, not truncated).
	if tailResp.StatusCode == http.StatusOK && !tailResp.Truncated {
		sum := sha256.Sum256(tailResp.Body)
		digest := hex.EncodeToString(sum[:])
		out.TargetSHA256 = &digest
		return out, tailResp.Body, nil
	}

	// Verify 8-byte Parquet trailer: [uint32 LE footer_len][4-byte "PAR1"].
	if len(tailResp.Body) >= 8 && string(tailResp.Body[len(tailResp.Body)-4:]) == "PAR1" {
		footerLen := int64(binary.LittleEndian.Uint32(tailResp.Body[len(tailResp.Body)-8 : len(tailResp.Body)-4]))
		readLen := footerLen + 8
		if readLen > MaxParquetFooterBytes {
			readLen = MaxParquetFooterBytes
		}
		secondRange := fmt.Sprintf("bytes=-%d", readLen)
		footerResp, err := client.Do(ctx, http.MethodGet, ref, map[string]string{"Range": secondRange}, MaxParquetFooterBytes)
		if err != nil {
			return out, nil, err
		}
		if footerResp.StatusCode >= 400 {
			return out, nil, fmt.Errorf("HTTP %d for parquet footer %s", footerResp.StatusCode, ref)
		}
		sum := sha256.Sum256(footerResp.Body)
		digest := hex.EncodeToString(sum[:])
		out.ProbeSHA256 = &digest
		out.RangeProbe = &odkn.RangeProbe{
			Format:    "parquet",
			ByteRange: secondRange,
			BytesRead: int64(len(footerResp.Body)),
		}
		return out, footerResp.Body, nil
	}

	// Fallback: hash the truncated probe bytes safely.
	sum := sha256.Sum256(tailResp.Body)
	digest := hex.EncodeToString(sum[:])
	out.ProbeSHA256 = &digest
	out.RangeProbe = &odkn.RangeProbe{
		Format:    "parquet",
		ByteRange: "bytes=-8",
		BytesRead: int64(len(tailResp.Body)),
	}
	return out, tailResp.Body, nil
}

// MarshalDeterministicJSON writes sorted-key, 2-space indented JSON with SetEscapeHTML(false) and trailing \n.
func MarshalDeterministicJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeRecordsToDir(dir string, hb *odkn.RunHeartbeat, records []odkn.DriftRecord) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	hbBytes, err := MarshalDeterministicJSON(hb)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "_run.json"), hbBytes, 0o644); err != nil {
		return err
	}
	for _, rec := range records {
		recBytes, err := MarshalDeterministicJSON(rec)
		if err != nil {
			return err
		}
		target := filepath.Join(dir, filepath.FromSlash(rec.ConceptID+".json"))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(target, recBytes, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// commitToOrphanBranch writes _run.json and <concept_id>.json directly to refs/heads/odkn-drift
// using git plumbing (hash-object, update-index, write-tree, commit-tree, update-ref) without
// touching the working tree or main branch.
func commitToOrphanBranch(ctx context.Context, repoDir, refName string, hb *odkn.RunHeartbeat, records []odkn.DriftRecord) error {
	tmpIndex, err := os.CreateTemp("", "odkn-drift-index-*")
	if err != nil {
		return err
	}
	tmpIndexPath := tmpIndex.Name()
	tmpIndex.Close()
	os.Remove(tmpIndexPath)
	defer os.Remove(tmpIndexPath)

	env := append(os.Environ(), "GIT_INDEX_FILE="+tmpIndexPath)

	addBlob := func(relPath string, data []byte) error {
		cmd := exec.CommandContext(ctx, "git", "-C", repoDir, "hash-object", "-w", "--stdin")
		cmd.Stdin = bytes.NewReader(data)
		out, err := cmd.Output()
		if err != nil {
			return fmt.Errorf("git hash-object %s: %w", relPath, err)
		}
		oid := strings.TrimSpace(string(out))
		upd := exec.CommandContext(ctx, "git", "-C", repoDir, "update-index", "--add", "--cacheinfo", "100644,"+oid+","+relPath)
		upd.Env = env
		if out, err := upd.CombinedOutput(); err != nil {
			return fmt.Errorf("git update-index %s: %w (%s)", relPath, err, string(out))
		}
		return nil
	}

	hbBytes, err := MarshalDeterministicJSON(hb)
	if err != nil {
		return err
	}
	if err := addBlob("_run.json", hbBytes); err != nil {
		return err
	}

	sort.Slice(records, func(i, j int) bool { return records[i].ConceptID < records[j].ConceptID })
	for _, rec := range records {
		recBytes, err := MarshalDeterministicJSON(rec)
		if err != nil {
			return err
		}
		if err := addBlob(rec.ConceptID+".json", recBytes); err != nil {
			return err
		}
	}

	wt := exec.CommandContext(ctx, "git", "-C", repoDir, "write-tree")
	wt.Env = env
	treeOut, err := wt.Output()
	if err != nil {
		return fmt.Errorf("git write-tree: %w", err)
	}
	treeOID := strings.TrimSpace(string(treeOut))

	commitArgs := []string{"-C", repoDir, "commit-tree", treeOID, "-m", "odkn check-drift " + hb.RunAt}
	if parentOut, err := exec.CommandContext(ctx, "git", "-C", repoDir, "rev-parse", "--verify", refName).Output(); err == nil {
		parent := strings.TrimSpace(string(parentOut))
		if parent != "" {
			commitArgs = append(commitArgs, "-p", parent)
		}
	}
	ct := exec.CommandContext(ctx, "git", commitArgs...)
	commitOut, err := ct.Output()
	if err != nil {
		return fmt.Errorf("git commit-tree: %w", err)
	}
	commitOID := strings.TrimSpace(string(commitOut))

	if out, err := exec.CommandContext(ctx, "git", "-C", repoDir, "update-ref", refName, commitOID).CombinedOutput(); err != nil {
		return fmt.Errorf("git update-ref %s: %w (%s)", refName, err, string(out))
	}
	return nil
}
