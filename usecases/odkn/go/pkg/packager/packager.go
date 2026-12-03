package packager

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing/fstest"
)

var (
	ErrSymlinkRejected = errors.New("symlinks and hardlinks are prohibited in ODKN bundles")
	ErrPathTraversal   = errors.New("archive entry escapes bundle root")
)

// PackOptions configures PackBundle output.
type PackOptions struct {
	DriftDir      string // Optional directory materialized into .odkn/drift/
	SnapshotBytes []byte // Optional snapshot.sig.json bytes injected into .odkn/attestations/snapshot.sig.json
	ManifestBytes []byte // Optional .odkn/manifest.json bytes injected without mutating bundleRoot
}

// PackBundleTarGz packages bundleRoot into a portable .tar.gz preserving .odkn/, excluding .git/,
// and rejecting symlinks or hardlinks.
func PackBundleTarGz(bundleRoot, outPath string, opts PackOptions) error {
	outFile, err := os.Create(outPath)
	if err != nil {
		return err
	}
	defer outFile.Close()

	gz := gzip.NewWriter(outFile)
	defer gz.Close()
	tw := tar.NewWriter(gz)
	defer tw.Close()

	written := map[string]struct{}{}
	writeEntry := func(rel string, data []byte, mode int64) error {
		clean := path.Clean(rel)
		if clean == "." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
			return fmt.Errorf("%w: %q", ErrPathTraversal, rel)
		}
		if _, dup := written[clean]; dup {
			return nil
		}
		written[clean] = struct{}{}
		hdr := &tar.Header{
			Name: clean,
			Mode: mode,
			Size: int64(len(data)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}

	// Inject snapshot.sig.json first if supplied.
	if len(opts.SnapshotBytes) > 0 {
		if err := writeEntry(".odkn/attestations/snapshot.sig.json", opts.SnapshotBytes, 0o644); err != nil {
			return err
		}
	}

	// Inject .odkn/manifest.json if supplied.
	if len(opts.ManifestBytes) > 0 {
		if err := writeEntry(".odkn/manifest.json", opts.ManifestBytes, 0o644); err != nil {
			return err
		}
	}

	// Materialize drift dir into .odkn/drift/ if supplied.
	if opts.DriftDir != "" {
		err := filepath.WalkDir(opts.DriftDir, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.Type()&os.ModeSymlink != 0 {
				return fmt.Errorf("%w: %s", ErrSymlinkRejected, p)
			}
			if d.IsDir() {
				return nil
			}
			rel, err := filepath.Rel(opts.DriftDir, p)
			if err != nil {
				return err
			}
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			return writeEntry(path.Join(".odkn/drift", filepath.ToSlash(rel)), data, 0o644)
		})
		if err != nil {
			return err
		}
	}

	// Walk bundleRoot skipping .git/ and rejecting symlinks.
	return filepath.WalkDir(bundleRoot, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(bundleRoot, p)
		if err != nil {
			return err
		}
		slashRel := filepath.ToSlash(rel)
		if slashRel == "." {
			return nil
		}
		if slashRel == ".git" || strings.HasPrefix(slashRel, ".git/") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s", ErrSymlinkRejected, slashRel)
		}
		if d.IsDir() {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return writeEntry(slashRel, data, 0o644)
	})
}

// OpenBundleFS opens either a directory (confined via Go 1.24 os.OpenRoot) or a .tar.gz/.zip
// archive (loaded into memory while rejecting symlinks, hardlinks, and path traversal).
// Returns (fs.FS, isImmutableArchive, cleanupFunc, error).
func OpenBundleFS(bundlePath string) (fs.FS, bool, func() error, error) {
	info, err := os.Stat(bundlePath)
	if err != nil {
		return nil, false, nil, err
	}
	if info.IsDir() {
		root, err := os.OpenRoot(bundlePath)
		if err != nil {
			return nil, false, nil, err
		}
		return root.FS(), false, root.Close, nil
	}

	lower := strings.ToLower(bundlePath)
	if strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz") {
		mfs, err := openTarGzFS(bundlePath)
		return mfs, true, func() error { return nil }, err
	}
	if strings.HasSuffix(lower, ".zip") {
		mfs, err := openZipFS(bundlePath)
		return mfs, true, func() error { return nil }, err
	}
	return nil, false, nil, fmt.Errorf("unsupported bundle format: %s", bundlePath)
}

func openTarGzFS(archivePath string) (fs.FS, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	mfs := fstest.MapFS{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
			return nil, fmt.Errorf("%w: %s", ErrSymlinkRejected, hdr.Name)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		clean := path.Clean(strings.TrimPrefix(hdr.Name, "./"))
		if clean == "." || strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "../") || strings.Contains(clean, "\\") {
			return nil, fmt.Errorf("%w: %s", ErrPathTraversal, hdr.Name)
		}
		data, err := io.ReadAll(io.LimitReader(tr, 64<<20))
		if err != nil {
			return nil, err
		}
		mfs[clean] = &fstest.MapFile{Data: data, Mode: fs.FileMode(hdr.Mode)}
	}
	return mfs, nil
}

func openZipFS(archivePath string) (fs.FS, error) {
	raw, err := os.ReadFile(archivePath)
	if err != nil {
		return nil, err
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, err
	}
	mfs := fstest.MapFS{}
	for _, zf := range zr.File {
		if zf.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: %s", ErrSymlinkRejected, zf.Name)
		}
		if zf.FileInfo().IsDir() {
			continue
		}
		clean := path.Clean(strings.TrimPrefix(zf.Name, "./"))
		if clean == "." || strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "../") || strings.Contains(clean, "\\") {
			return nil, fmt.Errorf("%w: %s", ErrPathTraversal, zf.Name)
		}
		rc, err := zf.Open()
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(io.LimitReader(rc, 64<<20))
		rc.Close()
		if err != nil {
			return nil, err
		}
		mfs[clean] = &fstest.MapFile{Data: data, Mode: zf.Mode()}
	}
	return mfs, nil
}
