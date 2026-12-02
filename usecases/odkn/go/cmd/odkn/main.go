package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/open-knowledge-format/odkn/pkg/attestation"
	"github.com/open-knowledge-format/odkn/pkg/drift"
	"github.com/open-knowledge-format/odkn/pkg/mcp"
	"github.com/open-knowledge-format/odkn/pkg/odkn"
	"github.com/open-knowledge-format/odkn/pkg/packager"
	"github.com/open-knowledge-format/odkn/pkg/providers"
	"github.com/open-knowledge-format/odkn/pkg/validator"
)

func main() {
	os.Exit(run())
}

func run() int {
	root := &cobra.Command{
		Use:           "odkn",
		Short:         "Open Data Knowledge Network (ODKN v0.3) CLI",
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	root.AddCommand(
		newValidateCmd(),
		newCheckDriftCmd(),
		newTrustCmd(),
		newPackCmd(),
		newMCPCmd(),
	)

	if err := root.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	return 0
}

func newValidateCmd() *cobra.Command {
	var (
		schemaPath    string
		verifyCrypto  bool
		requireSigned bool
		minTrust      string
		nodeConfig    string
		asJSON        bool
	)
	cmd := &cobra.Command{
		Use:   "validate <bundle-path>",
		Short: "Validate an OKF/ODKN bundle (directory or .tar.gz/.zip) offline",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			bfs, _, cleanup, err := packager.OpenBundleFS(args[0])
			if err != nil {
				return err
			}
			defer cleanup()

			findings, err := validator.ValidateBundleFS(bfs, validator.Options{
				SchemaPath:    schemaPath,
				VerifyCrypto:  verifyCrypto,
				RequireSigned: requireSigned,
				MinTrust:      minTrust,
			})
			if err != nil {
				return err
			}

			if verifyCrypto || requireSigned {
				cfg, err := providers.LoadNodeTrustConfig(nodeConfig)
				if err != nil {
					return err
				}
				vres, err := attestation.VerifyBundleFS(bfs, attestation.VerifyOptions{
					NodeConfig:    cfg,
					RequireSigned: requireSigned,
					MinTrust:      minTrust,
				})
				if err != nil {
					return err
				}
				findings = append(findings, vres.BundleFindings...)
				for _, rep := range vres.Reports {
					findings = append(findings, rep.Diagnostics...)
				}
			}

			if asJSON {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				_ = enc.Encode(findings)
			} else {
				for _, f := range findings {
					fmt.Printf("[%s] %s (%s): %s\n", f.Severity, f.Code, f.Path, f.Message)
				}
			}
			for _, f := range findings {
				if f.Severity == odkn.SeverityError {
					os.Exit(1)
				}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&schemaPath, "schema", "", "Path to odkn-frontmatter.schema.json")
	cmd.Flags().BoolVar(&verifyCrypto, "verify", false, "Verify cryptographic attestations offline")
	cmd.Flags().BoolVar(&requireSigned, "require-signed", false, "Fail if any concept lacks a valid attestation")
	cmd.Flags().StringVar(&minTrust, "min-trust", "discovery", "Minimum trust profile (discovery|production|regulated)")
	cmd.Flags().StringVar(&nodeConfig, "trust-config", "", "Path to node trust_providers.yaml")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output findings as JSON")
	return cmd
}

func newCheckDriftCmd() *cobra.Command {
	var (
		outputDir   string
		writeBranch string
	)
	cmd := &cobra.Command{
		Use:   "check-drift <bundle-path>",
		Short: "Probe remote HTTPS distributions and write drift state to refs/heads/odkn-drift",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			hb, _, err := drift.RunDriftCheck(context.Background(), args[0], drift.Options{
				OutputDir:   outputDir,
				WriteBranch: writeBranch,
			})
			if err != nil {
				return err
			}
			out, _ := drift.MarshalDeterministicJSON(hb)
			fmt.Print(string(out))
			return nil
		},
	}
	cmd.Flags().StringVar(&outputDir, "output-dir", "", "Materialize drift JSON files into a directory")
	cmd.Flags().StringVar(&writeBranch, "write-branch", "", "Git ref to commit drift state (e.g. refs/heads/odkn-drift)")
	return cmd
}

func newTrustCmd() *cobra.Command {
	trust := &cobra.Command{
		Use:   "trust",
		Short: "Manage node-local and bundle trust providers",
	}

	var (
		registryURL string
		rootFile    string
		rootSHA256  string
		localOnly   bool
	)
	initCmd := &cobra.Command{
		Use:   "init [bundle-path]",
		Short: "Initialize .odkn/trust/ using TUF M-of-N root or --local-only",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			base := "."
			if len(args) == 1 {
				base = args[0]
			}
			return providers.InitTrustRegistry(context.Background(), filepath.Join(base, ".odkn", "trust"), providers.InitOptions{
				RegistryURL: registryURL,
				RootFile:    rootFile,
				RootSHA256:  rootSHA256,
				LocalOnly:   localOnly,
			})
		},
	}
	initCmd.Flags().StringVar(&registryURL, "registry-url", "", "Custom remote provider registry URL")
	initCmd.Flags().StringVar(&rootFile, "root-file", "", "Bootstrap TUF root.json path for custom registry")
	initCmd.Flags().StringVar(&rootSHA256, "root-sha256", "", "Expected SHA-256 hex digest of bootstrap root/manifest")
	initCmd.Flags().BoolVar(&localOnly, "local-only", false, "Air-gapped initialization using only localpubkey")

	trust.AddCommand(initCmd)
	return trust
}

func newPackCmd() *cobra.Command {
	var (
		outPath  string
		driftDir string
	)
	cmd := &cobra.Command{
		Use:   "pack <bundle-path>",
		Short: "Package bundle into a portable .tar.gz preserving .odkn/ and excluding .git/",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if outPath == "" {
				return fmt.Errorf("--output (-o) is required")
			}
			return packager.PackBundleTarGz(args[0], outPath, packager.PackOptions{
				DriftDir: driftDir,
			})
		},
	}
	cmd.Flags().StringVarP(&outPath, "output", "o", "", "Output .tar.gz archive path")
	cmd.Flags().StringVar(&driftDir, "drift-dir", "", "Optional drift directory to materialize into .odkn/drift/")
	return cmd
}

func newMCPCmd() *cobra.Command {
	mcpCmd := &cobra.Command{
		Use:   "mcp",
		Short: "Local offline MCP server commands",
	}
	var (
		bundlePath string
		minTrust   string
		nodeConfig string
	)
	serve := &cobra.Command{
		Use:   "serve",
		Short: "Serve ODKN bundle over MCP stdio (<10ms hot-path, 100% offline)",
		RunE: func(cmd *cobra.Command, args []string) error {
			if bundlePath == "" {
				return fmt.Errorf("--bundle is required")
			}
			cfg, err := providers.LoadNodeTrustConfig(nodeConfig)
			if err != nil {
				return err
			}
			srv, err := mcp.NewServer(mcp.ServerOptions{
				BundlePath: bundlePath,
				MinTrust:   minTrust,
				NodeConfig: cfg,
			})
			if err != nil {
				return err
			}
			defer srv.Close()
			return srv.ServeStdio(os.Stdin, os.Stdout)
		},
	}
	serve.Flags().StringVar(&bundlePath, "bundle", "", "Path to bundle directory or .tar.gz/.zip")
	serve.Flags().StringVar(&minTrust, "min-trust", "discovery", "Minimum trust profile (discovery|production|regulated)")
	serve.Flags().StringVar(&nodeConfig, "trust-config", "", "Path to node trust_providers.yaml")

	mcpCmd.AddCommand(serve)
	return mcpCmd
}
