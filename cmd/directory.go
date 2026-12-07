package cmd

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/zricethezav/gitleaks/v8/logging"
	"github.com/zricethezav/gitleaks/v8/sources"
)

func init() {
	rootCmd.AddCommand(directoryCmd)
	directoryCmd.Flags().Bool("follow-symlinks", false, "scan files that are symlinks to other files")
	directoryCmd.Flags().Bool("status-only", false, "emit only a JSON scan status; treat filesystem errors as incomplete")
}

var directoryCmd = &cobra.Command{
	Use:     "dir [flags] [path]",
	Aliases: []string{"file", "directory"},
	Short:   "scan directories or files for secrets",
	Run:     runDirectory,
}

func runDirectory(cmd *cobra.Command, args []string) {
	statusOnly, _ := cmd.Flags().GetBool("status-only")
	if statusOnly {
		// Some other modes can emit detailed logs, reports or profiles. Keep
		// their output and exit-code controls out of the status-only contract.
		for _, name := range []string{
			"verbose", "no-color", "report-path", "report-format", "report-template",
			"diagnostics", "diagnostics-dir", "exit-code", "baseline-path",
			"follow-symlinks", "max-archive-depth", "log-level",
		} {
			if cmd.Flags().Changed(name) {
				writeDirectoryStatus("incomplete", 1)
				return
			}
		}
		if len(args) != 1 || strings.TrimSpace(args[0]) == "" {
			writeDirectoryStatus("incomplete", 1)
			return
		}
		info, err := os.Lstat(args[0])
		if err != nil || (!info.IsDir() && !info.Mode().IsRegular()) {
			writeDirectoryStatus("incomplete", 1)
			return
		}
		// Suppress the banner, which is written separately from the logger.
		_ = cmd.Flags().Set("no-banner", "true")
	}
	// grab source
	source := "."
	if len(args) == 1 {
		source = args[0]
		if source == "" {
			source = "."
		}
	}

	initConfig(source)
	initDiagnostics()
	var err error

	// setup config (aka, the thing that defines rules)
	cfg := Config(cmd)

	// start timer
	start := time.Now()

	detector := Detector(cmd, cfg, source)

	// set follow symlinks flag
	if detector.FollowSymlinks, err = cmd.Flags().GetBool("follow-symlinks"); err != nil {
		logging.Fatal().Err(err).Send()
	}

	// set exit code
	exitCode, err := cmd.Flags().GetInt("exit-code")
	if err != nil {
		logging.Fatal().Err(err).Msg("could not get exit code")
	}

	findings, err := detector.DetectSource(
		cmd.Context(),
		&sources.Files{
			Config:          &cfg,
			FollowSymlinks:  detector.FollowSymlinks,
			MaxFileSize:     detector.MaxTargetMegaBytes * 1_000_000,
			Path:            source,
			Sema:            detector.Sema,
			MaxArchiveDepth: detector.MaxArchiveDepth,
			StrictFS:        statusOnly,
		},
	)

	if statusOnly {
		switch {
		case err != nil || cmd.Context().Err() != nil:
			writeDirectoryStatus("incomplete", 1)
		case len(findings) > 0:
			writeDirectoryStatus("findings", 2)
		default:
			writeDirectoryStatus("clean", 0)
		}
		return
	}

	if err != nil {
		logging.Error().Err(err).Msg("failed scan directory")
	}

	findingSummaryAndExit(detector, findings, exitCode, start, err)
}

// The status values are fixed literals, never scanner-controlled data.
func writeDirectoryStatus(status string, code int) {
	if _, err := fmt.Fprintf(os.Stdout, "{\"status\":%q}\n", status); err != nil {
		os.Exit(1)
	}
	if code != 0 {
		os.Exit(code)
	}
}
