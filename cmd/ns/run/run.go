package run

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/rs/zerolog"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/nowsecure/nowsecure-ci/internal"
	"github.com/nowsecure/nowsecure-ci/internal/platformapi"
	"github.com/nowsecure/nowsecure-ci/internal/results"
	"github.com/nowsecure/nowsecure-ci/internal/severity"
)

//revive:disable:exported
func RunCommand(ctx context.Context, v *viper.Viper, config *internal.BaseConfig) *cobra.Command {
	runCmd := &cobra.Command{
		Use:   "run",
		Short: "Run an assessment for a given application",
	}

	pwd, err := os.Getwd()
	if err != nil {
		zerolog.Ctx(ctx).Panic().Err(err).Msg("Failed to get present working directory")
	}

	var dir string
	if config.Output != "" {
		dir = "$PWD"
	} else {
		dir = pwd
	}

	runCmd.PersistentFlags().String("analysis-type", "full", "One of: full, static, sbom")
	runCmd.PersistentFlags().Int("poll-for-minutes", 60, "polling max duration")
	runCmd.PersistentFlags().Int("minimum-score", 0, "score threshold below which we exit code 1")
	runCmd.PersistentFlags().String("artifacts-dir", dir, "directory in which to put artifacts")
	runCmd.PersistentFlags().Bool("save-findings", false, fmt.Sprintf("fetch all findings associated with an assessment and write to %s", filepath.Join(dir, "findings.json")))
	runCmd.PersistentFlags().String("sarif-file", "", "write affected findings as SARIF 2.1.0 to this path (e.g. for GitHub code scanning)")
	runCmd.PersistentFlags().Bool("save-report", false, fmt.Sprintf("download the assessment report PDF and write to %s", filepath.Join(dir, "report.pdf")))
	runCmd.PersistentFlags().String("sarif-min-severity", "", fmt.Sprintf("only include findings at or above this severity in the --sarif-file output; one of: %s", strings.Join(severity.Names(), ", ")))
	runCmd.PersistentFlags().String("fail-on-severity", "", "exit code 1 if any affected finding is at or above this severity")
	runCmd.PersistentFlags().Bool("cancel-on-timeout", false, "cancel the assessment if polling times out")
	runCmd.PersistentFlags().Bool("save-sbom", false, fmt.Sprintf("download the assessment's CycloneDX SBOM and write to %s", filepath.Join(dir, "sbom.cdx.json")))
	runCmd.PersistentFlags().String("github-snapshot-file", "", "write the SBOM as a GitHub dependency snapshot to this path, for the dependency submission API")
	internal.AddGitHubSnapshotFlags(runCmd.PersistentFlags())
	bindingErrors := []error{
		v.BindPFlag("save_findings", runCmd.PersistentFlags().Lookup("save-findings")),
		v.BindPFlag("artifacts_dir", runCmd.PersistentFlags().Lookup("artifacts-dir")),
		v.BindPFlag("analysis_type", runCmd.PersistentFlags().Lookup("analysis-type")),
		v.BindPFlag("poll_for_minutes", runCmd.PersistentFlags().Lookup("poll-for-minutes")),
		v.BindPFlag("minimum_score", runCmd.PersistentFlags().Lookup("minimum-score")),
		v.BindPFlag("sarif_file", runCmd.PersistentFlags().Lookup("sarif-file")),
		v.BindPFlag("save_report", runCmd.PersistentFlags().Lookup("save-report")),
		v.BindPFlag("sarif_min_severity", runCmd.PersistentFlags().Lookup("sarif-min-severity")),
		v.BindPFlag("fail_on_severity", runCmd.PersistentFlags().Lookup("fail-on-severity")),
		v.BindPFlag("cancel_on_timeout", runCmd.PersistentFlags().Lookup("cancel-on-timeout")),
		v.BindPFlag("save_sbom", runCmd.PersistentFlags().Lookup("save-sbom")),
		v.BindPFlag("github_snapshot_file", runCmd.PersistentFlags().Lookup("github-snapshot-file")),
	}
	for key, flag := range internal.GitHubSnapshotFlags {
		bindingErrors = append(bindingErrors, v.BindPFlag(key, runCmd.PersistentFlags().Lookup(flag)))
	}
	if errs := errors.Join(bindingErrors...); errs != nil {
		zerolog.Ctx(ctx).Panic().Err(errs).Msg("Failed binding run level flags")
	}

	runCmd.AddCommand(
		FileCommand(v, config),
		IDCommand(v, config),
		PackageCommand(ctx, v, config),
	)

	return runCmd
}

// cancelAfterTimeout cancels the assessment when polling hit its deadline and
// --cancel-on-timeout is set. A failed cancel is only logged so that the timeout stays the
// reported error.
func cancelAfterTimeout(ctx context.Context, client platformapi.ClientWithResponsesInterface, config *internal.RunConfig, pollErr error, platform, packageName string, task float64) {
	if !config.CancelOnTimeout || !errors.Is(pollErr, context.DeadlineExceeded) {
		return
	}

	log := zerolog.Ctx(ctx)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), results.AfterPollTimeout)
	defer cancel()
	if err := platformapi.CancelAssessment(ctx, client, platform, packageName, task); err != nil {
		log.Error().Err(err).Msg("Failed to cancel assessment after polling timed out")
		return
	}
	log.Info().Msg("Canceled assessment after polling timed out")
}
