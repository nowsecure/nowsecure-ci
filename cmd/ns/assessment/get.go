package assessment

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/rs/zerolog"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/nowsecure/nowsecure-ci/internal"
	"github.com/nowsecure/nowsecure-ci/internal/output"
	"github.com/nowsecure/nowsecure-ci/internal/results"
	"github.com/nowsecure/nowsecure-ci/internal/severity"
)

func getAssessmentCommand(v *viper.Viper, config *internal.BaseConfig) *cobra.Command {
	getCmd := &cobra.Command{
		Use:   "assessment [ref]",
		Short: "Show an assessment, optionally waiting for it to finish and gating on the results",
		Long: `Show an assessment's current state.

With --poll-for-minutes, wait for the assessment to finish. The score and severity gates and
the artifacts (--save-findings, --save-report, --sarif-file) behave as they do for 'ns run'
and only work when the assessment has completed. If findings.json can't be written, the
command exits 1, as 'ns run package' does.

Without gates or artifacts, an assessment that is still running is printed and the command
exits 0, logging "Assessment not yet complete".

These options share their config file keys and NS_ environment variables with 'ns run'
(e.g. poll_for_minutes / NS_POLL_FOR_MINUTES, minimum_score / NS_MINIMUM_SCORE), so a value
set for 'ns run' also applies here. Flags override them.`,
		Example: `# Start an assessment in one job...
ns run file app.apk --poll-for-minutes 0 -o run.json

# ...and gate on it in a later job
ns get assessment --from run.json --poll-for-minutes 60 --minimum-score 70

# Without --from
ns get assessment YOUR_ASSESSMENT_REF --task 123456 --platform android --package com.example.app`,
		Args: cobra.MaximumNArgs(1),
		PreRunE: func(cmd *cobra.Command, args []string) error {
			// Bound here rather than when the command is built: `ns run` binds the same keys to
			// its own flags, and viper keeps only the last binding.
			return bindFlags(v, cmd, internal.GitHubSnapshotFlags, map[string]string{
				"save_sbom":            "save-sbom",
				"github_snapshot_file": "github-snapshot-file",
				"poll_for_minutes":     "poll-for-minutes",
				"minimum_score":        "minimum-score",
				"artifacts_dir":        "artifacts-dir",
				"save_findings":        "save-findings",
				"save_report":          "save-report",
				"sarif_file":           "sarif-file",
				"sarif_min_severity":   "sarif-min-severity",
				"fail_on_severity":     "fail-on-severity",
			})
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			t, err := resolveTarget(cmd.Flags(), args, needStatus)
			if err != nil {
				return err
			}
			config, err := internal.NewAssessmentConfig(v)
			if err != nil {
				return err
			}
			ctx := internal.LoggerWithLevel(config.LogLevel).WithContext(cmd.Context())
			return Get(ctx, t, config)
		},
	}

	addTargetFlags(getCmd, needStatus)
	getCmd.Flags().Int("poll-for-minutes", 0, "wait up to this long for the assessment to finish; 0 reads its current state")
	getCmd.Flags().Int("minimum-score", 0, "score threshold below which we exit code 1")
	getCmd.Flags().String("artifacts-dir", ".", "directory in which to put artifacts")
	getCmd.Flags().Bool("save-findings", false, fmt.Sprintf("write affected findings to %s", filepath.Join("<artifacts-dir>", "findings.json")))
	getCmd.Flags().Bool("save-report", false, fmt.Sprintf("download the assessment report PDF and write to %s", filepath.Join("<artifacts-dir>", "report.pdf")))
	getCmd.Flags().String("sarif-file", "", "write affected findings as SARIF 2.1.0 to this path (e.g. for GitHub code scanning)")
	getCmd.Flags().String("sarif-min-severity", "", fmt.Sprintf("only include findings at or above this severity in the --sarif-file output; one of: %s", strings.Join(severity.Names(), ", ")))
	getCmd.Flags().String("fail-on-severity", "", "exit code 1 if any affected finding is at or above this severity")
	getCmd.Flags().Bool("save-sbom", false, fmt.Sprintf("download the assessment's CycloneDX SBOM and write to %s", filepath.Join("<artifacts-dir>", "sbom.cdx.json")))
	getCmd.Flags().String("github-snapshot-file", "", "write the SBOM as a GitHub dependency snapshot to this path, for the dependency submission API")
	internal.AddGitHubSnapshotFlags(getCmd.Flags())

	return getCmd
}

func Get(ctx context.Context, t target, config *internal.AssessmentConfig) error {
	client := config.PlatformClient

	w, err := output.New(config.Output, config.OutputFormat)
	if err != nil {
		return err
	}
	defer w.Close()

	resp, err := getStatus(ctx, client, config.Group, t)
	if err != nil {
		return err
	}

	findings := results.NewFindings(client, t.Task)

	// A complete assessment still polls when SARIF or the gate need findings, to wait for them.
	if config.PollForMinutes > 0 && (!results.IsComplete(resp) || config.NeedsFindings()) {
		ticker := time.NewTicker(config.PollingInterval)
		pollCtx, cancel := context.WithTimeout(ctx, time.Duration(config.PollForMinutes)*config.PollingInterval)
		defer cancel()
		resp, err = results.Poll(pollCtx, client, ticker, config.Group, t.Package, t.Platform, t.Task, config.AwaitFindings(findings))
		if err != nil {
			return err
		}
	}

	if !results.IsComplete(resp) {
		if !wantsResults(config.Options) {
			zerolog.Ctx(ctx).Info().Msg("Assessment not yet complete")
			return w.Write(resp.JSON2XX)
		}
		return errors.Join(w.Write(resp.JSON2XX), fmt.Errorf("%w; use --poll-for-minutes to wait for it", notCompleteErr(resp)))
	}

	var findingsErr error
	if config.FindingsArtifactPath != "" {
		if findingsErr = results.WriteFindings(ctx, findings, config.FindingsArtifactPath); findingsErr != nil {
			findingsErr = fmt.Errorf("failed to write findings artifact: %w", findingsErr)
		}
	}

	resultsErr := results.Process(ctx, client, config.Options, resp, findings)

	return results.WriteResult(ctx, w, config.Options, resp, errors.Join(findingsErr, resultsErr))
}

// wantsResults reports whether any gate or artifact was asked for, all of which need a
// complete assessment.
func wantsResults(o results.Options) bool {
	return o.MinimumScore > 0 || o.FindingsArtifactPath != "" || o.SaveReport || o.SarifPath != "" || o.FailOnSeverity != nil ||
		o.SaveSBOM || o.GitHubSnapshotPath != ""
}

func bindFlags(v *viper.Viper, cmd *cobra.Command, keySets ...map[string]string) error {
	var errs []error
	for _, keys := range keySets {
		for key, flag := range keys {
			errs = append(errs, v.BindPFlag(key, cmd.Flags().Lookup(flag)))
		}
	}
	return errors.Join(errs...)
}
