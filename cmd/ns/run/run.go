package run

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	types "github.com/oapi-codegen/runtime/types"
	"github.com/rs/zerolog"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/nowsecure/nowsecure-ci/cmd/ns/version"
	"github.com/nowsecure/nowsecure-ci/internal"
	"github.com/nowsecure/nowsecure-ci/internal/output"
	"github.com/nowsecure/nowsecure-ci/internal/platformapi"
	"github.com/nowsecure/nowsecure-ci/internal/sarif"
	"github.com/nowsecure/nowsecure-ci/internal/severity"
)

// afterPollTimeout bounds the API calls made once polling has finished. They run on a fresh
// deadline because the polling deadline may already be close to expiring.
const afterPollTimeout = 5 * time.Minute

// toolVersion is reported in SARIF output; tests replace it to keep golden files stable.
var toolVersion = version.Version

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

func pollForResults(ctx context.Context, client platformapi.ClientWithResponsesInterface, ticker *time.Ticker, group types.UUID, packageName, platform string, task float64) (*platformapi.GetAppPlatformPackageAssessmentTaskResponse, error) {
	zerolog.Ctx(ctx).Debug().Msg("Polling started")

	defer ticker.Stop()

	if resp, shouldContinue, err := checkAssessment(ctx, client, group, packageName, platform, task); !shouldContinue {
		return resp, err
	}

	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
			if resp, shouldContinue, err := checkAssessment(ctx, client, group, packageName, platform, task); !shouldContinue {
				return resp, err
			}
		}
	}
}

func checkAssessment(ctx context.Context, client platformapi.ClientWithResponsesInterface, group types.UUID, packageName, platform string, task float64) (*platformapi.GetAppPlatformPackageAssessmentTaskResponse, bool, error) {
	resp, err := platformapi.GetAssessment(ctx, client, platformapi.GetAssessmentParams{
		Platform:    platform,
		PackageName: packageName,
		TaskId:      task,
		Group:       group,
	})
	if err != nil {
		if labErr, ok := err.(*platformapi.LabRouteError); ok {
			if code, err := labErr.StatusCode(); err == nil {
				// 5XX errors should retry, otherwise we can fail fast
				if code >= 500 {
					return resp, true, err
				}
			}
		}
		return resp, false, err
	}
	if resp.StatusCode() != 200 {
		return nil, true, nil
	}

	completed := platformapi.GetAppPlatformPackageAssessmentTask2XXJSONResponseBodyTaskStatus("completed")
	failed := platformapi.GetAppPlatformPackageAssessmentTask2XXJSONResponseBodyTaskStatus("failed")
	// A 2XX indicates a finalized assessment but not necessarily the findings or score being calculated
	if *resp.JSON2XX.TaskStatus == completed && resp.JSON2XX.AdjustedScore != nil {
		zerolog.Ctx(ctx).Debug().Msg("Polling complete")
		return resp, false, nil
	}

	// "nil" in case TaskErrorCode (an optional field) isn't set
	errorCode := "nil"
	if resp.JSON2XX.TaskErrorCode != nil {
		errorCode = *resp.JSON2XX.TaskErrorCode
	}

	if *resp.JSON2XX.TaskStatus == failed {
		zerolog.Ctx(ctx).Debug().Msg("Polling complete")
		return nil, false, fmt.Errorf("assessment failed with %v error code", errorCode)
	}

	return nil, true, nil
}

func isAboveMinimum(taskResponse *platformapi.GetAppPlatformPackageAssessmentTaskResponse, threshold int) bool {
	return *taskResponse.JSON2XX.AdjustedScore >= float32(threshold)
}

func writeFindings(ctx context.Context, client platformapi.ClientWithResponsesInterface, task float64, artifactPath string) error {
	findings, err := platformapi.GetFindings(ctx, client, task)
	if err != nil || findings == nil {
		return err
	}

	var filteredFindings []platformapi.GetAssessmentTaskFindings_2XX_Item
	for _, v := range *findings {
		if v.Affected {
			filteredFindings = append(filteredFindings, v)
		}
	}

	w, err := output.New(artifactPath, output.JSON)
	if err != nil {
		return err
	}
	defer w.Close()
	return w.Write(filteredFindings)
}

// cancelAfterTimeout cancels the assessment when polling hit its deadline and
// --cancel-on-timeout is set. A failed cancel is only logged so that the timeout stays the
// reported error.
func cancelAfterTimeout(ctx context.Context, client platformapi.ClientWithResponsesInterface, config *internal.RunConfig, pollErr error, platform, packageName string, task float64) {
	if !config.CancelOnTimeout || !errors.Is(pollErr, context.DeadlineExceeded) {
		return
	}

	log := zerolog.Ctx(ctx)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), afterPollTimeout)
	defer cancel()
	if err := platformapi.CancelAssessment(ctx, client, platform, packageName, task); err != nil {
		log.Error().Err(err).Msg("Failed to cancel assessment after polling timed out")
		return
	}
	log.Info().Msg("Canceled assessment after polling timed out")
}

// processResults writes the opt-in artifacts (report, SARIF) and runs the severity gate.
// Every step is attempted, and their errors are returned together.
func processResults(ctx context.Context, client platformapi.ClientWithResponsesInterface, config *internal.RunConfig, taskResponse *platformapi.GetAppPlatformPackageAssessmentTaskResponse) error {
	if !config.SaveReport && config.SarifPath == "" && config.FailOnSeverity == nil {
		return nil
	}

	assessment := taskResponse.JSON2XX
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), afterPollTimeout)
	defer cancel()

	var errs []error
	if config.SaveReport {
		errs = append(errs, writeReport(ctx, client, assessment.Ref, config.ArtifactsDir))
	}

	if config.SarifPath == "" && config.FailOnSeverity == nil {
		return errors.Join(errs...)
	}

	findings, err := platformapi.GetFindings(ctx, client, assessment.Task)
	if err != nil {
		return errors.Join(append(errs, fmt.Errorf("failed to fetch findings: %w", err))...)
	}
	// A 2XX with no findings body (empty, null or not JSON) is an error, not "no findings":
	// treating it as empty would pass the severity gate and write an empty SARIF file, which
	// closes every open code scanning alert. An assessment with no findings returns [], which
	// decodes to a non-nil empty slice; null decodes to a pointer to a nil slice.
	if findings == nil || *findings == nil {
		return errors.Join(append(errs, errors.New("failed to fetch findings: response had no findings body"))...)
	}
	items := *findings

	if config.SarifPath != "" {
		errs = append(errs, writeSarif(ctx, items, assessment.Platform, assessment.Package, config))
	}

	if config.FailOnSeverity != nil {
		errs = append(errs, checkSeverity(items, *config.FailOnSeverity))
	}

	return errors.Join(errs...)
}

func writeReport(ctx context.Context, client platformapi.ClientWithResponsesInterface, ref types.UUID, dir string) error {
	body, err := platformapi.DownloadReportPDF(ctx, client, ref)
	if err != nil {
		return fmt.Errorf("failed to download report: %w", err)
	}

	path := filepath.Join(dir, "report.pdf")
	if err := os.WriteFile(path, body, 0o644); err != nil { //nolint:gosec // reports are meant to be shared as CI artifacts
		return fmt.Errorf("failed to write report: %w", err)
	}
	zerolog.Ctx(ctx).Info().Str("ArtifactPath", path).Msg("Wrote report")
	return nil
}

func writeSarif(ctx context.Context, findings []platformapi.GetAssessmentTaskFindings_2XX_Item, platform, packageName string, config *internal.RunConfig) error {
	sarifLog := sarif.Convert(findings, sarif.Params{
		Platform:    platform,
		PackageName: packageName,
		ToolVersion: toolVersion(),
		MinSeverity: config.SarifMinSeverity,
	})

	if err := os.MkdirAll(filepath.Dir(config.SarifPath), os.ModePerm); err != nil {
		return fmt.Errorf("failed to write SARIF file: %w", err)
	}

	w, err := output.New(config.SarifPath, output.JSON)
	if err != nil {
		return fmt.Errorf("failed to write SARIF file: %w", err)
	}
	defer w.Close()
	if err := w.Write(sarifLog); err != nil {
		return fmt.Errorf("failed to write SARIF file: %w", err)
	}

	zerolog.Ctx(ctx).Info().Str("ArtifactPath", config.SarifPath).Int("Results", len(sarifLog.Runs[0].Results)).Msg("Wrote SARIF file")
	return nil
}

// checkSeverity fails when any affected finding is at or above threshold.
func checkSeverity(findings []platformapi.GetAssessmentTaskFindings_2XX_Item, threshold severity.Level) error {
	var checks []string
	for _, f := range findings {
		if f.Affected && severity.Of(f.Severity) >= threshold {
			checks = append(checks, f.CheckId)
		}
	}

	if len(checks) == 0 {
		return nil
	}
	noun := "findings"
	if len(checks) == 1 {
		noun = "finding"
	}
	return fmt.Errorf("found %d affected %s at or above %s severity: %s", len(checks), noun, threshold, strings.Join(checks, ", "))
}

// writeResult writes the completed assessment and returns the gate failures: the score gate
// first, keeping its original message, then any errors from processResults.
func writeResult(ctx context.Context, w *output.CLIWriter, config *internal.RunConfig, taskResponse *platformapi.GetAppPlatformPackageAssessmentTaskResponse, resultsErr error) error {
	log := zerolog.Ctx(ctx)

	if !isAboveMinimum(taskResponse, config.MinimumScore) {
		log.Debug().Any("Task", taskResponse).Msg("Task")
		if err := w.Write(taskResponse.JSON2XX); err != nil {
			return err
		}
		return errors.Join(fmt.Errorf("the score %.2f is less than the required minimum %d", *taskResponse.JSON2XX.AdjustedScore, config.MinimumScore), resultsErr)
	}

	if resultsErr != nil {
		if err := w.Write(taskResponse.JSON2XX); err != nil {
			return err
		}
		return resultsErr
	}

	log.Info().Msg("Succeeded")
	return w.Write(taskResponse.JSON2XX)
}
