// Package results handles a completed assessment: the score and severity gates, and the
// opt-in artifacts (findings.json, report, SARIF). `ns run` and `ns get` share it so
// both produce the same output for the same assessment.
package results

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

	"github.com/nowsecure/nowsecure-ci/cmd/ns/version"
	"github.com/nowsecure/nowsecure-ci/internal/output"
	"github.com/nowsecure/nowsecure-ci/internal/platformapi"
	"github.com/nowsecure/nowsecure-ci/internal/sarif"
	"github.com/nowsecure/nowsecure-ci/internal/severity"
	"github.com/nowsecure/nowsecure-ci/internal/snapshot"
)

// AfterPollTimeout bounds the API calls made once polling has finished. They run on a fresh
// deadline because the polling deadline may already be close to expiring.
const AfterPollTimeout = 5 * time.Minute

// ToolVersion is reported in SARIF output; tests replace it to keep golden files stable.
var ToolVersion = version.Version

// Options are the gates and artifacts to apply to a completed assessment. Empty values turn
// each one off.
type Options struct {
	MinimumScore         int
	FindingsArtifactPath string
	ArtifactsDir         string
	SarifPath            string
	SaveReport           bool
	SarifMinSeverity     severity.Level
	// FailOnSeverity is nil unless the severity gate is enabled.
	FailOnSeverity     *severity.Level
	SaveSBOM           bool
	GitHubSnapshotPath string
	GitHub             snapshot.GitHub
}

// NeedsFindings reports whether an option reads the assessment's findings. findings.json is
// left out: without SARIF or the severity gate it keeps its original behavior of writing
// nothing when findings aren't ready.
func (o Options) NeedsFindings() bool {
	return o.SarifPath != "" || o.FailOnSeverity != nil
}

// AwaitFindings returns the findings Poll should wait for: f when an option needs them,
// otherwise nil.
func (o Options) AwaitFindings(f *Findings) *Findings {
	if o.NeedsFindings() {
		return f
	}
	return nil
}

// ErrFindingsNotReady means the assessment has completed but the platform hasn't calculated its
// findings yet. The findings endpoint returns no body until it has.
var ErrFindingsNotReady = errors.New("assessment is complete but findings have not been calculated yet")

// Findings fetches an assessment's findings and keeps them once they've arrived, so
// findings.json, SARIF and the severity gate share one request. Until then each call fetches
// again, so polling can wait for them.
type Findings struct {
	client platformapi.ClientWithResponsesInterface
	task   float64
	items  []platformapi.GetAssessmentTaskFindings_2XX_Item
}

func NewFindings(client platformapi.ClientWithResponsesInterface, task float64) *Findings {
	return &Findings{client: client, task: task}
}

// Get returns ErrFindingsNotReady when the findings response has no body. An assessment with
// no findings returns [], which decodes to a non-nil empty slice; null decodes to a pointer to
// a nil slice.
func (f *Findings) Get(ctx context.Context) ([]platformapi.GetAssessmentTaskFindings_2XX_Item, error) {
	if f.items != nil {
		return f.items, nil
	}
	items, err := platformapi.GetFindings(ctx, f.client, f.task)
	if err != nil {
		return nil, err
	}
	if items == nil || *items == nil {
		return nil, ErrFindingsNotReady
	}
	f.items = *items
	return f.items, nil
}

// Poll waits for the assessment to complete. When findings is non-nil it also waits for them;
// if the deadline passes while only findings are missing, it returns the completed assessment
// and Process reports ErrFindingsNotReady.
func Poll(ctx context.Context, client platformapi.ClientWithResponsesInterface, ticker *time.Ticker, group types.UUID, packageName, platform string, task float64, findings *Findings) (*platformapi.GetAppPlatformPackageAssessmentTaskResponse, error) {
	zerolog.Ctx(ctx).Debug().Msg("Polling started")

	defer ticker.Stop()

	var completed *platformapi.GetAppPlatformPackageAssessmentTaskResponse
	check := func() (*platformapi.GetAppPlatformPackageAssessmentTaskResponse, bool, error) {
		if completed == nil {
			resp, shouldContinue, err := checkAssessment(ctx, client, group, packageName, platform, task)
			if shouldContinue || err != nil || findings == nil {
				return resp, shouldContinue, err
			}
			completed = resp
		}
		_, err := findings.Get(ctx)
		if errors.Is(err, ErrFindingsNotReady) {
			zerolog.Ctx(ctx).Debug().Msg("Assessment complete, waiting for findings")
			return nil, true, nil
		}
		if code, ok := platformapi.HTTPStatus(err); ok && code >= 500 {
			zerolog.Ctx(ctx).Debug().Err(err).Msg("Assessment complete, retrying findings")
			return nil, true, nil
		}
		// Any other findings error is reported by Process, after stdout is written.
		return completed, false, nil
	}

	if resp, shouldContinue, err := check(); !shouldContinue {
		return resp, err
	}

	for {
		select {
		case <-ctx.Done():
			if completed != nil {
				return completed, nil
			}
			return nil, ctx.Err()
		case <-ticker.C:
			if resp, shouldContinue, err := check(); !shouldContinue {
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
		// 5XX errors should retry, otherwise we can fail fast
		if code, ok := platformapi.HTTPStatus(err); ok && code >= 500 {
			return resp, true, err
		}
		return resp, false, err
	}
	if resp.StatusCode() != 200 {
		return nil, true, nil
	}

	if IsComplete(resp) {
		zerolog.Ctx(ctx).Debug().Msg("Polling complete")
		return resp, false, nil
	}

	// "nil" in case TaskErrorCode (an optional field) isn't set
	errorCode := "nil"
	if resp.JSON2XX.TaskErrorCode != nil {
		errorCode = *resp.JSON2XX.TaskErrorCode
	}

	failed := platformapi.GetAppPlatformPackageAssessmentTask2XXJSONResponseBodyTaskStatus("failed")
	if *resp.JSON2XX.TaskStatus == failed {
		zerolog.Ctx(ctx).Debug().Msg("Polling complete")
		return nil, false, fmt.Errorf("assessment failed with %v error code", errorCode)
	}

	return nil, true, nil
}

// IsComplete reports whether the assessment has finished and has a score. A 2XX indicates a
// finalized assessment but not necessarily the findings or score being calculated.
func IsComplete(resp *platformapi.GetAppPlatformPackageAssessmentTaskResponse) bool {
	completed := platformapi.GetAppPlatformPackageAssessmentTask2XXJSONResponseBodyTaskStatus("completed")
	return resp.JSON2XX != nil && resp.JSON2XX.TaskStatus != nil &&
		*resp.JSON2XX.TaskStatus == completed && resp.JSON2XX.AdjustedScore != nil
}

func isAboveMinimum(taskResponse *platformapi.GetAppPlatformPackageAssessmentTaskResponse, threshold int) bool {
	return *taskResponse.JSON2XX.AdjustedScore >= float32(threshold)
}

// WriteFindings writes nothing when findings aren't ready.
func WriteFindings(ctx context.Context, findings *Findings, artifactPath string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), AfterPollTimeout)
	defer cancel()

	items, err := findings.Get(ctx)
	if errors.Is(err, ErrFindingsNotReady) {
		return nil
	}
	if err != nil {
		return err
	}

	var filteredFindings []platformapi.GetAssessmentTaskFindings_2XX_Item
	for _, v := range items {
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

// Process writes the opt-in artifacts (report, SARIF) and runs the severity gate.
// Every step is attempted, and their errors are returned together.
func Process(ctx context.Context, client platformapi.ClientWithResponsesInterface, opts Options, taskResponse *platformapi.GetAppPlatformPackageAssessmentTaskResponse, findings *Findings) error {
	wantsSBOM := opts.SaveSBOM || opts.GitHubSnapshotPath != ""
	if !opts.SaveReport && !wantsSBOM && opts.SarifPath == "" && opts.FailOnSeverity == nil {
		return nil
	}

	assessment := taskResponse.JSON2XX
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), AfterPollTimeout)
	defer cancel()

	var errs []error
	if opts.SaveReport {
		errs = append(errs, writeReport(ctx, client, assessment.Ref, opts.ArtifactsDir))
	}

	if wantsSBOM {
		errs = append(errs, writeSBOMArtifacts(ctx, client, assessment.Ref, assessment.Platform, assessment.Package, opts))
	}

	if opts.SarifPath == "" && opts.FailOnSeverity == nil {
		return errors.Join(errs...)
	}

	// Findings that aren't ready fail SARIF and the gate rather than counting as none: an empty
	// result would pass the gate and write an empty SARIF file, which closes every open code
	// scanning alert.
	items, err := findings.Get(ctx)
	if errors.Is(err, ErrFindingsNotReady) {
		return errors.Join(append(errs, err)...)
	}
	if err != nil {
		return errors.Join(append(errs, fmt.Errorf("failed to fetch findings: %w", err))...)
	}

	if opts.SarifPath != "" {
		errs = append(errs, WriteSarif(ctx, items, assessment.Platform, assessment.Package, opts.SarifPath, opts.SarifMinSeverity))
	}

	if opts.FailOnSeverity != nil {
		errs = append(errs, checkSeverity(items, *opts.FailOnSeverity))
	}

	return errors.Join(errs...)
}

func writeSBOMArtifacts(ctx context.Context, client platformapi.ClientWithResponsesInterface, ref types.UUID, platform, packageName string, opts Options) error {
	sbom, err := platformapi.DownloadSBOM(ctx, client, ref)
	if err != nil {
		return fmt.Errorf("failed to download SBOM: %w", err)
	}

	var errs []error
	if opts.SaveSBOM {
		path := filepath.Join(opts.ArtifactsDir, "sbom.cdx.json")
		if err := os.WriteFile(path, append(sbom, '\n'), 0o644); err != nil { //nolint:gosec // SBOMs are meant to be shared as CI artifacts
			errs = append(errs, fmt.Errorf("failed to write SBOM: %w", err))
		} else {
			zerolog.Ctx(ctx).Info().Str("ArtifactPath", path).Msg("Wrote SBOM")
		}
	}

	if opts.GitHubSnapshotPath != "" {
		errs = append(errs, WriteGitHubSnapshot(ctx, sbom, platform, packageName, opts.GitHubSnapshotPath, opts.GitHub))
	}

	return errors.Join(errs...)
}

// WriteGitHubSnapshot converts a CycloneDX SBOM to a GitHub dependency snapshot and writes it to
// path. An empty path writes to stdout.
func WriteGitHubSnapshot(ctx context.Context, sbom []byte, platform, packageName, path string, gh snapshot.GitHub) error {
	snap, skipped, err := snapshot.Convert(sbom, snapshot.Params{
		GitHub:      gh,
		Platform:    platform,
		PackageName: packageName,
		ToolVersion: ToolVersion(),
		Now:         time.Now,
	})
	if err != nil {
		return fmt.Errorf("failed to write GitHub snapshot: %w", err)
	}
	if skipped > 0 {
		zerolog.Ctx(ctx).Warn().Int("Skipped", skipped).Msg("Skipped SBOM components without a package URL")
	}

	if path != "" {
		if err := os.MkdirAll(filepath.Dir(path), os.ModePerm); err != nil {
			return fmt.Errorf("failed to write GitHub snapshot: %w", err)
		}
	}

	w, err := output.New(path, output.JSON)
	if err != nil {
		return fmt.Errorf("failed to write GitHub snapshot: %w", err)
	}
	defer w.Close()
	if err := w.Write(snap); err != nil {
		return fmt.Errorf("failed to write GitHub snapshot: %w", err)
	}

	if path != "" {
		zerolog.Ctx(ctx).Info().Str("ArtifactPath", path).Int("Manifests", len(snap.Manifests)).Msg("Wrote GitHub snapshot")
	}
	return nil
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

// WriteSarif converts findings to SARIF and writes them to path. An empty path writes to
// stdout.
func WriteSarif(ctx context.Context, findings []platformapi.GetAssessmentTaskFindings_2XX_Item, platform, packageName, path string, minSeverity severity.Level) error {
	sarifLog := sarif.Convert(findings, sarif.Params{
		Platform:    platform,
		PackageName: packageName,
		ToolVersion: ToolVersion(),
		MinSeverity: minSeverity,
	})

	if path != "" {
		if err := os.MkdirAll(filepath.Dir(path), os.ModePerm); err != nil {
			return fmt.Errorf("failed to write SARIF file: %w", err)
		}
	}

	w, err := output.New(path, output.JSON)
	if err != nil {
		return fmt.Errorf("failed to write SARIF file: %w", err)
	}
	defer w.Close()
	if err := w.Write(sarifLog); err != nil {
		return fmt.Errorf("failed to write SARIF file: %w", err)
	}

	if path != "" {
		zerolog.Ctx(ctx).Info().Str("ArtifactPath", path).Int("Results", len(sarifLog.Runs[0].Results)).Msg("Wrote SARIF file")
	}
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

// WriteResult writes the completed assessment and returns the gate failures: the score gate
// first, keeping its original message, then any errors from Process.
func WriteResult(ctx context.Context, w *output.CLIWriter, opts Options, taskResponse *platformapi.GetAppPlatformPackageAssessmentTaskResponse, resultsErr error) error {
	log := zerolog.Ctx(ctx)

	if !isAboveMinimum(taskResponse, opts.MinimumScore) {
		log.Debug().Any("Task", taskResponse).Msg("Task")
		if err := w.Write(taskResponse.JSON2XX); err != nil {
			return err
		}
		return errors.Join(fmt.Errorf("the score %.2f is less than the required minimum %d", *taskResponse.JSON2XX.AdjustedScore, opts.MinimumScore), resultsErr)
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
