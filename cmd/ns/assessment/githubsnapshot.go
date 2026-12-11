package assessment

import (
	"context"
	"errors"
	"fmt"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/nowsecure/nowsecure-ci/internal"
	"github.com/nowsecure/nowsecure-ci/internal/platformapi"
	"github.com/nowsecure/nowsecure-ci/internal/results"
	"github.com/nowsecure/nowsecure-ci/internal/snapshot"
)

func gitHubSnapshotCommand(v *viper.Viper, config *internal.BaseConfig) *cobra.Command {
	snapshotCmd := &cobra.Command{
		Use:   "github-snapshot [ref]",
		Short: "Write an assessment's SBOM as a GitHub dependency snapshot",
		Long: `Write an assessment's SBOM as a GitHub dependency snapshot, for GitHub's dependency
submission API. The snapshot is only written; upload it in a later workflow step:

  gh api repos/$GITHUB_REPOSITORY/dependency-graph/snapshots --input snapshot.json

In GitHub Actions the commit, ref and job ID come from GITHUB_SHA, GITHUB_REF and
GITHUB_RUN_ID. Elsewhere, pass --github-sha, --github-ref and --github-job-id.

GitHub keeps only the latest snapshot per correlator. The default correlator,
nowsecure_<platform>_<package>, identifies the app, so it stays the same whether the
assessment runs in one job or is started in one job and read in another, and the Android
and iOS builds of a package don't replace each other. It needs --platform and --package
(or --from), unless --github-correlator is set.

The dependency graph shows the default branch; snapshots for other branches are used by dependency review.`,
		Example: `ns assessment github-snapshot --from run.json -o snapshot.json
ns assessment github-snapshot YOUR_ASSESSMENT_REF --platform android --package com.example.app -o snapshot.json

# In a pull_request workflow, report against the PR's branch and head commit
ns assessment github-snapshot --from run.json -o snapshot.json \
  --github-ref "refs/heads/${{ github.head_ref }}" \
  --github-sha "${{ github.event.pull_request.head.sha }}"`,
		Args: cobra.MaximumNArgs(1),
		PreRunE: func(cmd *cobra.Command, args []string) error {
			return bindFlags(v, cmd, internal.GitHubSnapshotFlags)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			t, err := resolveTarget(cmd.Flags(), args, needRef)
			if err != nil {
				return err
			}
			gitHub, err := internal.GitHubSnapshotOptions(v, true)
			if err != nil {
				return err
			}
			ctx := internal.LoggerWithLevel(config.LogLevel).WithContext(cmd.Context())
			return GitHubSnapshot(ctx, t, gitHub, config)
		},
	}

	addTargetFlags(snapshotCmd, needRef)
	snapshotCmd.Flags().String("platform", "", "the app's platform, android or ios, used in the default correlator (overrides --from)")
	snapshotCmd.Flags().String("package", "", "the app's package name, used in the default correlator (overrides --from)")
	internal.AddGitHubSnapshotFlags(snapshotCmd.Flags())

	return snapshotCmd
}

func GitHubSnapshot(ctx context.Context, t target, gitHub snapshot.GitHub, config *internal.BaseConfig) error {
	if gitHub.Correlator == "" {
		if t.Platform != "android" && t.Platform != "ios" {
			return errors.New("--platform must be android or ios for the default correlator (or use --from, or set --github-correlator)")
		}
		if t.Package == "" {
			return errors.New("--package is required for the default correlator (or use --from, or set --github-correlator)")
		}
	}

	sbom, err := platformapi.DownloadSBOM(ctx, config.PlatformClient, t.Ref)
	if err != nil {
		return fmt.Errorf("failed to download SBOM: %w", err)
	}

	return results.WriteGitHubSnapshot(ctx, sbom, t.Platform, t.Package, config.Output, gitHub)
}
