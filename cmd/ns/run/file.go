package run

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/rs/zerolog"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/nowsecure/nowsecure-ci/internal"
	"github.com/nowsecure/nowsecure-ci/internal/output"
	"github.com/nowsecure/nowsecure-ci/internal/platformapi"
	"github.com/nowsecure/nowsecure-ci/internal/results"
)

func FileCommand(v *viper.Viper, config *internal.BaseConfig) *cobra.Command {
	return &cobra.Command{
		Use:   "file [./file-path]",
		Short: "Upload and run an assessment for a specified binary file",
		Example: `# Common flags
ns run file ./path/to/binary \
  --group-ref YOUR_GROUP_UUID \
  --analysis-type static \
  --poll-for-minutes 30

# Run an assessment without waiting for results
ns run file ./path/to/binary \
  --group-ref YOUR_GROUP_UUID \
  --poll-for-minutes 0

# Run a full (dynamic and static) assessment
ns run file ./path/to/binary \
  --analysis-type full \
  --group-ref YOUR_GROUP_UUID \
  --poll-for-minutes 60

# Run an assessment with a score threshold
ns run file ./path/to/binary \
  --analysis-type static \
  --minimum-score 70 \
  --poll-for-minutes 60 \
  --group-ref YOUR_GROUP_UUID

# Fail on high or critical findings and save the findings, report and SARIF
ns run file ./path/to/binary \
  --group-ref YOUR_GROUP_UUID \
  --fail-on-severity high \
  --save-findings \
  --save-report \
  --sarif-file ./artifacts/results.sarif \
  --artifacts-dir ./artifacts

# Generate an SBOM and a GitHub dependency snapshot
ns run file ./path/to/binary \
  --group-ref YOUR_GROUP_UUID \
  --analysis-type sbom \
  --save-sbom \
  --github-snapshot-file ./artifacts/snapshot.json \
  --artifacts-dir ./artifacts
`,
		ValidArgs: []string{"file"},
		Args:      cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			fileName := args[0]
			config, err := internal.NewRunConfig(v)
			if err != nil {
				return err
			}
			ctx := internal.LoggerWithLevel(config.LogLevel).
				WithContext(cmd.Context())

			return ByFile(ctx, fileName, config)
		},
	}
}

func ByFile(ctx context.Context, fileName string, config *internal.RunConfig) error {
	log := zerolog.Ctx(ctx)
	file, err := os.Open(fileName)
	if err != nil {
		return err
	}

	client := config.PlatformClient

	w, err := output.New(config.Output, config.OutputFormat)
	if err != nil {
		return err
	}
	defer w.Close()

	buildResponse, err := platformapi.UploadFile(ctx, client, platformapi.UploadFileParams{
		AnalysisType: config.AnalysisType,
		Group:        config.Group,
		File:         file,
	})
	if err != nil {
		return err
	}
	log.Info().Str("URL", fmt.Sprintf("%s/app/%s/assessment/%s", config.UIHost, buildResponse.Application, buildResponse.Ref)).Msg("Assessment URL")

	if config.PollForMinutes <= 0 {
		log.Info().Msg("Succeeded")
		err = w.Write(buildResponse)
		return err
	}

	ticker := time.NewTicker(1 * config.PollingInterval)
	ctx, cancel := context.WithTimeout(ctx, time.Duration(config.PollForMinutes)*config.PollingInterval)
	defer cancel()
	findings := results.NewFindings(client, buildResponse.Task)
	taskResponse, err := results.Poll(ctx, client, ticker, config.Group, buildResponse.Package, buildResponse.Platform, buildResponse.Task, config.AwaitFindings(findings))
	if err != nil {
		cancelAfterTimeout(ctx, client, config, err, buildResponse.Platform, buildResponse.Package, buildResponse.Task)
		return err
	}

	if config.FindingsArtifactPath != "" {
		err := results.WriteFindings(ctx, findings, config.FindingsArtifactPath)
		if err != nil {
			zerolog.Ctx(ctx).Error().Err(err).Str("ArtifactPath", config.FindingsArtifactPath).Msg("Failed to write findings artifact")
		}
	}

	resultsErr := results.Process(ctx, client, config.Options, taskResponse, findings)

	return results.WriteResult(ctx, w, config.Options, taskResponse, resultsErr)
}
