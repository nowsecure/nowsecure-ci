package assessment

import (
	"context"
	"fmt"
	"os"

	"github.com/rs/zerolog"
	"github.com/spf13/cobra"

	"github.com/nowsecure/nowsecure-ci/internal"
	"github.com/nowsecure/nowsecure-ci/internal/platformapi"
)

func sbomCommand(config *internal.BaseConfig) *cobra.Command {
	sbomCmd := &cobra.Command{
		Use:   "sbom [ref]",
		Short: "Download an assessment's SBOM as CycloneDX JSON",
		Example: `ns assessment sbom YOUR_ASSESSMENT_REF -o sbom.cdx.json
ns assessment sbom --from run.json -o sbom.cdx.json`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			t, err := resolveTarget(cmd.Flags(), args, needRef)
			if err != nil {
				return err
			}
			ctx := internal.LoggerWithLevel(config.LogLevel).WithContext(cmd.Context())
			return SBOM(ctx, t, config)
		},
	}

	addTargetFlags(sbomCmd, needRef)

	return sbomCmd
}

func SBOM(ctx context.Context, t target, config *internal.BaseConfig) error {
	body, err := platformapi.DownloadSBOM(ctx, config.PlatformClient, t.Ref)
	if err != nil {
		return fmt.Errorf("failed to download SBOM: %w", err)
	}

	// Written as received rather than through the output writer, so the SBOM is unchanged.
	body = append(body, '\n')
	if config.Output == "" {
		_, err = os.Stdout.Write(body)
		return err
	}
	if err := os.WriteFile(config.Output, body, 0o644); err != nil { //nolint:gosec // SBOMs are meant to be shared as CI artifacts
		return fmt.Errorf("failed to write SBOM: %w", err)
	}
	zerolog.Ctx(ctx).Info().Str("ArtifactPath", config.Output).Msg("Wrote SBOM")
	return nil
}
