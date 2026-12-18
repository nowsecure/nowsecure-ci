package assessment

import (
	"context"

	"github.com/rs/zerolog"
	"github.com/spf13/cobra"

	"github.com/nowsecure/nowsecure-ci/internal"
	"github.com/nowsecure/nowsecure-ci/internal/platformapi"
)

func cancelAssessmentCommand(config *internal.BaseConfig) *cobra.Command {
	cancelCmd := &cobra.Command{
		Use:   "assessment [ref]",
		Short: "Cancel an assessment",
		Long: `Cancel an assessment.

Needs the assessment's task ID. When the platform and package are also known (for example
from --from), the task is first checked against the ref.`,
		Example: `ns cancel assessment --from run.json
ns cancel assessment YOUR_ASSESSMENT_REF --task 123456`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			t, err := resolveTarget(cmd.Flags(), args, needTask)
			if err != nil {
				return err
			}
			ctx := internal.LoggerWithLevel(config.LogLevel).WithContext(cmd.Context())
			return Cancel(ctx, t, config)
		},
	}

	addTargetFlags(cancelCmd, needTask)
	cancelCmd.Flags().String("platform", "", "the app's platform, android or ios; with --package, checks the task against the ref")
	cancelCmd.Flags().String("package", "", "the app's package name; with --platform, checks the task against the ref")

	return cancelCmd
}

func Cancel(ctx context.Context, t target, config *internal.BaseConfig) error {
	client := config.PlatformClient

	if t.Platform != "" && t.Package != "" {
		if _, err := getStatus(ctx, client, config.Group, t); err != nil {
			return err
		}
	}

	if err := platformapi.CancelAssessmentByTask(ctx, client, t.Task); err != nil {
		return err
	}
	zerolog.Ctx(ctx).Info().Str("Ref", t.Ref.String()).Msg("Canceled assessment")
	return nil
}
