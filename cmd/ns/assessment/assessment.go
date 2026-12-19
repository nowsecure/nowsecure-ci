package assessment

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/google/uuid"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"

	"github.com/nowsecure/nowsecure-ci/internal"
	"github.com/nowsecure/nowsecure-ci/internal/platformapi"
)

// GetCommand reads an existing assessment and its results.
func GetCommand(v *viper.Viper, config *internal.BaseConfig) *cobra.Command {
	getCmd := &cobra.Command{
		Use:   "get",
		Short: "Get an existing assessment or its results",
		Long: `Get an existing assessment: check its status, wait for it to finish, fail the pipeline
if the score or findings don't meet a threshold, or download its SBOM or SARIF.

Useful when one job starts an assessment with 'ns run ... --poll-for-minutes 0' and a
later job checks its results.`,
	}

	getCmd.AddCommand(
		getAssessmentCommand(v, config),
		sbomCommand(config),
		sarifCommand(v, config),
		gitHubSnapshotCommand(v, config),
	)

	return getCmd
}

// CancelCommand cancels an existing assessment.
func CancelCommand(config *internal.BaseConfig) *cobra.Command {
	cancelCmd := &cobra.Command{
		Use:   "cancel",
		Short: "Cancel an existing assessment",
	}

	cancelCmd.AddCommand(cancelAssessmentCommand(config))

	return cancelCmd
}

// target identifies an assessment. The platform has no REST lookup from a ref to the task,
// platform and package, so callers supply whichever of those a command needs.
type target struct {
	Ref      uuid.UUID `json:"ref"`
	Task     float64   `json:"task"`
	Platform string    `json:"platform"`
	Package  string    `json:"package"`
}

type need int

const (
	needRef need = iota
	needTask
	needStatus // task, platform and package, to read the assessment's status
)

func addTargetFlags(cmd *cobra.Command, n need) {
	cmd.Flags().String("from", "", "read the assessment's ref, task, platform and package from the JSON written by 'ns run'")
	if n >= needTask {
		cmd.Flags().Int64("task", 0, "the assessment's task ID (overrides --from)")
	}
	if n >= needStatus {
		cmd.Flags().String("platform", "", "the app's platform, android or ios (overrides --from)")
		cmd.Flags().String("package", "", "the app's package name (overrides --from)")
	}
}

func resolveTarget(flags *pflag.FlagSet, args []string, n need) (target, error) {
	var t target

	from, _ := flags.GetString("from")
	switch {
	case from != "" && len(args) > 0:
		return t, errors.New("pass either an assessment ref or --from, not both")
	case from != "":
		body, err := os.ReadFile(from) //nolint:gosec // reading a file the user named is the point of --from
		if err != nil {
			return t, fmt.Errorf("failed to read --from: %w", err)
		}
		if err := json.Unmarshal(body, &t); err != nil {
			return t, fmt.Errorf("failed to read --from %s: %w", from, err)
		}
		if t.Ref == uuid.Nil {
			return t, fmt.Errorf("--from %s has no assessment ref", from)
		}
	case len(args) > 0:
		ref, err := uuid.Parse(args[0])
		if err != nil {
			return t, fmt.Errorf("invalid assessment ref %q: %w", args[0], err)
		}
		t.Ref = ref
	default:
		return t, errors.New("an assessment ref or --from is required")
	}

	if flags.Changed("task") {
		task, _ := flags.GetInt64("task")
		t.Task = float64(task)
	}
	if flags.Changed("platform") {
		t.Platform, _ = flags.GetString("platform")
	}
	if flags.Changed("package") {
		t.Package, _ = flags.GetString("package")
	}

	if n >= needTask && t.Task <= 0 {
		return t, errors.New("--task is required (or use --from)")
	}
	if n >= needStatus {
		if t.Platform != "android" && t.Platform != "ios" {
			return t, errors.New("--platform must be android or ios (or use --from)")
		}
		if t.Package == "" {
			return t, errors.New("--package is required (or use --from)")
		}
	}

	return t, nil
}

// getStatus reads the assessment's current state and checks that the task belongs to the
// ref, so a mistyped --task can't act on a different assessment.
func getStatus(ctx context.Context, client platformapi.ClientWithResponsesInterface, group uuid.UUID, t target) (*platformapi.GetAppPlatformPackageAssessmentTaskResponse, error) {
	resp, err := platformapi.GetAssessment(ctx, client, platformapi.GetAssessmentParams{
		Platform:    t.Platform,
		PackageName: t.Package,
		TaskId:      t.Task,
		Group:       group,
	})
	if err != nil {
		return nil, err
	}
	return resp, checkRef(resp, t)
}

func checkRef(resp *platformapi.GetAppPlatformPackageAssessmentTaskResponse, t target) error {
	if resp.JSON2XX == nil {
		return fmt.Errorf("unexpected response status %s", resp.Status())
	}
	if resp.JSON2XX.Ref != t.Ref {
		return fmt.Errorf("task %.0f belongs to assessment %s, not %s", t.Task, resp.JSON2XX.Ref, t.Ref)
	}
	return nil
}

// notCompleteErr describes an assessment that results.IsComplete reports as not complete.
func notCompleteErr(resp *platformapi.GetAppPlatformPackageAssessmentTaskResponse) error {
	status := "unknown"
	if resp.JSON2XX.TaskStatus != nil {
		status = string(*resp.JSON2XX.TaskStatus)
	}
	return fmt.Errorf("assessment is not complete (status %s)", status)
}
