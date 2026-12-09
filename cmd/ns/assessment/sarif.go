package assessment

import (
	"context"
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/nowsecure/nowsecure-ci/internal"
	"github.com/nowsecure/nowsecure-ci/internal/platformapi"
	"github.com/nowsecure/nowsecure-ci/internal/results"
	"github.com/nowsecure/nowsecure-ci/internal/severity"
)

func sarifCommand(v *viper.Viper, config *internal.BaseConfig) *cobra.Command {
	sarifCmd := &cobra.Command{
		Use:   "sarif [ref]",
		Short: "Write an assessment's affected findings as SARIF 2.1.0",
		Long: `Write an assessment's affected findings as SARIF 2.1.0, for example for GitHub code scanning.

The assessment must be complete: code scanning closes any alert missing from an upload, so a
partial set of findings would close real alerts.`,
		Example: `ns assessment sarif --from run.json -o results.sarif
ns assessment sarif YOUR_ASSESSMENT_REF --task 123456 --platform android --package com.example.app -o results.sarif`,
		Args: cobra.MaximumNArgs(1),
		PreRunE: func(cmd *cobra.Command, args []string) error {
			return bindFlags(v, cmd, map[string]string{"sarif_min_severity": "sarif-min-severity"})
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			t, err := resolveTarget(cmd.Flags(), args, needStatus)
			if err != nil {
				return err
			}
			minSeverity, err := internal.SarifMinSeverity(v)
			if err != nil {
				return err
			}
			ctx := internal.LoggerWithLevel(config.LogLevel).WithContext(cmd.Context())
			return Sarif(ctx, t, minSeverity, config)
		},
	}

	addTargetFlags(sarifCmd, needStatus)
	sarifCmd.Flags().String("sarif-min-severity", "", fmt.Sprintf("only include findings at or above this severity; one of: %s", strings.Join(severity.Names(), ", ")))

	return sarifCmd
}

func Sarif(ctx context.Context, t target, minSeverity severity.Level, config *internal.BaseConfig) error {
	client := config.PlatformClient

	resp, err := getStatus(ctx, client, config.Group, t)
	if err != nil {
		return err
	}
	if err := notComplete(resp); err != nil {
		return err
	}

	findings, err := platformapi.GetFindings(ctx, client, t.Task)
	if err != nil {
		return fmt.Errorf("failed to fetch findings: %w", err)
	}
	var items []platformapi.GetAssessmentTaskFindings_2XX_Item
	if findings != nil {
		items = *findings
	}

	return results.WriteSarif(ctx, items, t.Platform, t.Package, config.Output, minSeverity)
}
