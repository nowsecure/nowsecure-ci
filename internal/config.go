package internal

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"

	"github.com/nowsecure/nowsecure-ci/cmd/ns/version"
	"github.com/nowsecure/nowsecure-ci/internal/output"
	"github.com/nowsecure/nowsecure-ci/internal/platformapi"
	"github.com/nowsecure/nowsecure-ci/internal/results"
	"github.com/nowsecure/nowsecure-ci/internal/severity"
	"github.com/nowsecure/nowsecure-ci/internal/snapshot"
)

type BaseConfig struct {
	APIHost        string
	UIHost         string
	PlatformClient platformapi.ClientWithResponsesInterface
	Group          uuid.UUID
	LogLevel       zerolog.Level
	Output         string
	OutputFormat   output.Formats
	UserAgent      string
}

type RunConfig struct {
	BaseConfig
	results.Options
	AnalysisType    string
	PollForMinutes  int
	PollingInterval time.Duration
	Platform        string
	CancelOnTimeout bool
}

func NewBaseConfig(v *viper.Viper) (*BaseConfig, error) {
	APIHost := v.GetString("api_host")
	token := v.GetString("token")

	if APIHost == "" {
		return nil, errors.New("API host must be specified either in a config file, the api_host envvar, or through the --api-host flag")
	}

	APIHost, err := validateHost("api_host", APIHost)
	if err != nil {
		return nil, err
	}

	UIHost := v.GetString("ui_host")
	if UIHost != "" {
		UIHost, err = validateHost("ui_host", UIHost)
		if err != nil {
			return nil, err
		}
	}

	if token == "" {
		return nil, errors.New("token must be specified either in a config file, an envvar, or through a flag")
	}

	logLevel, err := zerolog.ParseLevel(v.GetString("log_level"))
	if err != nil {
		return nil, err
	}

	if v.GetBool("verbose") {
		logLevel = zerolog.DebugLevel
	}

	group := uuid.Nil
	if v.IsSet("group_ref") {
		var err error
		group, err = uuid.Parse(v.GetString("group_ref"))
		if err != nil {
			return nil, fmt.Errorf("invalid group_ref: %w", err)
		}
	}
	var format output.Formats
	if v.IsSet("output_format") {
		switch strings.ToLower(v.GetString("output_format")) {
		case "json":
			format = output.JSON
		default:
			return nil, errors.New("must have valid output format")
		}
	}
	platformInfo := fmt.Sprintf("%s/%s", runtime.GOOS, runtime.GOARCH)
	userAgent := strings.TrimSpace(fmt.Sprintf("nowsecure-ci/%s (%s) %s", version.Version(), platformInfo, v.GetString("ci_environment")))

	platformClient, err := platformapi.ClientFromConfig(platformapi.Config{
		Host:      APIHost,
		UserAgent: userAgent,
		Token:     token,
	}, nil)
	if err != nil {
		return nil, err
	}

	return &BaseConfig{
		UIHost:         UIHost,
		PlatformClient: platformClient,
		Group:          group,
		LogLevel:       logLevel,
		Output:         v.GetString("output"),
		OutputFormat:   format,
		UserAgent:      userAgent,
	}, nil
}

var allowedHostDomains = []string{"nowsecure.com", "nowsecure.io"}

// validateHost ensures a host URL is safe to send the API token to: https (or
// http on loopback only), no userinfo, and a NowSecure or loopback host.
func validateHost(name, raw string) (string, error) {
	raw = strings.TrimRight(raw, "/")

	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "", fmt.Errorf("invalid %s %q: must be an absolute URL such as https://api.nowsecure.com", name, raw)
	}

	if u.User != nil {
		return "", fmt.Errorf("invalid %s: must not contain user credentials", name)
	}

	host := strings.ToLower(u.Hostname())
	loopback := host == "localhost"
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		loopback = true
	}

	switch u.Scheme {
	case "https":
	case "http":
		if !loopback {
			return "", fmt.Errorf("invalid %s %q: http is only allowed for localhost, use https", name, raw)
		}
	default:
		return "", fmt.Errorf("invalid %s %q: scheme must be https", name, raw)
	}

	if loopback {
		return raw, nil
	}

	for _, domain := range allowedHostDomains {
		if host == domain || strings.HasSuffix(host, "."+domain) {
			return raw, nil
		}
	}

	return "", fmt.Errorf("invalid %s %q: host must be a %s domain", name, raw, strings.Join(allowedHostDomains, " or "))
}

func NewRunConfig(v *viper.Viper) (*RunConfig, error) {
	baseConfig, err := NewBaseConfig(v)
	if err != nil {
		return nil, err
	}

	if v.IsSet("save_findings") && v.GetInt("poll_for_minutes") <= 0 {
		return nil, fmt.Errorf("cannot set save-findings without setting a nonzero poll-for-minutes")
	}

	pollForMinutes := v.GetInt("poll_for_minutes")
	sarifPath := v.GetString("sarif_file")
	saveReport := v.GetBool("save_report")
	failOnSeverityName := v.GetString("fail_on_severity")

	if pollForMinutes <= 0 {
		for _, f := range []struct {
			flag string
			set  bool
		}{
			{"sarif-file", sarifPath != ""},
			{"save-report", saveReport},
			{"fail-on-severity", failOnSeverityName != ""},
			{"save-sbom", v.GetBool("save_sbom")},
			{"github-snapshot-file", v.GetString("github_snapshot_file") != ""},
		} {
			if f.set {
				return nil, fmt.Errorf("cannot set %s without setting a nonzero poll-for-minutes", f.flag)
			}
		}
	}

	sarifMinSeverity := severity.Info
	if name := v.GetString("sarif_min_severity"); name != "" {
		if sarifPath == "" {
			return nil, errors.New("cannot set sarif-min-severity without setting sarif-file")
		}
		if sarifMinSeverity, err = severity.Parse(name); err != nil {
			return nil, fmt.Errorf("invalid sarif-min-severity: %w", err)
		}
	}

	var failOnSeverity *severity.Level
	if failOnSeverityName != "" {
		level, err := severity.Parse(failOnSeverityName)
		if err != nil {
			return nil, fmt.Errorf("invalid fail-on-severity: %w", err)
		}
		failOnSeverity = &level
	}

	platform := ""

	if v.IsSet("platform_android") {
		platform = "android"
	}

	if v.IsSet("platform_ios") {
		platform = "ios"
	}

	artifactsDir := v.GetString("artifacts_dir")
	findingsArtifactPath := ""

	if v.GetBool("save_findings") {
		if err := os.MkdirAll(artifactsDir, os.ModePerm); err != nil {
			return nil, err
		}

		findingsArtifactPath = filepath.Join(artifactsDir, "findings.json")
	}

	saveSBOM, snapshotPath, gitHub, err := sbomOptions(v)
	if err != nil {
		return nil, err
	}

	if saveReport || saveSBOM {
		if err := os.MkdirAll(artifactsDir, os.ModePerm); err != nil {
			return nil, err
		}
	}

	return &RunConfig{
		BaseConfig: *baseConfig,
		Options: results.Options{
			MinimumScore:         v.GetInt("minimum_score"),
			FindingsArtifactPath: findingsArtifactPath,
			ArtifactsDir:         artifactsDir,
			SarifPath:            sarifPath,
			SaveReport:           saveReport,
			SarifMinSeverity:     sarifMinSeverity,
			FailOnSeverity:       failOnSeverity,
			SaveSBOM:             saveSBOM,
			GitHubSnapshotPath:   snapshotPath,
			GitHub:               gitHub,
		},
		AnalysisType:    v.GetString("analysis_type"),
		PollForMinutes:  pollForMinutes,
		PollingInterval: time.Minute,
		Platform:        platform,
		CancelOnTimeout: v.GetBool("cancel_on_timeout"),
	}, nil
}

// AssessmentConfig configures `ns assessment get`. Unlike `ns run`, artifacts and gates don't
// require polling, since the assessment may already be complete.
type AssessmentConfig struct {
	BaseConfig
	results.Options
	PollForMinutes  int
	PollingInterval time.Duration
}

func NewAssessmentConfig(v *viper.Viper) (*AssessmentConfig, error) {
	baseConfig, err := NewBaseConfig(v)
	if err != nil {
		return nil, err
	}

	sarifPath := v.GetString("sarif_file")
	sarifMinSeverity, err := SarifMinSeverity(v)
	if err != nil {
		return nil, err
	}
	if v.GetString("sarif_min_severity") != "" && sarifPath == "" {
		return nil, errors.New("cannot set sarif-min-severity without setting sarif-file")
	}

	var failOnSeverity *severity.Level
	if name := v.GetString("fail_on_severity"); name != "" {
		level, err := severity.Parse(name)
		if err != nil {
			return nil, fmt.Errorf("invalid fail-on-severity: %w", err)
		}
		failOnSeverity = &level
	}

	artifactsDir := v.GetString("artifacts_dir")
	findingsArtifactPath := ""
	saveReport := v.GetBool("save_report")
	if v.GetBool("save_findings") {
		findingsArtifactPath = filepath.Join(artifactsDir, "findings.json")
	}
	saveSBOM, snapshotPath, gitHub, err := sbomOptions(v)
	if err != nil {
		return nil, err
	}
	if findingsArtifactPath != "" || saveReport || saveSBOM {
		if err := os.MkdirAll(artifactsDir, os.ModePerm); err != nil {
			return nil, err
		}
	}

	return &AssessmentConfig{
		BaseConfig: *baseConfig,
		Options: results.Options{
			MinimumScore:         v.GetInt("minimum_score"),
			FindingsArtifactPath: findingsArtifactPath,
			ArtifactsDir:         artifactsDir,
			SarifPath:            sarifPath,
			SaveReport:           saveReport,
			SarifMinSeverity:     sarifMinSeverity,
			FailOnSeverity:       failOnSeverity,
			SaveSBOM:             saveSBOM,
			GitHubSnapshotPath:   snapshotPath,
			GitHub:               gitHub,
		},
		PollForMinutes:  v.GetInt("poll_for_minutes"),
		PollingInterval: time.Minute,
	}, nil
}

// SarifMinSeverity reads sarif_min_severity, defaulting to severity.Info (keep everything).
func SarifMinSeverity(v *viper.Viper) (severity.Level, error) {
	name := v.GetString("sarif_min_severity")
	if name == "" {
		return severity.Info, nil
	}
	level, err := severity.Parse(name)
	if err != nil {
		return severity.Info, fmt.Errorf("invalid sarif-min-severity: %w", err)
	}
	return level, nil
}

func sbomOptions(v *viper.Viper) (saveSBOM bool, snapshotPath string, gitHub snapshot.GitHub, err error) {
	snapshotPath = v.GetString("github_snapshot_file")
	gitHub, err = GitHubSnapshotOptions(v, snapshotPath != "")
	return v.GetBool("save_sbom"), snapshotPath, gitHub, err
}

// GitHubSnapshotOptions reads the GitHub snapshot fields, falling back to the GitHub Actions
// environment. When required, a missing field is an error, reported before any assessment starts.
func GitHubSnapshotOptions(v *viper.Viper, required bool) (snapshot.GitHub, error) {
	if !required {
		return snapshot.GitHub{}, nil
	}
	gitHub := snapshot.GitHubFromEnv(snapshot.GitHub{
		SHA:        v.GetString("github_sha"),
		Ref:        v.GetString("github_ref"),
		JobID:      v.GetString("github_job_id"),
		Correlator: v.GetString("github_correlator"),
	})
	return gitHub, gitHub.Validate()
}

// GitHubSnapshotFlags maps the viper keys read by GitHubSnapshotOptions to their flag names.
var GitHubSnapshotFlags = map[string]string{
	"github_sha":        "github-sha",
	"github_ref":        "github-ref",
	"github_job_id":     "github-job-id",
	"github_correlator": "github-correlator",
}

func AddGitHubSnapshotFlags(fs *pflag.FlagSet) {
	fs.String("github-sha", "", "commit SHA for the GitHub snapshot (default $GITHUB_SHA)")
	fs.String("github-ref", "", "git ref for the GitHub snapshot, e.g. refs/heads/main (default $GITHUB_REF)")
	fs.String("github-job-id", "", "job ID for the GitHub snapshot (default $GITHUB_RUN_ID)")
	fs.String("github-correlator", "", "groups GitHub snapshots over time; GitHub keeps the latest per correlator (default nowsecure_<platform>_<package>)")
}
