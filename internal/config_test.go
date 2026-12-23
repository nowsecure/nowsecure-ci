package internal

import (
	"path/filepath"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nowsecure/nowsecure-ci/internal/severity"
	"github.com/nowsecure/nowsecure-ci/internal/snapshot"
)

func TestValidateHost(t *testing.T) {
	valid := map[string]string{
		"https://api.nowsecure.com":  "https://api.nowsecure.com",
		"https://foo.nowsecure.io/":  "https://foo.nowsecure.io",
		"https://nowsecure.com":      "https://nowsecure.com",
		"https://API.NowSecure.com":  "https://API.NowSecure.com",
		"http://localhost:8080":      "http://localhost:8080",
		"https://127.0.0.1":          "https://127.0.0.1",
		"http://[::1]:9000":          "http://[::1]:9000",
		"https://api.nowsecure.com/": "https://api.nowsecure.com",
	}

	for input, expected := range valid {
		t.Run("accepts "+input, func(t *testing.T) {
			actual, err := validateHost("api_host", input)
			require.NoError(t, err)
			assert.Equal(t, expected, actual)
		})
	}

	invalid := []string{
		"",
		"api.nowsecure.com",
		"http://api.nowsecure.com",
		"ftp://api.nowsecure.com",
		"https://evil.com",
		"https://evilnowsecure.com",
		"https://nowsecure.com.evil.com",
		"https://user:pw@api.nowsecure.com",
		"https://user@localhost",
	}

	for _, input := range invalid {
		t.Run("rejects "+input, func(t *testing.T) {
			_, err := validateHost("api_host", input)
			require.ErrorContains(t, err, "api_host")
		})
	}
}

func TestNewRunConfigArtifactsDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "artifacts")
	v := viper.New()
	v.Set("api_host", "https://api.nowsecure.com")
	v.Set("token", "some-token")
	v.Set("output_format", "json")
	v.Set("log_level", "info")
	v.Set("poll_for_minutes", 1)
	v.Set("save_findings", true)
	v.Set("artifacts_dir", dir)

	config, err := NewRunConfig(v)
	require.NoError(t, err)
	assert.Equal(t, dir, config.ArtifactsDir)
	assert.Equal(t, filepath.Join(dir, "findings.json"), config.FindingsArtifactPath)
	assert.DirExists(t, dir)
}

func phase1Viper(t *testing.T) *viper.Viper {
	v := viper.New()
	v.Set("api_host", "https://api.nowsecure.com")
	v.Set("token", "some-token")
	v.Set("output_format", "json")
	v.Set("log_level", "info")
	v.Set("artifacts_dir", filepath.Join(t.TempDir(), "artifacts"))
	v.Set("poll_for_minutes", 1)
	return v
}

func TestNewRunConfigPhase1Defaults(t *testing.T) {
	config, err := NewRunConfig(phase1Viper(t))
	require.NoError(t, err)
	assert.Empty(t, config.SarifPath)
	assert.False(t, config.SaveReport)
	assert.Equal(t, severity.Info, config.SarifMinSeverity)
	assert.Nil(t, config.FailOnSeverity)
	assert.False(t, config.CancelOnTimeout)
}

func TestNewRunConfigPhase1Options(t *testing.T) {
	v := phase1Viper(t)
	v.Set("sarif_file", "out.sarif")
	// env values arrive as strings, e.g. NS_SAVE_REPORT=true
	v.Set("save_report", "true")
	v.Set("sarif_min_severity", "Medium")
	v.Set("fail_on_severity", "high")
	v.Set("cancel_on_timeout", true)

	config, err := NewRunConfig(v)
	require.NoError(t, err)
	assert.Equal(t, "out.sarif", config.SarifPath)
	assert.True(t, config.SaveReport)
	assert.Equal(t, severity.Medium, config.SarifMinSeverity)
	require.NotNil(t, config.FailOnSeverity)
	assert.Equal(t, severity.High, *config.FailOnSeverity)
	assert.True(t, config.CancelOnTimeout)
	assert.DirExists(t, config.ArtifactsDir, "reports need the artifacts dir")
}

func TestNewRunConfigPhase1Invalid(t *testing.T) {
	t.Setenv("GITHUB_SHA", "") // these tests also run in GitHub Actions
	cases := map[string]struct {
		key, value, err string
		noPoll          bool
		sarif           bool
	}{
		"sarif without polling":             {"sarif_file", "out.sarif", "cannot set sarif-file without setting a nonzero poll-for-minutes", true, false},
		"report without polling":            {"save_report", "true", "cannot set save-report without setting a nonzero poll-for-minutes", true, false},
		"severity gate without polling":     {"fail_on_severity", "high", "cannot set fail-on-severity without setting a nonzero poll-for-minutes", true, false},
		"unknown sarif min severity":        {"sarif_min_severity", "severe", "invalid sarif-min-severity", false, true},
		"sarif severity without sarif file": {"sarif_min_severity", "high", "cannot set sarif-min-severity without setting sarif-file", false, false},
		"unknown fail-on-severity severity": {"fail_on_severity", "severe", "invalid fail-on-severity", false, false},
		"sbom without polling":              {"save_sbom", "true", "cannot set save-sbom without setting a nonzero poll-for-minutes", true, false},
		"snapshot without polling":          {"github_snapshot_file", "snap.json", "cannot set github-snapshot-file without setting a nonzero poll-for-minutes", true, false},
		"snapshot without github sha":       {"github_snapshot_file", "snap.json", "set --github-sha or GITHUB_SHA", false, false},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			v := phase1Viper(t)
			if tc.noPoll {
				v.Set("poll_for_minutes", 0)
			}
			v.Set(tc.key, tc.value)
			if tc.sarif {
				v.Set("sarif_file", "out.sarif")
			}
			_, err := NewRunConfig(v)
			require.ErrorContains(t, err, tc.err)
		})
	}
}

func TestNewRunConfigGitHubSnapshot(t *testing.T) {
	for _, key := range []string{"GITHUB_SHA", "GITHUB_REF", "GITHUB_RUN_ID", "GITHUB_SERVER_URL", "GITHUB_REPOSITORY"} {
		t.Setenv(key, "")
	}
	t.Setenv("GITHUB_SHA", "env-sha")
	t.Setenv("GITHUB_RUN_ID", "7")

	v := phase1Viper(t)
	v.Set("github_snapshot_file", "snap.json")
	v.Set("github_ref", "refs/heads/main")
	v.Set("save_sbom", true)

	config, err := NewRunConfig(v)
	require.NoError(t, err)
	require.True(t, config.SaveSBOM)
	require.Equal(t, "snap.json", config.GitHubSnapshotPath)
	require.Equal(t, snapshot.GitHub{SHA: "env-sha", Ref: "refs/heads/main", JobID: "7"}, config.GitHub)
}
