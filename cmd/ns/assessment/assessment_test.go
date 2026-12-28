package assessment

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"

	"github.com/nowsecure/nowsecure-ci/cmd/ns/version"
	"github.com/nowsecure/nowsecure-ci/internal"
	"github.com/nowsecure/nowsecure-ci/internal/output"
	"github.com/nowsecure/nowsecure-ci/internal/platformapi"
	"github.com/nowsecure/nowsecure-ci/internal/results"
	"github.com/nowsecure/nowsecure-ci/internal/severity"
	"github.com/nowsecure/nowsecure-ci/internal/snapshot"
)

const (
	ref        = "7f7e7d7c-7b7a-4978-b776-757473727170"
	statusPath = "/app/android/com.example.app/assessment/987654321"
	findings   = "/assessment/987654321/findings"
	cancelPath = "/app/assessment/task/987654321/cancel"
	sbomPath   = "/assessment/" + ref + "/cyclonedx"
)

var testTarget = target{Ref: uuid.MustParse(ref), Task: 987654321, Platform: "android", Package: "com.example.app"}

// fixtureDoer serves fixtures by method and path. Fixtures live in ../run/testdata/api so
// that `ns run` and `ns get` are tested against the same API responses.
type fixtureDoer struct {
	t        *testing.T
	routes   map[string]string
	requests []string
}

func (d *fixtureDoer) Do(req *http.Request) (*http.Response, error) {
	key := req.Method + " " + req.URL.Path
	d.requests = append(d.requests, key)
	fixture, ok := d.routes[key]
	if !ok {
		d.t.Fatalf("unexpected request %s", key)
	}
	body, err := os.ReadFile(fixture)
	require.NoError(d.t, err)
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(bytes.NewReader(body)),
		Header:     http.Header{"Content-Type": []string{"application/json"}},
	}, nil
}

func (d *fixtureDoer) count(key string) int {
	n := 0
	for _, r := range d.requests {
		if r == key {
			n++
		}
	}
	return n
}

func api(name string) string { return filepath.Join("..", "run", "testdata", "api", name) }

func testConfig(t *testing.T, routes map[string]string) (*internal.BaseConfig, *fixtureDoer) {
	doer := &fixtureDoer{t: t, routes: routes}
	client, err := platformapi.ClientFromConfig(platformapi.Config{Host: "https://localhost:8080", UserAgent: "test/1.0", Token: "token"}, doer)
	require.NoError(t, err)
	return &internal.BaseConfig{
		PlatformClient: client,
		Output:         filepath.Join(t.TempDir(), "stdout.json"),
		OutputFormat:   output.JSON,
	}, doer
}

func testContext() context.Context {
	return zerolog.New(io.Discard).WithContext(context.Background())
}

func TestResolveTarget(t *testing.T) {
	dir := t.TempDir()
	runOutput := filepath.Join(dir, "run.json")
	body, err := os.ReadFile(api("build.json"))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(runOutput, body, 0o600)) //nolint:gosec // path is under t.TempDir()
	noRef := filepath.Join(dir, "noref.json")
	require.NoError(t, os.WriteFile(noRef, []byte(`{"task":1}`), 0o600))

	cases := []struct {
		name  string
		args  []string
		flags []string
		need  need
		want  target
		err   string
	}{
		{name: "ref only", args: []string{ref}, need: needRef, want: target{Ref: testTarget.Ref}},
		{name: "from run output", flags: []string{"--from", runOutput}, need: needStatus, want: testTarget},
		{name: "flags override from", flags: []string{"--from", runOutput, "--task", "5", "--package", "com.other"}, need: needStatus,
			want: target{Ref: testTarget.Ref, Task: 5, Platform: "android", Package: "com.other"}},
		{name: "ref with flags", args: []string{ref}, flags: []string{"--task", "987654321", "--platform", "android", "--package", "com.example.app"}, need: needStatus, want: testTarget},
		{name: "ref and from", args: []string{ref}, flags: []string{"--from", runOutput}, need: needRef, err: "not both"},
		{name: "nothing", need: needRef, err: "an assessment ref or --from is required"},
		{name: "bad ref", args: []string{"nope"}, need: needRef, err: "invalid assessment ref"},
		{name: "from without ref", flags: []string{"--from", noRef}, need: needRef, err: "has no assessment ref"},
		{name: "missing task", args: []string{ref}, need: needTask, err: "--task is required"},
		{name: "bad platform", args: []string{ref}, flags: []string{"--task", "1", "--platform", "windows", "--package", "x"}, need: needStatus, err: "--platform must be android or ios"},
		{name: "missing package", args: []string{ref}, flags: []string{"--task", "1", "--platform", "ios"}, need: needStatus, err: "--package is required"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := &cobra.Command{}
			addTargetFlags(cmd, tc.need)
			require.NoError(t, cmd.Flags().Parse(tc.flags))

			got, err := resolveTarget(cmd.Flags(), tc.args, tc.need)
			if tc.err != "" {
				require.ErrorContains(t, err, tc.err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

func assessmentConfig(base *internal.BaseConfig, opts results.Options) *internal.AssessmentConfig {
	return &internal.AssessmentConfig{BaseConfig: *base, Options: opts, PollingInterval: time.Millisecond}
}

func TestGetComplete(t *testing.T) {
	results.ToolVersion = func() string { return "test" }
	t.Cleanup(func() { results.ToolVersion = version.Version })

	base, doer := testConfig(t, map[string]string{
		"GET " + statusPath: api("assessment_completed.json"),
		"GET " + findings:   api("findings.json"),
	})
	dir := t.TempDir()
	high := severity.High
	config := assessmentConfig(base, results.Options{
		MinimumScore:         90,
		FindingsArtifactPath: filepath.Join(dir, "findings.json"),
		SarifPath:            filepath.Join(dir, "results.sarif"),
		FailOnSeverity:       &high,
	})

	err := Get(testContext(), testTarget, config)
	require.EqualError(t, err, "the score 85.12 is less than the required minimum 90\nfound 1 affected finding at or above high severity: affected_full")
	require.Equal(t, 1, doer.count("GET "+findings), "findings should be fetched once")

	// The same assessment gives the same output as `ns run`.
	for got, want := range map[string]string{
		config.Output:               "package_poll_findings/stdout.json",
		config.FindingsArtifactPath: "package_poll_findings/findings.json",
		config.SarifPath:            "file_poll_sarif_reports/results.sarif",
	} {
		gotBody, err := os.ReadFile(got)
		require.NoError(t, err)
		wantBody, err := os.ReadFile(filepath.Join("..", "run", "testdata", "golden", want))
		require.NoError(t, err)
		require.Equal(t, string(wantBody), string(gotBody), want)
	}
}

func TestGetNotComplete(t *testing.T) {
	routes := map[string]string{"GET " + statusPath: api("assessment_pending.json")}

	t.Run("no gates prints the current state", func(t *testing.T) {
		base, _ := testConfig(t, routes)
		require.NoError(t, Get(testContext(), testTarget, assessmentConfig(base, results.Options{})))
		body, err := os.ReadFile(base.Output)
		require.NoError(t, err)
		require.Contains(t, string(body), `"task_status":"processing"`)
	})

	t.Run("gates need a complete assessment", func(t *testing.T) {
		base, _ := testConfig(t, routes)
		err := Get(testContext(), testTarget, assessmentConfig(base, results.Options{MinimumScore: 50}))
		require.EqualError(t, err, "assessment is not complete (status processing); use --poll-for-minutes to wait for it")
	})

	t.Run("polling times out", func(t *testing.T) {
		base, _ := testConfig(t, routes)
		config := assessmentConfig(base, results.Options{})
		config.PollForMinutes = 5
		require.ErrorIs(t, Get(testContext(), testTarget, config), context.DeadlineExceeded)
	})
}

func TestGetWrongTask(t *testing.T) {
	base, _ := testConfig(t, map[string]string{"GET " + statusPath: api("assessment_completed.json")})
	other := testTarget
	other.Ref = uuid.MustParse("00000000-0000-4000-8000-000000000001")
	err := Get(testContext(), other, assessmentConfig(base, results.Options{}))
	require.EqualError(t, err, "task 987654321 belongs to assessment "+ref+", not 00000000-0000-4000-8000-000000000001")
}

func TestCancel(t *testing.T) {
	t.Run("task only", func(t *testing.T) {
		base, doer := testConfig(t, map[string]string{"POST " + cancelPath: api("cancel.json")})
		require.NoError(t, Cancel(testContext(), target{Ref: testTarget.Ref, Task: testTarget.Task}, base))
		require.Equal(t, []string{"POST " + cancelPath}, doer.requests)
	})

	t.Run("checks the ref when platform and package are known", func(t *testing.T) {
		base, doer := testConfig(t, map[string]string{
			"GET " + statusPath:  api("assessment_pending.json"),
			"POST " + cancelPath: api("cancel.json"),
		})
		require.NoError(t, Cancel(testContext(), testTarget, base))
		require.Equal(t, []string{"GET " + statusPath, "POST " + cancelPath}, doer.requests)
	})
}

func TestSBOM(t *testing.T) {
	base, _ := testConfig(t, map[string]string{"GET " + sbomPath: api("sbom.json")})
	require.NoError(t, SBOM(testContext(), target{Ref: testTarget.Ref}, base))

	got, err := os.ReadFile(base.Output)
	require.NoError(t, err)
	want, err := os.ReadFile(api("sbom.json"))
	require.NoError(t, err)
	require.Equal(t, strings.TrimSpace(string(want)), strings.TrimSpace(string(got)), "SBOM should be written as received")
}

func TestSarif(t *testing.T) {
	results.ToolVersion = func() string { return "test" }
	t.Cleanup(func() { results.ToolVersion = version.Version })

	t.Run("matches ns run", func(t *testing.T) {
		base, _ := testConfig(t, map[string]string{
			"GET " + statusPath: api("assessment_completed.json"),
			"GET " + findings:   api("findings.json"),
		})
		require.NoError(t, Sarif(testContext(), testTarget, severity.High, base))

		got, err := os.ReadFile(base.Output)
		require.NoError(t, err)
		want, err := os.ReadFile(filepath.Join("..", "run", "testdata", "golden", "id_poll_sarif_min_severity", "results.sarif"))
		require.NoError(t, err)
		require.Equal(t, string(want), string(got))
	})

	t.Run("refuses an incomplete assessment", func(t *testing.T) {
		base, doer := testConfig(t, map[string]string{"GET " + statusPath: api("assessment_pending.json")})
		require.EqualError(t, Sarif(testContext(), testTarget, severity.Info, base), "assessment is not complete (status processing)")
		require.Zero(t, doer.count("GET "+findings))
	})
}

func TestFindingsNotReady(t *testing.T) {
	routes := map[string]string{
		"GET " + statusPath: api("assessment_completed.json"),
		"GET " + findings:   api("findings_null.json"),
	}

	t.Run("sarif refuses and writes nothing", func(t *testing.T) {
		base, _ := testConfig(t, routes)
		err := Sarif(testContext(), testTarget, severity.Info, base)
		require.EqualError(t, err, "assessment is complete but findings have not been calculated yet; try again shortly")
		require.NoFileExists(t, base.Output)
	})

	t.Run("get fails the gate after waiting", func(t *testing.T) {
		base, doer := testConfig(t, routes)
		high := severity.High
		config := assessmentConfig(base, results.Options{FailOnSeverity: &high})
		config.PollForMinutes = 5
		err := Get(testContext(), testTarget, config)
		require.EqualError(t, err, "assessment is complete but findings have not been calculated yet")
		require.Greater(t, doer.count("GET "+findings), 1, "polling should wait for findings")

		body, err := os.ReadFile(base.Output)
		require.NoError(t, err)
		require.Contains(t, string(body), `"task_status":"completed"`, "the assessment is still written")
	})
}

func TestGitHubSnapshot(t *testing.T) {
	results.ToolVersion = func() string { return "test" }
	t.Cleanup(func() { results.ToolVersion = version.Version })
	gitHub := snapshot.GitHub{SHA: "abc123", Ref: "refs/heads/main", JobID: "42"}

	t.Run("matches ns run", func(t *testing.T) {
		base, _ := testConfig(t, map[string]string{"GET " + sbomPath: api("sbom.json")})
		require.NoError(t, GitHubSnapshot(testContext(), testTarget, gitHub, base))

		got, err := os.ReadFile(base.Output)
		require.NoError(t, err)
		want, err := os.ReadFile(filepath.Join("..", "run", "testdata", "golden", "id_poll_sbom_snapshot", "snapshot.json"))
		require.NoError(t, err)
		require.Equal(t, string(want), string(got))
	})

	t.Run("default correlator needs a platform and package", func(t *testing.T) {
		base, doer := testConfig(t, nil)
		err := GitHubSnapshot(testContext(), target{Ref: testTarget.Ref, Package: "com.example.app"}, gitHub, base)
		require.ErrorContains(t, err, "--platform must be android or ios")
		err = GitHubSnapshot(testContext(), target{Ref: testTarget.Ref, Platform: "ios"}, gitHub, base)
		require.ErrorContains(t, err, "--package is required")
		require.Empty(t, doer.requests)
	})

	t.Run("explicit correlator needs neither", func(t *testing.T) {
		base, _ := testConfig(t, map[string]string{"GET " + sbomPath: api("sbom.json")})
		g := gitHub
		g.Correlator = "mine"
		require.NoError(t, GitHubSnapshot(testContext(), target{Ref: testTarget.Ref}, g, base))
		got, err := os.ReadFile(base.Output)
		require.NoError(t, err)
		require.Contains(t, string(got), `"correlator":"mine"`)
	})
}
