package run

import (
	"bytes"
	"context"
	"flag"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"

	"github.com/nowsecure/nowsecure-ci/cmd/ns/version"
	"github.com/nowsecure/nowsecure-ci/internal"
	"github.com/nowsecure/nowsecure-ci/internal/platformapi"
	"github.com/nowsecure/nowsecure-ci/internal/results"
	"github.com/nowsecure/nowsecure-ci/internal/severity"
	"github.com/nowsecure/nowsecure-ci/internal/snapshot"
)

// Customers parse the JSON nowsecure-ci writes, so these tests pin stdout, findings.json and
// error text byte for byte. Regenerate with `go test ./cmd/ns/run -run TestGolden -update` and
// review the diff: any change to an existing golden file is a breaking change.
var update = flag.Bool("update", false, "rewrite golden files")

type fixtureRoute struct {
	method  string
	path    string
	fixture string
}

// fixtureDoer serves testdata/api fixtures by exact method and path.
type fixtureDoer struct {
	t        *testing.T
	routes   []fixtureRoute
	requests []string
}

func (d *fixtureDoer) Do(req *http.Request) (*http.Response, error) {
	d.requests = append(d.requests, req.Method+" "+req.URL.Path)
	for _, r := range d.routes {
		if r.method == req.Method && r.path == req.URL.Path {
			body, err := os.ReadFile(filepath.Join("testdata", "api", r.fixture))
			require.NoError(d.t, err)
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewReader(body)),
				Header:     http.Header{"Content-Type": []string{"application/json"}},
			}, nil
		}
	}
	d.t.Fatalf("unexpected request %s %s", req.Method, req.URL.Path)
	return nil, nil
}

func goldenConfig(t *testing.T, doer platformapi.HttpRequestDoer, dir string) *internal.RunConfig {
	client, err := platformapi.ClientFromConfig(platformapi.Config{
		Host:      "https://localhost:8080",
		UserAgent: "test/1.0",
		Token:     "token",
	}, doer)
	require.NoError(t, err)

	config := GetTestConfig(t, nil)
	config.PlatformClient = client
	config.Output = filepath.Join(dir, "stdout.json")
	return config
}

func assertGolden(t *testing.T, name, file string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", "golden", name, file)
	if *update {
		require.NoError(t, os.MkdirAll(filepath.Dir(path), os.ModePerm))
		//nolint:gosec // path is built from test case names, not external input
		require.NoError(t, os.WriteFile(path, got, 0o600))
		return
	}
	want, err := os.ReadFile(path)
	require.NoError(t, err, "missing golden file; run with -update")
	require.Equal(t, string(want), string(got))
}

func TestGolden(t *testing.T) {
	results.ToolVersion = func() string { return "test" }
	t.Cleanup(func() { results.ToolVersion = version.Version })

	const (
		packageName = "com.example.app"
		assessment  = "/app/android/com.example.app/assessment"
		task        = assessment + "/987654321"
		findings    = "/assessment/987654321/findings"
		cancel      = task + "/cancel"
		reportPDF   = "/assessment/7f7e7d7c-7b7a-4978-b776-757473727170/report.pdf"
		cyclonedx   = "/assessment/7f7e7d7c-7b7a-4978-b776-757473727170/cyclonedx"
	)
	high := severity.High
	appID := uuid.MustParse("5d3c2b1a-0f9e-4d8c-b7a6-958473625140")

	apk, err := os.CreateTemp(t.TempDir(), "*.apk")
	require.NoError(t, err)
	require.NoError(t, apk.Close())

	cases := []struct {
		name         string
		routes       []fixtureRoute
		poll         bool
		saveFindings bool
		minimumScore int
		// Phase 1 options. Cases that set none of these pin pre-existing behavior.
		sarif           bool
		minSeverity     severity.Level
		failOnSeverity  *severity.Level
		saveReport      bool
		cancelOnTimeout bool
		// findingsNotReady cases poll for findings until the deadline.
		findingsNotReady bool
		// Phase 3 options.
		saveSBOM       bool
		gitHubSnapshot bool
		run            func(ctx context.Context, config *internal.RunConfig) error
	}{
		{
			name:   "file_no_poll",
			routes: []fixtureRoute{{http.MethodPost, "/build", "build.json"}},
			run:    func(ctx context.Context, c *internal.RunConfig) error { return ByFile(ctx, apk.Name(), c) },
		},
		{
			name: "file_poll_findings",
			routes: []fixtureRoute{
				{http.MethodPost, "/build", "build.json"},
				{http.MethodGet, task, "assessment_completed.json"},
				{http.MethodGet, findings, "findings.json"},
			},
			poll:         true,
			saveFindings: true,
			run:          func(ctx context.Context, c *internal.RunConfig) error { return ByFile(ctx, apk.Name(), c) },
		},
		{
			name: "file_poll_failed",
			routes: []fixtureRoute{
				{http.MethodPost, "/build", "build.json"},
				{http.MethodGet, task, "assessment_failed.json"},
			},
			poll: true,
			run:  func(ctx context.Context, c *internal.RunConfig) error { return ByFile(ctx, apk.Name(), c) },
		},
		{
			name: "id_poll_below_minimum",
			routes: []fixtureRoute{
				{http.MethodGet, "/app", "applist.json"},
				{http.MethodPost, assessment, "build.json"},
				{http.MethodGet, task, "assessment_low_score.json"},
			},
			poll:         true,
			minimumScore: 50,
			run:          func(ctx context.Context, c *internal.RunConfig) error { return ByID(ctx, appID, c) },
		},
		{
			name:   "package_no_poll",
			routes: []fixtureRoute{{http.MethodPost, assessment, "build.json"}},
			run:    func(ctx context.Context, c *internal.RunConfig) error { return ByPackage(ctx, packageName, c) },
		},
		{
			name: "package_poll_findings",
			routes: []fixtureRoute{
				{http.MethodPost, assessment, "build.json"},
				{http.MethodGet, task, "assessment_completed.json"},
				{http.MethodGet, findings, "findings.json"},
			},
			poll:         true,
			saveFindings: true,
			minimumScore: 85,
			run:          func(ctx context.Context, c *internal.RunConfig) error { return ByPackage(ctx, packageName, c) },
		},
		{
			name: "file_poll_sarif_reports",
			routes: []fixtureRoute{
				{http.MethodPost, "/build", "build.json"},
				{http.MethodGet, task, "assessment_completed.json"},
				{http.MethodGet, reportPDF, "report.pdf"},
				{http.MethodGet, findings, "findings.json"},
			},
			poll:       true,
			sarif:      true,
			saveReport: true,
			run:        func(ctx context.Context, c *internal.RunConfig) error { return ByFile(ctx, apk.Name(), c) },
		},
		{
			name: "id_poll_sarif_min_severity",
			routes: []fixtureRoute{
				{http.MethodGet, "/app", "applist.json"},
				{http.MethodPost, assessment, "build.json"},
				{http.MethodGet, task, "assessment_completed.json"},
				{http.MethodGet, findings, "findings.json"},
			},
			poll:        true,
			sarif:       true,
			minSeverity: severity.High,
			run:         func(ctx context.Context, c *internal.RunConfig) error { return ByID(ctx, appID, c) },
		},
		{
			name: "package_poll_fail_on_severity",
			routes: []fixtureRoute{
				{http.MethodPost, assessment, "build.json"},
				{http.MethodGet, task, "assessment_completed.json"},
				{http.MethodGet, findings, "findings.json"},
			},
			poll:           true,
			failOnSeverity: &high,
			run:            func(ctx context.Context, c *internal.RunConfig) error { return ByPackage(ctx, packageName, c) },
		},
		{
			name: "id_poll_score_and_severity_fail",
			routes: []fixtureRoute{
				{http.MethodGet, "/app", "applist.json"},
				{http.MethodPost, assessment, "build.json"},
				{http.MethodGet, task, "assessment_low_score.json"},
				{http.MethodGet, findings, "findings.json"},
			},
			poll:           true,
			minimumScore:   50,
			failOnSeverity: &high,
			run:            func(ctx context.Context, c *internal.RunConfig) error { return ByID(ctx, appID, c) },
		},
		{
			name: "package_poll_null_findings",
			routes: []fixtureRoute{
				{http.MethodPost, assessment, "build.json"},
				{http.MethodGet, task, "assessment_completed.json"},
				{http.MethodGet, findings, "findings_null.json"},
			},
			poll:             true,
			failOnSeverity:   &high,
			cancelOnTimeout:  true,
			findingsNotReady: true,
			run:              func(ctx context.Context, c *internal.RunConfig) error { return ByPackage(ctx, packageName, c) },
		},
		{
			name: "package_poll_findings_sarif_gate",
			routes: []fixtureRoute{
				{http.MethodPost, assessment, "build.json"},
				{http.MethodGet, task, "assessment_completed.json"},
				{http.MethodGet, findings, "findings.json"},
			},
			poll:           true,
			saveFindings:   true,
			sarif:          true,
			failOnSeverity: &high,
			run:            func(ctx context.Context, c *internal.RunConfig) error { return ByPackage(ctx, packageName, c) },
		},
		{
			name: "id_poll_sbom_snapshot",
			routes: []fixtureRoute{
				{http.MethodGet, "/app", "applist.json"},
				{http.MethodPost, assessment, "build.json"},
				{http.MethodGet, task, "assessment_completed.json"},
				{http.MethodGet, cyclonedx, "sbom.json"},
			},
			poll:           true,
			saveSBOM:       true,
			gitHubSnapshot: true,
			run:            func(ctx context.Context, c *internal.RunConfig) error { return ByID(ctx, appID, c) },
		},
		{
			name: "package_poll_timeout_cancel",
			routes: []fixtureRoute{
				{http.MethodPost, assessment, "build.json"},
				{http.MethodGet, task, "assessment_pending.json"},
				{http.MethodPost, cancel, "cancel.json"},
			},
			poll:            true,
			cancelOnTimeout: true,
			run:             func(ctx context.Context, c *internal.RunConfig) error { return ByPackage(ctx, packageName, c) },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			doer := &fixtureDoer{t: t, routes: tc.routes}
			config := goldenConfig(t, doer, dir)
			config.MinimumScore = tc.minimumScore
			if tc.poll {
				config.PollForMinutes = 1
			}
			if tc.saveFindings {
				config.FindingsArtifactPath = filepath.Join(dir, "findings.json")
			}
			if tc.sarif {
				config.SarifPath = filepath.Join(dir, "out", "results.sarif")
			}
			config.SarifMinSeverity = tc.minSeverity
			config.FailOnSeverity = tc.failOnSeverity
			config.SaveReport = tc.saveReport
			config.ArtifactsDir = dir
			config.CancelOnTimeout = tc.cancelOnTimeout
			config.SaveSBOM = tc.saveSBOM
			if tc.gitHubSnapshot {
				config.GitHubSnapshotPath = filepath.Join(dir, "out", "snapshot.json")
				config.GitHub = snapshot.GitHub{SHA: "abc123", Ref: "refs/heads/main", JobID: "42"}
			}

			ctx := zerolog.New(io.Discard).WithContext(context.Background())
			runErr := tc.run(ctx, config)

			errText := ""
			if runErr != nil {
				errText = strings.TrimSpace(runErr.Error()) + "\n"
			}
			assertGolden(t, tc.name, "error.txt", []byte(errText))

			stdout, err := os.ReadFile(config.Output)
			require.NoError(t, err)
			assertGolden(t, tc.name, "stdout.json", stdout)

			if tc.saveFindings {
				got, err := os.ReadFile(config.FindingsArtifactPath)
				require.NoError(t, err)
				assertGolden(t, tc.name, "findings.json", got)
			}

			if tc.sarif {
				got, err := os.ReadFile(config.SarifPath)
				require.NoError(t, err)
				assertGolden(t, tc.name, "results.sarif", got)
			}

			if tc.saveReport {
				got, err := os.ReadFile(filepath.Join(dir, "report.pdf"))
				require.NoError(t, err)
				want, err := os.ReadFile(filepath.Join("testdata", "api", "report.pdf"))
				require.NoError(t, err)
				require.Equal(t, want, got, "report.pdf should be saved byte for byte")
			}

			if tc.saveSBOM {
				got, err := os.ReadFile(filepath.Join(dir, "sbom.cdx.json"))
				require.NoError(t, err)
				want, err := os.ReadFile(filepath.Join("testdata", "api", "sbom.json"))
				require.NoError(t, err)
				require.Equal(t, string(want), string(got), "sbom.cdx.json should be saved as received")
			}

			if tc.gitHubSnapshot {
				got, err := os.ReadFile(config.GitHubSnapshotPath)
				require.NoError(t, err)
				assertGolden(t, tc.name, "snapshot.json", got)
			}

			findingsRequests := 0
			for _, r := range doer.requests {
				if r == http.MethodGet+" "+findings {
					findingsRequests++
				}
			}
			if tc.findingsNotReady {
				require.Greater(t, findingsRequests, 1, "polling should wait for findings")
				require.NotContains(t, doer.requests, http.MethodPost+" "+cancel, "a completed assessment should not be canceled")
			} else {
				require.LessOrEqual(t, findingsRequests, 1, "findings should be fetched at most once")
			}

			if tc.cancelOnTimeout && !tc.findingsNotReady {
				require.Contains(t, doer.requests, http.MethodPost+" "+cancel, "assessment should be canceled")
			}
		})
	}
}
