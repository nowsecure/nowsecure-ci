package results

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"

	"github.com/nowsecure/nowsecure-ci/internal/platformapi"
	"github.com/nowsecure/nowsecure-ci/internal/severity"
)

const (
	statusPath   = "GET /app/android/com.example.app/assessment/987654321"
	findingsPath = "GET /assessment/987654321/findings"
	task         = 987654321
)

// sequenceDoer serves each route's bodies in order, repeating the last one.
type sequenceDoer struct {
	t        *testing.T
	routes   map[string][]string
	requests map[string]int
}

func (d *sequenceDoer) Do(req *http.Request) (*http.Response, error) {
	key := req.Method + " " + req.URL.Path
	bodies, ok := d.routes[key]
	if !ok {
		d.t.Fatalf("unexpected request %s", key)
	}
	n := d.requests[key]
	d.requests[key]++
	body := bodies[min(n, len(bodies)-1)]
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(bytes.NewReader([]byte(body))),
		Header:     http.Header{"Content-Type": []string{"application/json"}},
	}, nil
}

func newClient(t *testing.T, routes map[string][]string) (platformapi.ClientWithResponsesInterface, *sequenceDoer) {
	t.Helper()
	completed, err := os.ReadFile(filepath.Join("..", "..", "cmd", "ns", "run", "testdata", "api", "assessment_completed.json"))
	require.NoError(t, err)
	if _, ok := routes[statusPath]; !ok {
		routes[statusPath] = []string{string(completed)}
	}
	doer := &sequenceDoer{t: t, routes: routes, requests: map[string]int{}}
	client, err := platformapi.ClientFromConfig(platformapi.Config{Host: "https://localhost:8080", UserAgent: "test/1.0", Token: "token"}, doer)
	require.NoError(t, err)
	return client, doer
}

func poll(ctx context.Context, client platformapi.ClientWithResponsesInterface, findings *Findings) (*platformapi.GetAppPlatformPackageAssessmentTaskResponse, error) {
	ctx = zerolog.New(io.Discard).WithContext(ctx)
	return Poll(ctx, client, time.NewTicker(10*time.Millisecond), uuid.Nil, "com.example.app", "android", task, findings)
}

func TestPollWaitsForFindings(t *testing.T) {
	client, doer := newClient(t, map[string][]string{findingsPath: {"null", "null", `[{"check_id":"c","affected":true,"severity":"high"}]`}})
	findings := NewFindings(client, task)

	resp, err := poll(context.Background(), client, findings)
	require.NoError(t, err)
	require.True(t, IsComplete(resp))
	require.Equal(t, 3, doer.requests[findingsPath])
	require.Equal(t, 1, doer.requests[statusPath], "a completed assessment isn't fetched again while waiting for findings")

	items, err := findings.Get(context.Background())
	require.NoError(t, err)
	require.Len(t, items, 1)
	require.Equal(t, 3, doer.requests[findingsPath], "findings are kept once they arrive")
}

func TestPollEmptyFindingsAreReady(t *testing.T) {
	client, doer := newClient(t, map[string][]string{findingsPath: {"[]"}})
	findings := NewFindings(client, task)

	_, err := poll(context.Background(), client, findings)
	require.NoError(t, err)
	require.Equal(t, 1, doer.requests[findingsPath])

	items, err := findings.Get(context.Background())
	require.NoError(t, err)
	require.NotNil(t, items)
	require.Empty(t, items)
}

func TestPollDeadlineWhileWaitingForFindings(t *testing.T) {
	client, _ := newClient(t, map[string][]string{findingsPath: {"null"}})
	findings := NewFindings(client, task)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	// The completed assessment comes back without a timeout error, so --cancel-on-timeout
	// doesn't cancel it.
	resp, err := poll(ctx, client, findings)
	require.NoError(t, err)
	require.True(t, IsComplete(resp))

	high := severity.High
	err = Process(context.Background(), client, Options{FailOnSeverity: &high}, resp, findings)
	require.ErrorIs(t, err, ErrFindingsNotReady)
	require.EqualError(t, err, "assessment is complete but findings have not been calculated yet")
}

func TestPollWithoutFindings(t *testing.T) {
	client, doer := newClient(t, map[string][]string{findingsPath: {"null"}})

	resp, err := poll(context.Background(), client, nil)
	require.NoError(t, err)
	require.True(t, IsComplete(resp))
	require.Zero(t, doer.requests[findingsPath])
}

func TestWriteFindingsNotReady(t *testing.T) {
	client, _ := newClient(t, map[string][]string{findingsPath: {"null"}})
	path := filepath.Join(t.TempDir(), "findings.json")

	require.NoError(t, WriteFindings(context.Background(), NewFindings(client, task), path))
	require.NoFileExists(t, path)
}

func TestAwaitFindings(t *testing.T) {
	f := &Findings{}
	high := severity.High
	require.Nil(t, Options{FindingsArtifactPath: "findings.json"}.AwaitFindings(f), "findings.json alone keeps its original behavior")
	require.Same(t, f, Options{SarifPath: "out.sarif"}.AwaitFindings(f))
	require.Same(t, f, Options{FailOnSeverity: &high}.AwaitFindings(f))
}
