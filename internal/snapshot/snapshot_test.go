package snapshot

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

var gitHub = GitHub{SHA: "abc123", Ref: "refs/heads/main", JobID: "42"}

func fixedNow() time.Time { return time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC) }

func TestConvert(t *testing.T) {
	sbom, err := os.ReadFile(filepath.Join("..", "..", "cmd", "ns", "run", "testdata", "api", "sbom.json"))
	require.NoError(t, err)

	snap, skipped, err := Convert(sbom, Params{GitHub: gitHub, Platform: "android", PackageName: "com.example.app", ToolVersion: "test", Now: fixedNow})
	require.NoError(t, err)

	require.Equal(t, 1, skipped, "the component without a purl is skipped")
	require.Equal(t, Job{Correlator: "nowsecure_android_com.example.app", ID: "42"}, snap.Job)
	require.Equal(t, "abc123", snap.SHA)
	require.Equal(t, "refs/heads/main", snap.Ref)
	require.Equal(t, Detector{Name: "NowSecure", URL: "https://www.nowsecure.com", Version: "test"}, snap.Detector)
	require.Equal(t, "2026-01-02T03:04:05Z", snap.Scanned)

	direct := func(purl string) Package { return Package{PackageURL: purl, Relationship: "direct"} }
	require.Equal(t, map[string]Manifest{
		"classes.dex": {Name: "classes.dex", Resolved: map[string]Package{
			"okhttp":                 direct("pkg:maven/com.squareup.okhttp3/okhttp@4.12.0"),
			"android.support.v4.app": direct("pkg:maven/android.support.v4/app"),
			// A second component with the same name is keyed by its purl.
			"pkg:maven/com.squareup.okhttp3/okhttp@3.14.9": direct("pkg:maven/com.squareup.okhttp3/okhttp@3.14.9"),
		}},
		"META-INF/androidx.core_core.version": {Name: "META-INF/androidx.core_core.version", Resolved: map[string]Package{
			"androidx.core:core": direct("pkg:maven/androidx.core/core@1.12.0"),
		}},
		"DebugProbesKt.bin": {Name: "DebugProbesKt.bin", Resolved: map[string]Package{
			"DebugProbesKt": direct("pkg:generic/DebugProbesKt"),
		}},
	}, snap.Manifests)
}

func TestConvertEdgeCases(t *testing.T) {
	t.Run("explicit correlator and missing timestamp", func(t *testing.T) {
		g := gitHub
		g.Correlator = "mine"
		snap, _, err := Convert([]byte(`{"components":[{"name":"a","purl":"pkg:npm/a@1"}]}`), Params{GitHub: g, PackageName: "x", Now: fixedNow})
		require.NoError(t, err)
		require.Equal(t, "mine", snap.Job.Correlator)
		require.Equal(t, "2030-01-01T00:00:00Z", snap.Scanned)
		require.Contains(t, snap.Manifests, "nowsecure-sbom", "components without a source path go in a 'nowsecure-sbom' manifest")
	})

	t.Run("not JSON", func(t *testing.T) {
		_, _, err := Convert([]byte(`<bom/>`), Params{GitHub: gitHub, Now: fixedNow})
		require.ErrorContains(t, err, "failed to read SBOM")
	})
}

func TestGitHubFromEnv(t *testing.T) {
	t.Setenv("GITHUB_SHA", "env-sha")
	t.Setenv("GITHUB_REF", "refs/heads/env")
	t.Setenv("GITHUB_RUN_ID", "99")
	t.Setenv("GITHUB_SERVER_URL", "https://github.com")
	t.Setenv("GITHUB_REPOSITORY", "acme/app")

	g := GitHubFromEnv(GitHub{Ref: "refs/tags/v1"})
	require.Equal(t, GitHub{
		SHA:     "env-sha",
		Ref:     "refs/tags/v1",
		JobID:   "99",
		HTMLURL: "https://github.com/acme/app/actions/runs/99",
	}, g)
	require.NoError(t, g.Validate())

	t.Run("html_url only for the current run", func(t *testing.T) {
		require.Empty(t, GitHubFromEnv(GitHub{JobID: "7"}).HTMLURL)
	})
}

func TestValidate(t *testing.T) {
	for _, tc := range []struct {
		g   GitHub
		err string
	}{
		{GitHub{}, "--github-sha or GITHUB_SHA"},
		{GitHub{SHA: "s"}, "--github-ref or GITHUB_REF"},
		{GitHub{SHA: "s", Ref: "r"}, "--github-job-id or GITHUB_RUN_ID"},
	} {
		require.ErrorContains(t, tc.g.Validate(), tc.err)
	}
	require.NoError(t, GitHub{SHA: "s", Ref: "r", JobID: "1"}.Validate())
}
