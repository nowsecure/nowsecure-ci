// Package snapshot converts a CycloneDX SBOM into a GitHub dependency snapshot, for upload to
// the dependency submission API (POST /repos/{owner}/{repo}/dependency-graph/snapshots).
package snapshot

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

type Snapshot struct {
	Version   int                 `json:"version"`
	Job       Job                 `json:"job"`
	SHA       string              `json:"sha"`
	Ref       string              `json:"ref"`
	Detector  Detector            `json:"detector"`
	Scanned   string              `json:"scanned"`
	Manifests map[string]Manifest `json:"manifests"`
}

type Job struct {
	Correlator string `json:"correlator"`
	ID         string `json:"id"`
	HTMLURL    string `json:"html_url,omitempty"`
}

type Detector struct {
	Name    string `json:"name"`
	URL     string `json:"url"`
	Version string `json:"version"`
}

type Manifest struct {
	Name     string             `json:"name"`
	Resolved map[string]Package `json:"resolved"`
}

type Package struct {
	PackageURL   string `json:"package_url"`
	Relationship string `json:"relationship"`
}

// GitHub identifies the commit and job a snapshot belongs to.
type GitHub struct {
	SHA   string
	Ref   string
	JobID string
	// Correlator groups snapshots over time; GitHub keeps only the latest per correlator.
	// When empty, DefaultCorrelator is used.
	Correlator string
	HTMLURL    string
}

// GitHubFromEnv fills in any empty field from the GitHub Actions environment variables.
func GitHubFromEnv(g GitHub) GitHub {
	orEnv := func(v, key string) string {
		if v != "" {
			return v
		}
		return os.Getenv(key)
	}
	g.SHA = orEnv(g.SHA, "GITHUB_SHA")
	g.Ref = orEnv(g.Ref, "GITHUB_REF")
	g.JobID = orEnv(g.JobID, "GITHUB_RUN_ID")
	if server, repo, run := os.Getenv("GITHUB_SERVER_URL"), os.Getenv("GITHUB_REPOSITORY"), os.Getenv("GITHUB_RUN_ID"); server != "" && repo != "" && run != "" && run == g.JobID {
		g.HTMLURL = fmt.Sprintf("%s/%s/actions/runs/%s", server, repo, run)
	}
	return g
}

// Validate reports the first missing field, naming the flag and environment variable that set it.
func (g GitHub) Validate() error {
	switch {
	case g.SHA == "":
		return errors.New("a commit SHA is required for the GitHub snapshot: set --github-sha or GITHUB_SHA")
	case g.Ref == "":
		return errors.New("a git ref is required for the GitHub snapshot: set --github-ref or GITHUB_REF")
	case g.JobID == "":
		return errors.New("a job ID is required for the GitHub snapshot: set --github-job-id or GITHUB_RUN_ID")
	}
	return nil
}

// DefaultCorrelator identifies the app rather than the job that submitted it, so builds of the
// same app replace each other's snapshot however the workflow is split into jobs, while the
// Android and iOS builds of one package (e.g. legs of a matrix job) are kept apart.
func DefaultCorrelator(platform, packageName string) string {
	return "nowsecure_" + platform + "_" + packageName
}

type Params struct {
	GitHub      GitHub
	Platform    string
	PackageName string
	ToolVersion string
	// Now is used for "scanned" when the SBOM has no timestamp.
	Now func() time.Time
}

type cycloneDX struct {
	Metadata struct {
		Timestamp string `json:"timestamp"`
	} `json:"metadata"`
	Components []struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		Purl        string `json:"purl"`
	} `json:"components"`
}

// Convert builds a snapshot with one manifest per source path inside the app (the component's
// description, e.g. "classes.dex"). The SBOM doesn't record which components depend on which,
// so every package is "direct". Components without a package URL are skipped and counted.
func Convert(sbom []byte, p Params) (Snapshot, int, error) {
	var bom cycloneDX
	if err := json.Unmarshal(sbom, &bom); err != nil {
		return Snapshot{}, 0, fmt.Errorf("failed to read SBOM: %w", err)
	}

	scanned := bom.Metadata.Timestamp
	if t, err := time.Parse(time.RFC3339, scanned); err == nil {
		scanned = t.UTC().Format(time.RFC3339)
	} else {
		scanned = p.Now().UTC().Format(time.RFC3339)
	}

	manifests := map[string]Manifest{}
	skipped := 0
	for _, c := range bom.Components {
		if c.Purl == "" {
			skipped++
			continue
		}

		source := strings.TrimPrefix(c.Description, "/")
		if source == "" {
			source = "nowsecure-sbom"
		}
		m, ok := manifests[source]
		if !ok {
			m = Manifest{Name: source, Resolved: map[string]Package{}}
			manifests[source] = m
		}

		key := c.Name
		if _, taken := m.Resolved[key]; taken || key == "" {
			key = c.Purl
		}
		m.Resolved[key] = Package{PackageURL: c.Purl, Relationship: "direct"}
	}

	correlator := p.GitHub.Correlator
	if correlator == "" {
		correlator = DefaultCorrelator(p.Platform, p.PackageName)
	}

	return Snapshot{
		Version: 0,
		Job: Job{
			Correlator: correlator,
			ID:         p.GitHub.JobID,
			HTMLURL:    p.GitHub.HTMLURL,
		},
		SHA: p.GitHub.SHA,
		Ref: p.GitHub.Ref,
		Detector: Detector{
			Name:    "NowSecure",
			URL:     "https://www.nowsecure.com",
			Version: p.ToolVersion,
		},
		Scanned:   scanned,
		Manifests: manifests,
	}, skipped, nil
}
