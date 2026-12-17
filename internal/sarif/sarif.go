// Package sarif converts NowSecure findings into a SARIF 2.1.0 log for code scanning tools
// such as GitHub code scanning.
//
// Code scanning closes any alert missing from the next upload, so callers must pass the
// complete set of findings for an assessment, filtered the same way on every run. Rule IDs
// and fingerprints depend only on the platform, package and check ID, never on the
// assessment, so the same finding matches across runs.
package sarif

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/nowsecure/nowsecure-ci/internal/platformapi"
	"github.com/nowsecure/nowsecure-ci/internal/severity"
)

const (
	schemaURI      = "https://json.schemastore.org/sarif-2.1.0.json"
	informationURI = "https://www.nowsecure.com"
	fingerprintKey = "nowsecure/v1"
	// NowSecure findings come from analyzing the binary, so there is no source location.
	// Code scanning requires one, so every result points at this placeholder.
	placeholderURI = "Unknown"
)

type Log struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []Run  `json:"runs"`
}

type Run struct {
	Tool    Tool     `json:"tool"`
	Results []Result `json:"results"`
}

type Tool struct {
	Driver Driver `json:"driver"`
}

type Driver struct {
	Name           string `json:"name"`
	InformationURI string `json:"informationUri"`
	Version        string `json:"version,omitempty"`
	Rules          []Rule `json:"rules"`
}

type Rule struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name,omitempty"`
	ShortDescription     Text           `json:"shortDescription"`
	FullDescription      *Text          `json:"fullDescription,omitempty"`
	Help                 *Markdown      `json:"help,omitempty"`
	DefaultConfiguration Configuration  `json:"defaultConfiguration"`
	Properties           RuleProperties `json:"properties"`
}

type Text struct {
	Text string `json:"text"`
}

type Markdown struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown"`
}

type Configuration struct {
	Level string `json:"level"`
}

type RuleProperties struct {
	Tags             []string `json:"tags"`
	SecuritySeverity string   `json:"security-severity"`
	Precision        string   `json:"precision"`
}

type Result struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             Text              `json:"message"`
	Locations           []Location        `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
}

type Location struct {
	PhysicalLocation PhysicalLocation `json:"physicalLocation"`
}

type PhysicalLocation struct {
	ArtifactLocation ArtifactLocation `json:"artifactLocation"`
	Region           Region           `json:"region"`
}

type ArtifactLocation struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId"`
}

type Region struct {
	StartLine int `json:"startLine"`
}

type Params struct {
	Platform    string
	PackageName string
	ToolVersion string
	// MinSeverity drops findings below this level. Use severity.Info to keep everything.
	MinSeverity severity.Level
}

// Convert builds a SARIF log from the affected findings at or above p.MinSeverity.
// Rules and results are sorted by check ID so that output is stable between runs.
func Convert(findings []platformapi.GetAssessmentTaskFindings_2XX_Item, p Params) Log {
	kept := make([]platformapi.GetAssessmentTaskFindings_2XX_Item, 0, len(findings))
	for _, f := range findings {
		if f.Affected && severity.Of(f.Severity) >= p.MinSeverity {
			kept = append(kept, f)
		}
	}
	sort.SliceStable(kept, func(i, j int) bool { return kept[i].CheckId < kept[j].CheckId })

	rules := []Rule{}
	results := []Result{}
	seen := map[string]bool{}
	for _, f := range kept {
		id := ruleID(f.CheckId)
		level := sarifLevel(severity.Of(f.Severity))
		if !seen[id] {
			seen[id] = true
			rules = append(rules, rule(id, level, f))
		}
		results = append(results, Result{
			RuleID:  id,
			Level:   level,
			Message: Text{Text: f.Title},
			Locations: []Location{{PhysicalLocation: PhysicalLocation{
				ArtifactLocation: ArtifactLocation{URI: placeholderURI, URIBaseID: "%SRCROOT%"},
				Region:           Region{StartLine: 1},
			}}},
			PartialFingerprints: map[string]string{fingerprintKey: fingerprint(p.Platform, p.PackageName, f.CheckId)},
		})
	}

	return Log{
		Schema:  schemaURI,
		Version: "2.1.0",
		Runs: []Run{{
			Tool: Tool{Driver: Driver{
				Name:           "NowSecure",
				InformationURI: informationURI,
				Version:        p.ToolVersion,
				Rules:          rules,
			}},
			Results: results,
		}},
	}
}

func ruleID(checkID string) string {
	return "nowsecure/" + checkID
}

func fingerprint(platform, packageName, checkID string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{platform, packageName, checkID}, "/")))
	return hex.EncodeToString(sum[:])
}

func rule(id, level string, f platformapi.GetAssessmentTaskFindings_2XX_Item) Rule {
	r := Rule{
		ID:                   id,
		Name:                 f.CheckId,
		ShortDescription:     Text{Text: f.Title},
		DefaultConfiguration: Configuration{Level: level},
		Properties: RuleProperties{
			Tags:             tags(f),
			SecuritySeverity: securitySeverity(f),
			Precision:        "high",
		},
	}

	if f.Description != nil && *f.Description != "" {
		r.FullDescription = &Text{Text: *f.Description}
	}

	if help := helpMarkdown(f); help != "" {
		r.Help = &Markdown{Text: help, Markdown: help}
	}

	return r
}

func tags(f platformapi.GetAssessmentTaskFindings_2XX_Item) []string {
	t := []string{"security"}
	if f.Category != nil && *f.Category != "" {
		t = append(t, *f.Category)
	}
	return t
}

func helpMarkdown(f platformapi.GetAssessmentTaskFindings_2XX_Item) string {
	var sections []string
	if f.Description != nil && *f.Description != "" {
		sections = append(sections, "## Description\n\n"+*f.Description)
	}
	if f.Recommendations.Developer != nil && *f.Recommendations.Developer != "" {
		sections = append(sections, "## Recommendation\n\n"+*f.Recommendations.Developer)
	}
	if f.Regulations != nil {
		var links []string
		for _, reg := range *f.Regulations {
			for _, l := range reg.Links {
				if l.Url != nil && *l.Url != "" {
					links = append(links, fmt.Sprintf("- [%s %s](%s)", reg.Type, l.Id, *l.Url))
				} else {
					links = append(links, fmt.Sprintf("- %s %s", reg.Type, l.Id))
				}
			}
		}
		if len(links) > 0 {
			sections = append(sections, "## Regulations\n\n"+strings.Join(links, "\n"))
		}
	}
	return strings.Join(sections, "\n\n")
}

func sarifLevel(l severity.Level) string {
	switch l {
	case severity.Critical, severity.High:
		return "error"
	case severity.Medium:
		return "warning"
	default:
		return "note"
	}
}

// securitySeverity is the 0.0-10.0 score code scanning uses to label alerts as critical,
// high, medium or low. Prefer the finding's CVSS score, otherwise use a value inside the
// band that matches its NowSecure severity.
func securitySeverity(f platformapi.GetAssessmentTaskFindings_2XX_Item) string {
	if f.Cvss != nil && *f.Cvss > 0 {
		return fmt.Sprintf("%.1f", *f.Cvss)
	}
	switch severity.Of(f.Severity) {
	case severity.Critical:
		return "9.5"
	case severity.High:
		return "8.0"
	case severity.Medium:
		return "5.5"
	case severity.Low:
		return "2.0"
	default:
		return "0.0"
	}
}
