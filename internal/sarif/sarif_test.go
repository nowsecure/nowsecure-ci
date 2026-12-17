package sarif

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nowsecure/nowsecure-ci/internal/platformapi"
	"github.com/nowsecure/nowsecure-ci/internal/severity"
)

func finding(checkID, sev string, affected bool) platformapi.GetAssessmentTaskFindings_2XX_Item {
	return platformapi.GetAssessmentTaskFindings_2XX_Item{CheckId: checkID, Severity: sev, Affected: affected, Title: checkID}
}

func params() Params {
	return Params{Platform: "android", PackageName: "com.example.app", ToolVersion: "1.0.0"}
}

func TestConvertKeepsOnlyAffected(t *testing.T) {
	log := Convert([]platformapi.GetAssessmentTaskFindings_2XX_Item{
		finding("b", "high", true),
		finding("a", "low", true),
		finding("c", "critical", false),
	}, params())

	run := log.Runs[0]
	require.Len(t, run.Results, 2)
	assert.Equal(t, "nowsecure/a", run.Results[0].RuleID, "results are sorted by check ID")
	assert.Equal(t, "nowsecure/b", run.Results[1].RuleID)
	assert.Equal(t, "note", run.Results[0].Level)
	assert.Equal(t, "error", run.Results[1].Level)
	require.Len(t, run.Tool.Driver.Rules, 2)
}

func TestConvertMinSeverity(t *testing.T) {
	p := params()
	p.MinSeverity = severity.High
	log := Convert([]platformapi.GetAssessmentTaskFindings_2XX_Item{
		finding("crit", "critical", true),
		finding("high", "high", true),
		finding("med", "medium", true),
	}, p)

	var ids []string
	for _, r := range log.Runs[0].Results {
		ids = append(ids, r.RuleID)
	}
	assert.Equal(t, []string{"nowsecure/crit", "nowsecure/high"}, ids)
}

// Code scanning matches alerts across uploads by rule ID and fingerprint, so both must depend
// only on the app and check, not on input order or the assessment.
func TestConvertIsStable(t *testing.T) {
	a := Convert([]platformapi.GetAssessmentTaskFindings_2XX_Item{finding("x", "high", true), finding("y", "low", true)}, params())
	b := Convert([]platformapi.GetAssessmentTaskFindings_2XX_Item{finding("y", "low", true), finding("x", "high", true)}, params())
	assert.Equal(t, a, b)

	other := params()
	other.PackageName = "com.example.other"
	c := Convert([]platformapi.GetAssessmentTaskFindings_2XX_Item{finding("x", "high", true)}, other)
	assert.NotEqual(t, a.Runs[0].Results[0].PartialFingerprints, c.Runs[0].Results[0].PartialFingerprints)
}

func TestConvertEmptyHasArrays(t *testing.T) {
	out, err := json.Marshal(Convert(nil, params()))
	require.NoError(t, err)
	assert.Contains(t, string(out), `"results":[]`)
	assert.Contains(t, string(out), `"rules":[]`)
}

func TestSecuritySeverity(t *testing.T) {
	cvss := float32(9.8)
	f := finding("x", "low", true)
	f.Cvss = &cvss
	assert.Equal(t, "9.8", securitySeverity(f), "CVSS wins over the NowSecure severity")
	assert.Equal(t, "8.0", securitySeverity(finding("x", "high", true)))
}
