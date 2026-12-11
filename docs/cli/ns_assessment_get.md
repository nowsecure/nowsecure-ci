## ns assessment get

Show an assessment, optionally waiting for it to finish and gating on the results

### Synopsis

Show an assessment's current state.

With --poll-for-minutes, wait for the assessment to finish. The score and severity gates and
the artifacts (--save-findings, --save-report, --sarif-file) behave as they do for 'ns run'
and only work when the assessment has completed. If findings.json can't be written, the
command exits 1, as 'ns run package' does.

Without gates or artifacts, an assessment that is still running is printed and the command
exits 0, logging "Assessment not yet complete".

These options share their config file keys and NS_ environment variables with 'ns run'
(e.g. poll_for_minutes / NS_POLL_FOR_MINUTES, minimum_score / NS_MINIMUM_SCORE), so a value
set for 'ns run' also applies here. Flags override them.

```
ns assessment get [ref] [flags]
```

### Examples

```
# Start an assessment in one job...
ns run file app.apk --poll-for-minutes 0 -o run.json

# ...and gate on it in a later job
ns assessment get --from run.json --poll-for-minutes 60 --minimum-score 70

# Without --from
ns assessment get YOUR_ASSESSMENT_REF --task 123456 --platform android --package com.example.app
```

### Options

```
      --artifacts-dir string          directory in which to put artifacts (default ".")
      --fail-on-severity string       exit code 1 if any affected finding is at or above this severity
      --from string                   read the assessment's ref, task, platform and package from the JSON written by 'ns run'
      --github-correlator string      groups GitHub snapshots over time; GitHub keeps the latest per correlator (default nowsecure_<platform>_<package>)
      --github-job-id string          job ID for the GitHub snapshot (default $GITHUB_RUN_ID)
      --github-ref string             git ref for the GitHub snapshot, e.g. refs/heads/main (default $GITHUB_REF)
      --github-sha string             commit SHA for the GitHub snapshot (default $GITHUB_SHA)
      --github-snapshot-file string   write the SBOM as a GitHub dependency snapshot to this path, for the dependency submission API
  -h, --help                          help for get
      --minimum-score int             score threshold below which we exit code 1
      --package string                the app's package name (overrides --from)
      --platform string               the app's platform, android or ios (overrides --from)
      --poll-for-minutes int          wait up to this long for the assessment to finish; 0 reads its current state
      --sarif-file string             write affected findings as SARIF 2.1.0 to this path (e.g. for GitHub code scanning)
      --sarif-min-severity string     only include findings at or above this severity in the --sarif-file output; one of: info, low, medium, high, critical
      --save-findings                 write affected findings to <artifacts-dir>/findings.json
      --save-report                   download the assessment report PDF and write to <artifacts-dir>/report.pdf
      --save-sbom                     download the assessment's CycloneDX SBOM and write to <artifacts-dir>/sbom.cdx.json
      --task int                      the assessment's task ID (overrides --from)
```

### Options inherited from parent commands

```
      --api-host string         REST API base url (default "https://api.nowsecure.com")
      --ci-environment string   appended to the user_agent header
  -c, --config string           config file path
      --group-ref string        group uuid with which to run assessments
      --log-level string        logging level (default "info")
  -o, --output string           write  output to <file> instead of stdout.
      --output-format string    write  output in specified format. (default "json")
      --token string            auth token for REST API
      --ui-host string          UI base url (default "https://app.nowsecure.com")
  -v, --verbose                 enable verbose logging (same as --log-level debug)
```

### SEE ALSO

* [ns assessment](ns_assessment.md)	 - Get results from an existing assessment

