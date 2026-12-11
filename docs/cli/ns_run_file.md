## ns run file

Upload and run an assessment for a specified binary file

```
ns run file [./file-path] [flags]
```

### Examples

```
# Common flags
ns run file ./path/to/binary \
  --group-ref YOUR_GROUP_UUID \
  --analysis-type static \
  --poll-for-minutes 30

# Run an assessment without waiting for results
ns run file ./path/to/binary \
  --group-ref YOUR_GROUP_UUID \
  --poll-for-minutes 0

# Run a full (dynamic and static) assessment
ns run file ./path/to/binary \
  --analysis-type full \
  --group-ref YOUR_GROUP_UUID \
  --poll-for-minutes 60

# Run an assessment with a score threshold
ns run file ./path/to/binary \
  --analysis-type static \
  --minimum-score 70 \
  --poll-for-minutes 60 \
  --group-ref YOUR_GROUP_UUID

# Fail on high or critical findings and save the findings, report and SARIF
ns run file ./path/to/binary \
  --group-ref YOUR_GROUP_UUID \
  --fail-on-severity high \
  --save-findings \
  --save-report \
  --sarif-file ./artifacts/results.sarif \
  --artifacts-dir ./artifacts

# Generate an SBOM and a GitHub dependency snapshot
ns run file ./path/to/binary \
  --group-ref YOUR_GROUP_UUID \
  --analysis-type sbom \
  --save-sbom \
  --github-snapshot-file ./artifacts/snapshot.json \
  --artifacts-dir ./artifacts

```

### Options

```
  -h, --help   help for file
```

### Options inherited from parent commands

```
      --analysis-type string          One of: full, static, sbom (default "full")
      --api-host string               REST API base url (default "https://api.nowsecure.com")
      --artifacts-dir string          directory in which to put artifacts (default "$PWD")
      --cancel-on-timeout             cancel the assessment if polling times out
      --ci-environment string         appended to the user_agent header
  -c, --config string                 config file path
      --fail-on-severity string       exit code 1 if any affected finding is at or above this severity
      --github-correlator string      groups GitHub snapshots over time; GitHub keeps the latest per correlator (default nowsecure_<platform>_<package>)
      --github-job-id string          job ID for the GitHub snapshot (default $GITHUB_RUN_ID)
      --github-ref string             git ref for the GitHub snapshot, e.g. refs/heads/main (default $GITHUB_REF)
      --github-sha string             commit SHA for the GitHub snapshot (default $GITHUB_SHA)
      --github-snapshot-file string   write the SBOM as a GitHub dependency snapshot to this path, for the dependency submission API
      --group-ref string              group uuid with which to run assessments
      --log-level string              logging level (default "info")
      --minimum-score int             score threshold below which we exit code 1
  -o, --output string                 write  output to <file> instead of stdout.
      --output-format string          write  output in specified format. (default "json")
      --poll-for-minutes int          polling max duration (default 60)
      --sarif-file string             write affected findings as SARIF 2.1.0 to this path (e.g. for GitHub code scanning)
      --sarif-min-severity string     only include findings at or above this severity in the --sarif-file output; one of: info, low, medium, high, critical
      --save-findings                 fetch all findings associated with an assessment and write to $PWD/findings.json
      --save-report                   download the assessment report PDF and write to $PWD/report.pdf
      --save-sbom                     download the assessment's CycloneDX SBOM and write to $PWD/sbom.cdx.json
      --token string                  auth token for REST API
      --ui-host string                UI base url (default "https://app.nowsecure.com")
  -v, --verbose                       enable verbose logging (same as --log-level debug)
```

### SEE ALSO

* [ns run](ns_run.md)	 - Run an assessment for a given application

