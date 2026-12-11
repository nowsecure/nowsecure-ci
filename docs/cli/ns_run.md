## ns run

Run an assessment for a given application

### Options

```
      --analysis-type string          One of: full, static, sbom (default "full")
      --artifacts-dir string          directory in which to put artifacts (default "$PWD")
      --cancel-on-timeout             cancel the assessment if polling times out
      --fail-on-severity string       exit code 1 if any affected finding is at or above this severity
      --github-correlator string      groups GitHub snapshots over time; GitHub keeps the latest per correlator (default nowsecure_<platform>_<package>)
      --github-job-id string          job ID for the GitHub snapshot (default $GITHUB_RUN_ID)
      --github-ref string             git ref for the GitHub snapshot, e.g. refs/heads/main (default $GITHUB_REF)
      --github-sha string             commit SHA for the GitHub snapshot (default $GITHUB_SHA)
      --github-snapshot-file string   write the SBOM as a GitHub dependency snapshot to this path, for the dependency submission API
  -h, --help                          help for run
      --minimum-score int             score threshold below which we exit code 1
      --poll-for-minutes int          polling max duration (default 60)
      --sarif-file string             write affected findings as SARIF 2.1.0 to this path (e.g. for GitHub code scanning)
      --sarif-min-severity string     only include findings at or above this severity in the --sarif-file output; one of: info, low, medium, high, critical
      --save-findings                 fetch all findings associated with an assessment and write to $PWD/findings.json
      --save-report                   download the assessment report PDF and write to $PWD/report.pdf
      --save-sbom                     download the assessment's CycloneDX SBOM and write to $PWD/sbom.cdx.json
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

* [ns](ns.md)	 - NowSecure command line tool to interact with NowSecure Platform
* [ns run file](ns_run_file.md)	 - Upload and run an assessment for a specified binary file
* [ns run id](ns_run_id.md)	 - Run an assessment for a pre-existing app by specifying app-id
* [ns run package](ns_run_package.md)	 - Run an assessment for a pre-existing app by specifying package and platform

