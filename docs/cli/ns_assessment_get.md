## ns assessment get

Show an assessment, optionally waiting for it to finish and gating on the results

### Synopsis

Show an assessment's current state.

With --poll-for-minutes, wait for the assessment to finish. The score and severity gates and
the artifacts (--save-findings, --save-report, --sarif-file) behave as they do for 'ns run'
and only work when the assessment has completed.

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
      --artifacts-dir string        directory in which to put artifacts (default ".")
      --fail-on-severity string     exit code 1 if any affected finding is at or above this severity
      --from string                 read the assessment's ref, task, platform and package from the JSON written by 'ns run'
  -h, --help                        help for get
      --minimum-score int           score threshold below which we exit code 1
      --package string              the app's package name (overrides --from)
      --platform string             the app's platform, android or ios (overrides --from)
      --poll-for-minutes int        wait up to this long for the assessment to finish; 0 reads its current state
      --sarif-file string           write affected findings as SARIF 2.1.0 to this path (e.g. for GitHub code scanning)
      --sarif-min-severity string   only include findings at or above this severity in the --sarif-file output; one of: info, low, medium, high, critical
      --save-findings               write affected findings to <artifacts-dir>/findings.json
      --save-report                 download the assessment report PDF and write to <artifacts-dir>/report.pdf
      --task int                    the assessment's task ID (overrides --from)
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

