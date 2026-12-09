## ns assessment sarif

Write an assessment's affected findings as SARIF 2.1.0

### Synopsis

Write an assessment's affected findings as SARIF 2.1.0, for example for GitHub code scanning.

The assessment must be complete: code scanning closes any alert missing from an upload, so a
partial set of findings would close real alerts.

```
ns assessment sarif [ref] [flags]
```

### Examples

```
ns assessment sarif --from run.json -o results.sarif
ns assessment sarif YOUR_ASSESSMENT_REF --task 123456 --platform android --package com.example.app -o results.sarif
```

### Options

```
      --from string                 read the assessment's ref, task, platform and package from the JSON written by 'ns run'
  -h, --help                        help for sarif
      --package string              the app's package name (overrides --from)
      --platform string             the app's platform, android or ios (overrides --from)
      --sarif-min-severity string   only include findings at or above this severity; one of: info, low, medium, high, critical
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

* [ns assessment](ns_assessment.md)	 - Work with an existing assessment

