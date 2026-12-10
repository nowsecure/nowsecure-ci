## ns assessment cancel

Cancel an assessment

### Synopsis

Cancel an assessment.

Needs the assessment's task ID. When the platform and package are also known (for example
from --from), the task is first checked against the ref.

```
ns assessment cancel [ref] [flags]
```

### Examples

```
ns assessment cancel --from run.json
ns assessment cancel YOUR_ASSESSMENT_REF --task 123456
```

### Options

```
      --from string       read the assessment's ref, task, platform and package from the JSON written by 'ns run'
  -h, --help              help for cancel
      --package string    the app's package name; with --platform, checks the task against the ref
      --platform string   the app's platform, android or ios; with --package, checks the task against the ref
      --task int          the assessment's task ID (overrides --from)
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

