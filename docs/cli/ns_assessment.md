## ns assessment

Get results from an existing assessment

### Synopsis

Work with an existing assessment: check its status, wait for it to finish, fail the
pipeline if the score or findings don't meet a threshold, download its SBOM or SARIF,
or cancel it.

Useful when one job starts an assessment with 'ns run ... --poll-for-minutes 0' and a
later job checks its results.

### Options

```
  -h, --help   help for assessment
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
* [ns assessment cancel](ns_assessment_cancel.md)	 - Cancel an assessment
* [ns assessment get](ns_assessment_get.md)	 - Show an assessment, optionally waiting for it to finish and gating on the results
* [ns assessment github-snapshot](ns_assessment_github-snapshot.md)	 - Write an assessment's SBOM as a GitHub dependency snapshot
* [ns assessment sarif](ns_assessment_sarif.md)	 - Write an assessment's affected findings as SARIF 2.1.0
* [ns assessment sbom](ns_assessment_sbom.md)	 - Download an assessment's SBOM as CycloneDX JSON

