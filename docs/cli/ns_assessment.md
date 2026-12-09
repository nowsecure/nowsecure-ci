## ns assessment

Work with an existing assessment

### Synopsis

Work with an existing assessment, for example to gate a pipeline on an assessment that
an earlier job started with 'ns run ... --poll-for-minutes 0'.

Identify the assessment by its ref, or with --from pointing at the JSON that 'ns run' wrote.
Some commands also need the assessment's task ID, platform and package; --from supplies
these, or pass --task, --platform and --package.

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
* [ns assessment sarif](ns_assessment_sarif.md)	 - Write an assessment's affected findings as SARIF 2.1.0
* [ns assessment sbom](ns_assessment_sbom.md)	 - Download an assessment's SBOM as CycloneDX JSON

