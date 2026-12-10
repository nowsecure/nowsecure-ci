## ns assessment sbom

Download an assessment's SBOM as CycloneDX JSON

```
ns assessment sbom [ref] [flags]
```

### Examples

```
ns assessment sbom YOUR_ASSESSMENT_REF -o sbom.cdx.json
ns assessment sbom --from run.json -o sbom.cdx.json
```

### Options

```
      --from string   read the assessment's ref, task, platform and package from the JSON written by 'ns run'
  -h, --help          help for sbom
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

