## ns

NowSecure command line tool to interact with NowSecure Platform

### Options

```
      --api-host string         REST API base url (default "https://api.nowsecure.com")
      --ci-environment string   appended to the user_agent header
  -c, --config string           config file path
      --group-ref string        group uuid with which to run assessments
  -h, --help                    help for ns
      --log-level string        logging level (default "info")
  -o, --output string           write  output to <file> instead of stdout.
      --output-format string    write  output in specified format. (default "json")
      --token string            auth token for REST API
      --ui-host string          UI base url (default "https://app.nowsecure.com")
  -v, --verbose                 enable verbose logging (same as --log-level debug)
```

### SEE ALSO

* [ns cancel](ns_cancel.md)	 - Cancel an existing assessment
* [ns completion](ns_completion.md)	 - Generate the autocompletion script for the specified shell
* [ns get](ns_get.md)	 - Get an existing assessment or its results
* [ns run](ns_run.md)	 - Run an assessment for a given application
* [ns whoami](ns_whoami.md)	 - Show the user and organization that the API token belongs to

