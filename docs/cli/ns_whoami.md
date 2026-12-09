## ns whoami

Show the user and organization that the API token belongs to

### Synopsis

Show the user and organization that the API token belongs to.

Useful for checking that a pipeline is using the intended token.

```
ns whoami [flags]
```

### Examples

```
ns whoami
NS_TOKEN=... ns whoami -o identity.json
```

### Options

```
  -h, --help   help for whoami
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

