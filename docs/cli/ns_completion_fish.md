## ns completion fish

Generate the autocompletion script for fish

### Synopsis

Generate the autocompletion script for the fish shell.

To load completions in your current shell session:

	ns completion fish | source

To load completions for every new session, execute once:

	ns completion fish > ~/.config/fish/completions/ns.fish

You will need to start a new shell for this setup to take effect.


```
ns completion fish [flags]
```

### Options

```
  -h, --help              help for fish
      --no-descriptions   disable completion descriptions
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

* [ns completion](ns_completion.md)	 - Generate the autocompletion script for the specified shell

