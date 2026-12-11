## ns assessment github-snapshot

Write an assessment's SBOM as a GitHub dependency snapshot

### Synopsis

Write an assessment's SBOM as a GitHub dependency snapshot, for GitHub's dependency
submission API. The snapshot is only written; upload it in a later workflow step:

  gh api repos/$GITHUB_REPOSITORY/dependency-graph/snapshots --input snapshot.json

In GitHub Actions the commit, ref and job ID come from GITHUB_SHA, GITHUB_REF and
GITHUB_RUN_ID. Elsewhere, pass --github-sha, --github-ref and --github-job-id.

GitHub keeps only the latest snapshot per correlator. The default correlator,
nowsecure_<platform>_<package>, identifies the app, so it stays the same whether the
assessment runs in one job or is started in one job and read in another, and the Android
and iOS builds of a package don't replace each other. It needs --platform and --package
(or --from), unless --github-correlator is set.

The dependency graph shows the default branch; snapshots for other branches are used by dependency review.

```
ns assessment github-snapshot [ref] [flags]
```

### Examples

```
ns assessment github-snapshot --from run.json -o snapshot.json
ns assessment github-snapshot YOUR_ASSESSMENT_REF --platform android --package com.example.app -o snapshot.json

# In a pull_request workflow, report against the PR's branch and head commit
ns assessment github-snapshot --from run.json -o snapshot.json \
  --github-ref "refs/heads/${{ github.head_ref }}" \
  --github-sha "${{ github.event.pull_request.head.sha }}"
```

### Options

```
      --from string                read the assessment's ref, task, platform and package from the JSON written by 'ns run'
      --github-correlator string   groups GitHub snapshots over time; GitHub keeps the latest per correlator (default nowsecure_<platform>_<package>)
      --github-job-id string       job ID for the GitHub snapshot (default $GITHUB_RUN_ID)
      --github-ref string          git ref for the GitHub snapshot, e.g. refs/heads/main (default $GITHUB_REF)
      --github-sha string          commit SHA for the GitHub snapshot (default $GITHUB_SHA)
  -h, --help                       help for github-snapshot
      --package string             the app's package name, used in the default correlator (overrides --from)
      --platform string            the app's platform, android or ios, used in the default correlator (overrides --from)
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

