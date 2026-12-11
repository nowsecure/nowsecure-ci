# nowsecure-ci

A command-line tool for running NowSecure security assessments from a CI/CD pipeline and your workstation
to enable automated mobile application security testing for both Android and iOS applications.

> [!NOTE]
> If you're looking for ready-made CI/CD integrations, look at one of the following:
>
> - [Azure](https://github.com/nowsecure/nowsecure-azure-ci-extension/)
> - [GitHub Actions](https://github.com/nowsecure/nowsecure-action/)
> - [Gitlab Components](https://gitlab.com/nowsecure.com/nowsecure-ci-component)
> - [CircleCI](https://github.com/nowsecure/nowsecure-circle-ci-orb)
> - [Jenkins Plugin](https://github.com/jenkinsci/nowsecure-ci-assessments-plugin)

## Command reference

Every command and flag is documented in [docs/cli](docs/cli/ns.md). The same text is available from `ns <command> --help`.

| Command | Description |
| --- | --- |
| [`ns run file`](docs/cli/ns_run_file.md) | Upload an app binary and run an assessment |
| [`ns run package`](docs/cli/ns_run_package.md) | Run an assessment for an existing app by package name |
| [`ns run id`](docs/cli/ns_run_id.md) | Run an assessment for an existing app by app ID |
| [`ns assessment get`](docs/cli/ns_assessment_get.md) | Show an assessment, optionally waiting for it and gating on the results |
| [`ns assessment cancel`](docs/cli/ns_assessment_cancel.md) | Cancel an assessment |
| [`ns assessment sarif`](docs/cli/ns_assessment_sarif.md) | Write an assessment's findings as SARIF |
| [`ns assessment sbom`](docs/cli/ns_assessment_sbom.md) | Download an assessment's SBOM (CycloneDX) |
| [`ns assessment github-snapshot`](docs/cli/ns_assessment_github-snapshot.md) | Write an assessment's SBOM as a GitHub dependency snapshot |
| [`ns whoami`](docs/cli/ns_whoami.md) | Show the user and organization an API token belongs to |
| [`ns completion`](docs/cli/ns_completion.md) | Generate shell completion scripts |

## Installation

### From source

```bash
git clone https://github.com/nowsecure/nowsecure-ci.git
cd nowsecure-ci
go build -o ns
```

### Using go install

```bash
go install github.com/nowsecure/nowsecure-ci@latest
```

For shell completion, see [`ns completion`](docs/cli/ns_completion.md).

## Prerequisites

Before using this tool you need:

1. An API token from your NowSecure Platform instance. See [Creating a NowSecure Platform API Bearer Token](https://support.nowsecure.com/hc/en-us/articles/7499657262093-Creating-a-NowSecure-Platform-API-Bearer-Token).
2. A group UUID from the NowSecure Platform. See [Retrieve Reference and ID Numbers for API Use](https://support.nowsecure.com/hc/en-us/articles/38057956447757-Retrieve-Reference-and-ID-Numbers-for-API-Use-Task-ID-Group-App-and-Assessment-Ref).

Once this is provided, you can run `ns whoami` to check which user and organization a token belongs to.

## Configuration

Every flag can also be set with an environment variable or in a config file. The names follow one rule:

| Flag | Environment variable | Config file key |
| --- | --- | --- |
| `--group-ref` | `NS_GROUP_REF` | `group_ref` |
| `--poll-for-minutes` | `NS_POLL_FOR_MINUTES` | `poll_for_minutes` |

Flags take precedence over environment variables, which take precedence over the config file.

The config file is `.ns-ci.yaml`, read from your home directory or the working directory, or from a path passed with `--config`:

```yaml
token: your-api-token
group_ref: your-group-uuid
```

For security, `api_host` and `ui_host` are not accepted from a `.ns-ci.yaml` found in the working directory,
since that is often a checked-out repository. Set them with a flag, an environment variable, `$HOME/.ns-ci.yaml`,
or `--config`. Both hosts must use `https` and be a `nowsecure.com` or `nowsecure.io` domain
(`http` is allowed only for `localhost`).

Settings with the same name are shared between commands. For example, `NS_MINIMUM_SCORE` applies to both `ns run` and `ns assessment get`.

## Output and exit codes

- stdout contains only the command's output (JSON, SARIF or an SBOM), so it can be redirected or piped. Use `-o` to write it to a file instead.
- Log messages go to stderr.
- The exit code is `0` on success and `1` on an error or a failed gate (`--minimum-score`, `--fail-on-severity`).

## Common workflows

### Run an assessment and gate on the result

```bash
ns run file ./app.apk --group-ref YOUR_GROUP_UUID --minimum-score 70 --fail-on-severity high
```

### Start an assessment in one job and check it in another

Waiting for an assessment in the build job uses up pipeline minutes. Instead, start it without waiting and check the results in a later job:

```bash
# Build job
ns run file ./app.apk --group-ref YOUR_GROUP_UUID --poll-for-minutes 0 -o run.json

# Later job, with run.json passed along as an artifact
ns assessment get --from run.json --poll-for-minutes 60 --minimum-score 70
```

### GitHub code scanning and dependency graph

Write SARIF for code scanning and a dependency snapshot for the dependency graph, then upload both:

```yaml
- run: |
    ns run file ./app.apk --group-ref "$NS_GROUP_REF" \
      --sarif-file results.sarif \
      --github-snapshot-file snapshot.json
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
- run: gh api "repos/$GITHUB_REPOSITORY/dependency-graph/snapshots" --input snapshot.json
  env:
    GH_TOKEN: ${{ github.token }}
```

The snapshot takes its commit, ref and job ID from GitHub Actions. The dependency graph only updates for snapshots
of the default branch. See [`ns assessment github-snapshot`](docs/cli/ns_assessment_github-snapshot.md) for pull
request workflows.

## Contributing

`docs/cli` is generated from the command definitions. After changing a command or flag, run `make docs` and commit the result.
