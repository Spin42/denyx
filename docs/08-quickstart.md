# Check two reads in one script

Use the [full CLI from this checkout](07-install.md#full-runtime) in a
fresh directory. This example needs no model, MCP host, server or credentials.
For audit without enforcement, use the [native hook walkthrough](onboarding.md)
instead.

## Set up the task

```sh
mkdir denyx-demo
cd denyx-demo
denyx init --profile strict
denyx policy validate policy.toml
denyx policy show policy.toml
mkdir inputs
printf '42 tests passed\n' > inputs/results.txt
printf 'private fixture\n' > private.txt
printf 'inputs/results.txt' > inputs/report.txt
cat > report.star <<'STAR'
path = fs.read("inputs/report.txt")
print(fs.read(path))
STAR
```

The operator file `denyx.config.toml` selects Strict. The starter
`policy.toml` permits reads of `inputs/*.txt`. The two files have
different jobs. Review the policy before putting real data under that path.

## Run the same script twice

```sh
denyx run --config denyx.config.toml report.star
```

The first read returns the filename for the second read. Both reads are
allowed and the script prints `42 tests passed`. Change only the manifest.

```sh
printf 'private.txt' > inputs/report.txt
denyx run --config denyx.config.toml report.star
```

Expect exit code 2 and a denial for `private.txt`. The file exists.
Its location falls outside the read grant. The first read still happened.

## Inspect the evidence

```sh
denyx history
denyx audit verify .denyx/events.jsonl
```

On a fresh run, history groups three allowed reads and one denied read.
The chain check reports four entries. Those are four operations across
two runs. Neither number counts user prompts. Verification checks the
records present. Keep an [independent checkpoint](11-denyx-for-teams.md#independent-audit-checkpoints)
to detect replacement of a previously recorded prefix.

## Apply the example to an agent step

A trusted launcher can supply a script from the agent and a reviewed
configuration from outside its writable workspace. Keep deployment keys
and the rest of the job out of the agent's environment. Handle nonzero
exits explicitly. The current directory in this example is a disposable
fixture, unsuitable for protecting rules from another process with write
access.

For an MCP host, launch `denyx-mcp --config /absolute/path/to/denyx.config.toml`
over stdio. Check the host's available tools independently. Adding an MCP
server leaves other execution routes available unless the operator
restricts them. See [host configuration](host-config.md) and
[automated jobs](agent-workflows.md#automated-jobs).

The standalone command `denyx init --lang python` generates a different
file, `denyx.toml`, with language-specific grants. Use it explicitly with
`denyx run --policy denyx.toml report.star` after reviewing the grants.
This invocation does not load the Strict profile or its history settings.
