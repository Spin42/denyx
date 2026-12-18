# denyx-cli

The [Denyx](https://github.com/Spin42/denyx) CLI supports recording agent requests, evaluating policies and running Starlark.

## Audit without enforcement

From the repository root, install the checkout CLI. In a trusted POSIX
project, connect the Claude Code hook and restart the host.

```sh
cargo install --locked --path crates/cli --no-default-features
# Change to the project you want to observe.
denyx init
denyx connect claude
denyx status
# After restarting the host and submitting a request
denyx history
```

Observe leaves the host decision intact. The record describes an attempt
with an unknown outcome. See [profiles](https://github.com/Spin42/denyx/blob/main/docs/onboarding.md)
and [central reporting](https://github.com/Spin42/denyx/blob/main/docs/11-denyx-for-teams.md).

## Run a script

Install the [full runtime](https://github.com/Spin42/denyx/blob/main/docs/07-install.md)
first. From a fresh directory, run the following.

```sh
denyx init --profile strict
denyx policy validate policy.toml
denyx policy show policy.toml
printf 'print("ready")\n' > check.star
denyx run --config denyx.config.toml check.star
```

The runtime checks operations made by the script. It does not intercept
the surrounding shell. See `denyx --help` for available commands.

## Status

Pre-1.0. Read the [main README](https://github.com/Spin42/denyx)
disclosure block before using against systems you can't afford to
recover.

## License

MIT. See [LICENSE](LICENSE).
