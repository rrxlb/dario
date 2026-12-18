# claude-rust

A native Rust build of the Claude Code CLI. Source and releases:
https://github.com/rrxlb/dario

```sh
npm install -g __PACKAGE__
claude --version
```

The package carries no JavaScript runtime code of its own: its postinstall
step links the native binary for your platform, shipped in one of the
`__PACKAGE__-<platform>` packages, to `bin/claude.exe`. Supported platforms:
`darwin-arm64`, `darwin-x64`, `linux-x64`, `linux-arm64`, `linux-x64-musl`,
`linux-arm64-musl`, `win32-x64`, `win32-arm64`.

If npm 12 skipped the install script, `claude` exits with status 126 on Unix.
Close all sessions and, if your organization allows the script, run
`npm i -g __PACKAGE__ --allow-scripts=__PACKAGE__`.

If the platform package is missing, reinstall without `--omit=optional`.
For local installs with scripts disabled, run
`node node_modules/__PACKAGE__/cli-wrapper.cjs`.
