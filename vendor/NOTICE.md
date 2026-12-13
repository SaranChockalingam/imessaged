# vendor/

## open-absinthe

A copy of `crates/open-absinthe` from
[thescruggs/imessage-linux](https://github.com/thescruggs/imessage-linux)
at commit `054ead0c55ccd35cf94e0ba865f82f51d5ed077e`, unmodified, under its
own licence (SSPL-1.0; see its `Cargo.toml` and this repository's `LICENSE`).

It produces the validation data Apple requires at iMessage registration, by
running Apple's `IMDAppleServices` binary under the Unicorn CPU emulator.
rustpush's own `open-absinthe` submodule is a stub with no implementation;
`patches/rustpush.patch` points rustpush at this crate instead.

The crate's README describes paths and scripts of the project it comes from.
Here, the daemon downloads `IMDAppleServices` into its data directory and
points the crate at it through `OPEN_ABSINTHE_BINARY`.
