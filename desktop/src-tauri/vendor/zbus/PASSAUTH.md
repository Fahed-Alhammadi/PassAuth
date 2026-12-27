# Why this copy is here

zbus 5.19.0 from crates.io (MIT, see `LICENSE`) with one fix from zbus 6.9.0: header fields with an unknown code are skipped instead of
ending the connection ([RUSTSEC-2026-0724](https://rustsec.org/advisories/RUSTSEC-2026-0724)). A message that can't be read for
another reason is dropped too, since the reader of this version checks the values of such fields. Changed files, marked "PassAuth":
`src/message/field_code.rs`, `src/message/fields.rs`, `src/connection/socket/mod.rs`. Tested by `../../src/zbus5_tests.rs`. Tests, benches and examples are left out.

`tauri-plugin-opener`, `tauri-plugin-single-instance` and `secret-service` (through `keyring`) still need zbus 5, and there is no fixed zbus 5.
PassAuth's own code uses zbus 6. **Delete this folder** and the `[patch.crates-io]` entry in `../../Cargo.toml` once `cargo tree -i zbus@5`
finds nothing.
