# Integration tests

Decode-correctness tests that run `fathom-engine` against the raw-frame fixtures in
`../fixtures/` and assert on the decoded field values. This is a standalone Cargo package
(`fathom-integration-tests`, a workspace member) rather than a bare `tests/` directory,
since the workspace has no root package for Cargo to attach top-level tests to.

Run with `cargo test -p fathom-integration-tests`.
