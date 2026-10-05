# Rust migration documentation

Migration work resumed at the user's request on September 29, 2026. Full Go
feature and platform parity is not established. See
[MIGRATION_STATUS.md](MIGRATION_STATUS.md) for the current audit and validation
boundary, and [rust/MIGRATION.md](../rust/MIGRATION.md) for completion criteria.

The September 19 pause documents below are preserved historical checkpoints.
Their pause instructions, source inventory, pending tests and binary sizes
describe that snapshot, not current authorization or current test results.

| Document | Purpose |
|---|---|
| [MIGRATION_STATUS.md](MIGRATION_STATUS.md) | Current audit and validation boundary |
| [RUST_MIGRATION_HANDOFF.md](RUST_MIGRATION_HANDOFF.md) | Workspace, architecture, delivered functionality, ownership and exact stopping state |
| [VALIDATION.md](VALIDATION.md) | Actual evidence, pending tests, reference artifacts and future commands |
| [REMAINING_WORK.md](REMAINING_WORK.md) | Known defects, next priorities and remaining full-parity work |
| [TRANSPORT_PLATFORM_HANDOFF.md](TRANSPORT_PLATFORM_HANDOFF.md) | Transport/platform/packaging coordinator's detailed handoff |
| [PROTOCOL_SECURITY_HANDOFF.md](PROTOCOL_SECURITY_HANDOFF.md) | Protocol and REALITY/VLESS security coordinator's handoff |
| [HELPER_COORDINATION_HANDOFF.md](HELPER_COORDINATION_HANDOFF.md) | DNS/UDP/observatory, reviews and audit handoff |
| [WORKSPACE_SNAPSHOT.md](WORKSPACE_SNAPSHOT.md) | Repository state, source counts/hashes, artifacts and pause verification |
| [rust-file-inventory.json](rust-file-inventory.json) | Machine-readable source inventory with SHA-256 hashes |

The production tree contains Rust and compatibility protobuf schemas. Go
sources are preserved in pinned git history; test-only Go executables are
built independently by [rust/interop/run.py](../rust/interop/run.py). The
production Rust executable does not invoke Go through subprocesses or FFI.

Detailed module notes remain in [rust/notes](../rust/notes). Dated passes apply
only to the tested snapshot and scope.
