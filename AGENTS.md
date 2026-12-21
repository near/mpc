# AGENTS.md

This file provides guidance to code agents when working in this repository.

## Build and Test Commands

### Quick Reference
```bash
# Build
cargo build -p mpc-node --release  # Build MPC node
cargo near build non-reproducible-wasm --features abi --profile=release-contract --manifest-path crates/contract/Cargo.toml --locked  # Build contract

# Test - warning, many tests are currently slow, prefer to run specific tests during development
cargo nextest run --cargo-profile=test-release --all-features  # With nextest

# Run single test
cargo nextest run --cargo-profile=test-release test_name

# Linting and checks
cargo make check-all-fast                      # Fast checks (no tests)
cargo make check-all                           # All checks including tests
cargo clippy --all-targets --locked -- -D warnings
cargo fmt -- --check
```

### Updating Snapshots
```bash
# We use cargo insta for snapshot testing (.snap files)
cargo nextest run --cargo-profile=test-release <test_name>  # Run failing test to generate .snap.new
cargo insta review                                          # Interactively review pending snapshots
cargo insta accept                                          # Accept all pending snapshots
# Commit updated .snap files alongside code changes
```

### E2E Tests
```bash
cargo make e2e-tests                            # Build required binaries and run all E2E tests
cargo make e2e-tests-skip-build                 # Reuse binaries from a previous run
cargo make e2e-tests-skip-build <name>          # Run tests matching a substring filter
cargo make e2e-tests-skip-build -E 'test(request_lifecycle)' --no-capture  # Forward nextest flags
```
Everything after the task name is forwarded to `cargo nextest run` unchanged (filters, `-E` expressions, `--no-capture`, `--retries`, `-j`, etc.); no arguments runs the whole suite with the `ci-e2e` profile. Do not put flags after a `--` separator: it is forwarded verbatim, and nextest only accepts filters, not flags, after `--`.
See `crates/e2e-tests/README.md` for details.

## Architecture Overview

This is a **Threshold Signature Scheme (TSS)** implementation on NEAR blockchain. Users submit signature requests to an on-chain contract, and MPC nodes collaboratively generate signatures without any single party possessing the complete key.

### Two Main Components

1. **NEAR Indexer**: Monitors the signer contract (`v1.signer` on mainnet) for incoming `sign` requests
2. **MPC Signing**: Threshold ECDSA based on cait-sith library with:
   - Background Beaver triple generation (up to 1M per node)
   - Signature generation: one online computation over a pair of triples

### Key Crates

| Crate | Purpose |
|-------|---------|
| `mpc-node` | Main node binary: indexer, coordinator, P2P networking, signature protocols |
| `mpc-contract` | NEAR smart contract: manages requests, participant set, protocol state |
| `near-mpc-contract-interface` | DTOs for contract communication and typed contract calls; plain data carriers |
| `near-mpc-sdk` | Client SDK: request builders, response verification; owns validation shared between consumers of the contract-interface crate |
| `mpc-primitives` | Core domain types (domain IDs, signature schemes) |
| `near-block-primitives` | NEAR block height newtypes, free of MPC concepts |
| `mpc-tls` | TLS transport for secure P2P communication |
| `test-utils` | Testing utilities for integration tests |

### mpc-node Internal Structure

- **`providers/`**: Signature implementations (ECDSA, EdDSA, CKD)
- **`coordinator.rs`**: Main state machine watching contract state, spawning MPC jobs
- **`protocol.rs`**: Generic threshold protocol runner
- **`network.rs`**: Mesh network with task-based multiplexing
- **`p2p.rs`**: TLS-based persistent connections
- **`indexer/`**: Blockchain monitoring, transaction submission
- **`db.rs`**: RocksDB persistence for keyshares, triples

### Contract State Machine

```
NotInitialized → Running ↔ Initializing/Resharing
```

- **Running**: Normal operation (signing, CKD requests)
- **Initializing**: Key generation across multiple domains
- **Resharing**: Key redistribution after participant changes

### Signature Request Flow

1. User calls `sign()` on contract
2. Indexer detects receipt, adds to SignRequestStorage
3. Coordinator spawns signature provider job
4. Provider runs the domain's signing protocol
5. Nodes exchange partial signatures via P2P
6. Final signature submitted back to contract

## Code Style

**Before writing or modifying code, read [engineering-standards.md](./docs/development/engineering-standards.md).** It describes mandatory coding and testing conventions — including test structure, panic policy, and I/O separation — that apply to every change.

### Test Structure
New tests must use this form:

```rust
#[test]
fn <system_under_test>__should_<test_assertion>() {
    // Given
    <setup>

    // When
    <action>

    // Then
    <assertion>
}
```

See `docs/development/engineering-standards.md` for the full rationale and additional testing conventions.

### Test Duplication
Keep test code small without weakening coverage, assertions or readability. When tests run the same steps on different inputs or expected outcomes, write one `rstest` test with named cases (`#[case::scenario(...)]`, or `#[values(...)]` for cross-products) instead of near-identical copies. Reuse existing test helpers and fixtures before adding new ones, and extract setup or assertions that several tests repeat. Keep tests separate when their steps differ: a case argument that switches control flow inside the test body means the cases belong in separate tests.

### Test Assertions
Compare the whole result against the whole expected value with one strict equality check (`assert_eq!(actual, expected)`), not parts of it with `.contains()`, `.len()` or one assert per field. A partial check still passes when the result holds something unexpected, such as an extra entry in a collection; a whole-value comparison fails and its message shows both values. Use `.contains()` only when the full value cannot be pinned down, e.g. a collection that also holds entries the test does not control. This applies to new and changed assertions, not a bulk rewrite of existing tests.

See `docs/development/engineering-standards.md` §Assert on whole values for a `Don't` / `Do` example.

### Arithmetic in Tests
Do not suggest using `checked_add`, `checked_mul`, `checked_sub`, `saturating_add`, or similar checked/saturating arithmetic in test code — this includes `#[cfg(test)]` modules, integration test crates, and e2e test crates. Raw arithmetic operators (`+`, `-`, `*`, `/`) are fine in tests — overflow will cause a panic, which is the desired behavior in tests.

### Numeric Conversions
Do not convert numbers with `as`: it silently truncates, wraps or loses precision. Use `From` for lossless conversions and `TryFrom` otherwise, handling a failed conversion as `docs/development/engineering-standards.md` §Don't panic describes.

### Expect Messages
An `.expect()` message says what should hold, not what failed: `expect("participant id should be smaller than u32::MAX")`, not `expect("participant id overflow")`. The panic already shows the failure.

See `docs/development/engineering-standards.md` §Don't panic.

### Test-Only Code
Code that only unit tests use must be `#[cfg(test)]`, whether it is a function, method, type, constant or import. Production builds then skip it, and the dead-code lint keeps catching code nothing uses. Do not keep such code compiled in with `#[allow(dead_code)]`.

`#[cfg(test)]` items are invisible to integration tests in `tests/` and to other crates. Put helpers those need behind the crate's `test-utils` feature (`#[cfg(any(test, feature = "test-utils"))]`). Public API meant for other crates or external users stays ungated even if only tests call it today.

### Validation
We follow [parse, don't validate](https://lexi-lambda.github.io/blog/2019/11/05/parse-don-t-validate/): a validation method returns a validated struct rather than a `bool`, so the type system carries the proof of validity.

Validation logic needed by different consumers of the contract-interface crate should be shared, not re-implemented per consumer. A good place for such shared logic is the `near-mpc-sdk` crate.

### Contract Methods
A PR introducing a new contract method must add that method to the `MpcContractHandle` in the interface crate.

### Trait Naming
Traits should model a single capability, and be named after the action, not as an agent noun derived from it: `ReadContractState`, not `ContractStateReader`. This follows std-idiomatic patterns (`From*`/`Into*`/`To*` conversions). This applies to new traits and opportunistic renames, existing traits may deviate from this principle.

See `docs/development/engineering-standards.md` §Name capability traits after the action for the full rationale and a `Don't` / `Do` example.

### Type Ordering
If type `A` references type `B`, declare `A` before `B`. This applies to new code and reworked files, not bulk reorders.

See `docs/development/engineering-standards.md` §Declare referencing types first.

### Function Imports
Import the module, not the function: `use std::mem;` then `mem::take(..)`, not `use std::mem::take;`. A bare call then always refers to a function in the current module. This includes small std functions. Macros, `pub use` re-exports, `use super::*` in test modules and generated code are exempt.

See `docs/development/engineering-standards.md` §Qualify calls to top-level functions.

### File Size
Aim for less than 500 lines per hand-written source file, and never go past 1,000. Generated files, snapshots and lockfiles are exempt. When a change would take a file over 1,000 lines, split the file by topic first. If a file you work on is already over 1,000 lines, point it out to the engineer, but do not split it unless asked.

### Current Rust Features
Where they make the code simpler, prefer the newest language features and std APIs of the toolchain pinned in `rust-toolchain.toml` over older idioms or third-party crates, e.g. `Duration::from_hours(1)` over `Duration::from_secs(3600)`, or a let chain over nested `if let`s.

### Deprecated Crates
Do not add a dependency on a deprecated or unmaintained crate. cargo-deny does not catch all of them, so check the crate's crates.io page and README. Some crates also say so in their version, e.g. `serde_yaml 0.9.34+deprecated`. When a change moves or narrows a dependency on such a crate, check whether it can be removed instead.

See `docs/development/engineering-standards.md` §Avoid deprecated crates.

### Secrets in Memory
Secret material must be wiped from memory when it is dropped. This covers private keys, key shares, symmetric keys and nonces, and their serialized, hex-encoded or decrypted forms.

- Derive `ZeroizeOnDrop` on types that own secrets. Do not write a manual `Drop` impl for this.
- Wrap temporary secret buffers in `zeroize::Zeroizing`.
- Give a secret that is passed between functions a dedicated non-`Copy` type whose `Debug` output is redacted.
- A `Copy` secret is duplicated on every by-value pass and the copies are not wiped. Wrap it where it is created or read, then pass the wrapper or a reference.
- A growing `Vec` or `String` leaves unwiped copies behind when it reallocates. Size a secret buffer up front.

### Code Comments
Default to writing no comments. Add one only in case one of the following applies:
- the *why* is non-obvious: an invariant, a constraint, a surprising behavior;
- it is part of the public API. In this case, focus on information relevant to the _consumer_ of that code (provide brief example, explain complexity);
- the code requires a follow-up. In this case, there should be an issue for it, linked via a `TODO(#example_issue_number): <description>` comment. The issue should do the heavy-lifting when it comes to explaining the desired behavior, not the code comment.

Avoid comments that are:
- paraphrasing the code;
- explaining common knowledge or terminology;
- burdening the reader with non-relevant information;

AI-generated code tends to arrive with obvious comments: restating what the next line does, labeling steps (`// setup`, `// send the request`), or narrating the edit that produced the code. Strip these before submitting. Keep a comment only if it says something the code cannot; if a reader can reconstruct it from the names and types on the same screen, delete it. This applies doubly in tests, where the `// Given` / `// When` / `// Then` structure already tells the story.

Prefer concise comments, using correct terminology.

In doc comments, reference other items with rustdoc intra-doc links (`` [`Foo`] ``), not plain `` `Foo` `` backticks. CI rejects broken links in everything rustdoc documents (test code is outside its view), and only linked references are checked at all; a plain backtick reference rots silently when the item is renamed. A backticked word that merely looks like an item (an algorithm name, a type from a crate we do not depend on, a `cfg(test)` item invisible to rustdoc) stays a plain code span.

See `docs/development/engineering-standards.md` §Write helpful code comments for the full rationale and a `Don't` / `Do` example.

## Test Terminology

- **Unit test**: Rust test in `/src` folder
- **Integration test**: Rust test in `/tests` folder
- **E2E test**: Rust test in `crates/e2e-tests`

## Documentation layout

Markdown under `docs/` is sorted by audience: `docs/guide/` for node operators, `docs/development/` for people working on the code, `docs/design/` for design docs. Archived documents keep their class under `docs/archive/<class>/`. A document that needs attachments (images, argument files, templates) gets its own folder named after it, with the document inside and the assets in an `attachments/` subfolder or alongside it, e.g. `docs/development/localnet/localnet.md`; documents without attachments sit directly in their class folder.

## Documentation alignment

Archived documents are recognizable by a `**Status:** ARCHIVED` banner directly below the title; such documents must never be modified, even when a change invalidates them: leave them as they are rather than un-archiving them to update them. When a PR archives a file, flag contents at risk of becoming stale (such as file paths). This is non-blocking, as version history preserves the paths valid at archiving time. The archiving procedure is described in [CONTRIBUTING.md §Documentation](CONTRIBUTING.md#documentation).

All other documents are considered live and expected to be updated if invalidated by a change.

When authoring or reviewing a change that renames, removes, or reshapes code (types, methods, contract entry points, config fields, protocol state, architecture), verify that the surrounding documentation still describes the new behavior. This covers live Markdown under `docs/` and any referenced templates, as well as Rust doc comments (`///`, `//!`) on and near the changed items — names, parameters, invariants, and examples in doc comments drift just as easily as prose docs. Live design documents (`docs/design/`, `docs/*-design.md`) that describe a superseded design must never be left silently stale: update them in the same PR, or — when the rewrite is too big for the PR that invalidated them — mark the stale sections with a status banner linking an issue that tracks the rewrite (e.g. `**Status:** Partially superseded — TODO(#3825): …`).

If you find stale passages in a live doc, flag them with `file:line` and, when authoring, fix them in the same PR. Doc drift is a review-blocking issue, not a follow-up. Archived docs are the exception: drift in them is expected and must not block a PR or prompt an update.
