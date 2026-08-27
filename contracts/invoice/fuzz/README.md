# Invoice state-machine fuzzing

This crate uses `cargo-fuzz` / libFuzzer to generate sequences of calls against
the invoice contract's lifecycle and ownership state machine. It exercises all
six state-changing entry points after setup:

- `mint`
- `fund`
- `approve`
- `transfer`
- `transfer_from`
- `update_status` (both settlement and defaulting)

The harness initializes a fresh one-of-one admin contract for each input, then
also attempts repeated initialization to verify that it cannot reset state.
After every call it compares the stored `Invoice` record and token views with
an independent model. In particular it asserts that amounts remain positive,
terminal invoices cannot re-enter the lifecycle, and the stored owner remains
the owner authorized by the model's successful mint/transfer operation.

The current contract exposes funding as `fund` and settlement/defaulting as
`update_status(Status::Settled | Status::Defaulted)`; these are the current
equivalents of the older issue wording's `fund_invoice`, `settle_invoice`, and
`mark_defaulted` calls.

## Prerequisites and run

Install the Rust nightly toolchain and `cargo-fuzz` once:

```bash
rustup toolchain install nightly
cargo install cargo-fuzz --locked
```

From this directory, run the target:

```bash
cargo +nightly fuzz run invoice_state_machine
```

To make a short, time-bounded pass that first executes the committed corpus:

```bash
cargo +nightly fuzz run invoice_state_machine -- -runs=1 -max_total_time=60 -timeout=10
```

## Corpus format

Each operation is three bytes: an opcode followed by a record selector and a
payload byte. The selector chooses an existing invoice/account modulo the
number available; the payload chooses a destination account, amount, or
discount rate. The committed seeds are deliberately readable text:

| Opcode | Meaning |
| --- | --- |
| `m` | Mint a valid invoice |
| `z` | Attempt a zero, negative, or minimum-`i128` mint |
| `t` / `x` | Transfer as the owner / attempt transfer as a non-owner |
| `f` / `b` | Fund normally / attempt funding at the 10,000 bps boundary |
| `s` / `d` | Settle / default |
| `a` / `p` | Approve / delegated `transfer_from` |
| `i` | Attempt to initialize an already initialized contract |

All other byte values are also mapped to operations, so normal libFuzzer input
continues to explore the same surface. To add a regression seed, create a file
under `corpus/invoice_state_machine/` containing one or more three-byte groups.
For example, `m00f00s00` mints, funds, and settles an invoice.

## Reproducing a crash

libFuzzer writes a crashing input under
`artifacts/invoice_state_machine/`. Re-run that exact input with:

```bash
cargo +nightly fuzz run invoice_state_machine artifacts/invoice_state_machine/crash-<hash>
```

After confirming the failure, copy the minimized input into
`corpus/invoice_state_machine/` with a descriptive filename and add a focused
unit test if the failure describes a contract bug.
