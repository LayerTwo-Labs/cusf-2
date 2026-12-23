# bip360p_enforcer — a BIP360+ soft-fork enforcer (P2QH + tapscript opcodes)

A CUSF ("Core Untouched Soft Fork") enforcer: a sidecar daemon that watches an
unmodified Bitcoin Core or eCash node and enforces the BIP360+ ruleset
out-of-band. The `+` is for the tapscript opcodes it enforces beside BIP360.
P2QH and those opcodes look anyone-can-spend to a stock node, so the enforcer
adds the missing consensus rules: it validates every relevant spend, calls
`invalidateblock` on any block containing an invalid one, and keeps invalid
spends out of the block templates it serves to miners. No patched Bitcoin Core
is required.

The enforced ruleset:

- BIP 360 SegWit v2 outputs and their post-quantum signature spends (six
  schemes, below). BIP 360 calls these outputs P2MR (Pay-to-Merkle-Root); this
  enforcer names them P2QH throughout.
- BIP360+ opcodes given fail-closed meaning inside standard Taproot v1
  script-path leaves (they are `OP_SUCCESSx` to stock Core): OP_CAT (BIP347),
  OP_CHECKTEMPLATEVERIFY (BIP119), and OP_VAULT / OP_VAULT_RECOVER (BIP345) —
  the last with full Schnorr trigger authorization and BIP112/65 timelocks, so
  private-key ownership is the sole withdrawal authority. Enforcement is
  Tapscript-only; a non-32-byte CTV argument is a NOP in consensus and rejected
  by policy, as BIP119 specifies. Stock Core executes none of such a leaf, so
  the enforcer runs all of it under BIP342: every opcode, the validation-weight
  budget (`OP_VAULT` costs 60, as BIP345 sets). It is stricter in five places:
  numeric arguments must be minimally encoded, a non-empty signature against a
  non-32-byte key fails, the spend may not carry an annex, each OP_VAULT input's
  revault amount may not exceed its value (BIP345 sums them signed across
  inputs), and `OP_VAULT` also pays one unit of budget per byte of the
  leaf-update script it rebuilds and hashes. A leaf that also holds another
  `OP_SUCCESSx` is left to Core, and only a spend of a P2TR output (a 32-byte
  witness v1 program) is enforced.

  The opcodes take these `OP_SUCCESSx` bytes, not the ones their BIPs assign:

  | Opcode                 | Enforced byte | BIP byte        |
  | ---------------------- | ------------- | --------------- |
  | OP_CAT                 | `0xfe`        | `0x7e` (BIP347) |
  | OP_CHECKTEMPLATEVERIFY | `0xfd`        | `0xb3` (BIP119) |
  | OP_VAULT               | `0xfc`        | `0xbb` (BIP345) |
  | OP_VAULT_RECOVER       | `0xfb`        | `0xbc` (BIP345) |

  A script built with the BIPs' bytes is not enforced: `0x7e`, `0xbb` and `0xbc`
  are other `OP_SUCCESSx` bytes, which leave the leaf anyone-can-spend, and
  `0xb3` is a no-op.

Stock Core never relays a P2QH spend or a spend of one of these leaves, so the
enforcer's own block template is the road to a block. The wallet builds and
queues its own spends with `SpendP2qh`, the vault RPCs and, for OP_CAT and
OP_CHECKTEMPLATEVERIFY, the generic tapscript RPCs:

- `NewTapscriptKey` derives a Schnorr key from the seed.
- `CreateTapscriptAddress` commits caller-supplied leaf scripts to a Taproot
  tree and returns its address. It refuses a leaf with an `OP_SUCCESSx` other
  than these four, or an upgradable `OP_NOP`, since coins paid to it would be
  anyone's.
- `ListTapscriptOutputs` shows the coins paid to a tree.
- `SpendTapscript` reveals one leaf with a caller-supplied witness (literal
  items, or placeholders the wallet signs).
- `ValidatorService/GetCtvTemplateHash` gives the hash a CTV leaf commits to,
  for the exact spend `SpendTapscript` will later make.

Leaf scripts are not derivable from the seed: keep the wallet directory, or
supply the same leaves again after a restore. A restored wallet has also handed
out no tapscript key yet: call `NewTapscriptKey` until it returns the indices
the leaves use (the keys are the same, index for index) before `SpendTapscript`
signs with them. Signing re-derives every key from the seed, so spending needs
an unlocked wallet; the wallet's databases hold no key material.

A spend built elsewhere is handed to a template-serving enforcer with
`cusf.mainchain.v1.MiningService/SubmitTapscriptSpend`, which validates it as
block-connect will and queues it. The wallet's spends take the same path. The
queue's limits, fees, eviction and behaviour across reorgs are in
[docs/MEMPOOL_RELAY_POLICY.md](./docs/MEMPOOL_RELAY_POLICY.md).

```bash
grpcurl -plaintext -d '{"raw_transaction":{"hex":"<signed tx hex>"}}' \
    localhost:50051 cusf.mainchain.v1.MiningService/SubmitTapscriptSpend
```

Six post-quantum spend schemes are validated inside P2QH tapscript leaves, three
lattice-based and three hash-based:

| Scheme                                  | Pubkey | Signature | Family     | NIST category |
| --------------------------------------- | ------ | --------- | ---------- | ------------- |
| ML-DSA-44 (Dilithium 2, FIPS 204)       | 1312 B | 2420 B    | lattice    | 2             |
| ML-DSA-65 (Dilithium 3, FIPS 204)       | 1952 B | 3309 B    | lattice    | 3             |
| ML-DSA-87 (Dilithium 5, FIPS 204)       | 2592 B | 4627 B    | lattice    | 5             |
| SLH-DSA-SHA2-128s (SPHINCS+, FIPS 205)  | 32 B   | 7856 B    | hash-based | 1             |
| SLH-DSA-SHA2-192s (SPHINCS+, FIPS 205)  | 48 B   | 16224 B   | hash-based | 3             |
| SLH-DSA-SHAKE-256s (SPHINCS+, FIPS 205) | 64 B   | 29792 B   | hash-based | 5             |

Validation lives in `lib/validator/pqc/`, and the wallet's spend construction in
`lib/validator/pqc/signer.rs`. See [docs/CUSF-BIP360.md](./docs/CUSF-BIP360.md)
for the activation height, the signature-length "overload" model, and the module
layout, and [docs/MEMPOOL_RELAY_POLICY.md](./docs/MEMPOOL_RELAY_POLICY.md) for
how these spends reach a block.

# Requirements

1. Bitcoin Core (v30+) or an eCash node, with the ZMQ `pubsequence` notifier
   enabled. The REST interface (`-rest`) speeds up header sync; without it the
   enforcer falls back to JSON-RPC. `-txindex` is required when running with a
   wallet.

   The node must not be pruned. The enforcer checks this at startup and refuses
   to run against a node with pruning enabled.

1. Rust, at the version pinned in [`rust-toolchain.toml`](./rust-toolchain.toml)
   (rustup installs it on first build), plus a nightly toolchain for `rustfmt`.

## Supported Bitcoin Core versions

The enforcer supports running against the 3 latest major versions of Bitcoin
Core. `getnetworkinfo` is queried at startup and refuses to run against an
unsupported Bitcoin Core version. The supported set lives in
[`lib/version.rs`](./lib/version.rs); see `--help` for the override flags.

# Getting started

Building/running:

```bash
# Compiles the project
$ cargo build

# See available options
$ cargo run -- --help

# Starts the Connect RPC server at localhost:50051
# Adjust these parameters to match your local node
$ cargo run -- \
  --node-rpc-addr=localhost:38332 \
  --node-rpc-user=user \
  --node-rpc-pass=password \
  --node-zmq-addr-sequence=tcp://0.0.0.0:29000
```

# Interacting with the enforcer

The enforcer exposes multiple [Connect](https://connectrpc.com/) (gRPC)
services. These can be interacted with using either plain `curl` or a
Connect/gRPC client of your choice, for example
[`buf curl`](https://buf.build/docs/installation/) or
[`grpcurl`](https://github.com/fullstorydev/grpcurl).

Some examples of interacting with the enforcer using `curl`, assuming you expose
the server at the default address `localhost:50051`:

```bash
# Define an alias for ease of use
$ alias enforcer_curl='curl -X POST -H "Content-Type: application/json"'

# List all the available RPCs
$ buf curl --list-methods http://localhost:50051
cusf.mainchain.v1.MiningService/GenerateToAddress
cusf.mainchain.v1.MiningService/SubmitTapscriptSpend
cusf.mainchain.v1.ValidatorService/GetBlockHeaderInfo
cusf.mainchain.v1.ValidatorService/GetChainInfo
cusf.mainchain.v1.ValidatorService/GetChainTip
cusf.mainchain.v1.ValidatorService/GetCtvTemplateHash
cusf.mainchain.v1.WalletService/CreateNewAddress
cusf.mainchain.v1.WalletService/CreateP2qhAddress
... list continues

# Fetching data with a RPC that takes no input data
$ enforcer_curl http://localhost:50051/cusf.mainchain.v1.ValidatorService/GetChainInfo
{
  "network": "NETWORK_SIGNET"
}

# Fetching data with a RPC that takes input data
$ request='{"block_hash": {"hex": "000002a78fc54150bb2d4cdb0fb19bcf744f2877faf90a172972fca5daf5fe92"}}'
$ enforcer_curl -d "$request" http://localhost:50051/cusf.mainchain.v1.ValidatorService/GetBlockHeaderInfo
{
  "headerInfo": {
    "blockHash": {
      "hex": "000002a78fc54150bb2d4cdb0fb19bcf744f2877faf90a172972fca5daf5fe92"
    },
    "prevBlockHash": {
      "hex": "000002501d569e62a56ea175896d4348dd9cfef1d700e5b06250486df07c9225"
    },
    "height": 34998,
    "work": {
      "hex": "14d4490000000000000000000000000000000000000000000000000000000000"
    }
  }
}
```

# eCash

The enforcer detects an eCash node or Bitcoin Core from its user agent and takes
that fork's parameters: magics, activation height and replay-protection lock
time. Any other user agent is refused on mainnet unless `--fork` names the fork,
and a `--fork` that contradicts the user agent is refused. Data and logs live
under `<data-dir>/<fork>/<chain>`.

On eCash every transaction the wallet builds carries the fork's
replay-protection lock time with a non-final input, so it never confirms on
Bitcoin, and `OP_CHECKLOCKTIMEVERIFY` never accepts that lock time, as on
eCash's own nodes. `SpendTapscript` uses it unless the request sets `lock_time`,
and an `OP_CHECKTEMPLATEVERIFY` leaf commits to whichever lock time its spend
carries. Template requests acknowledge the `getblocktemplate` rule eCash nodes
require, and the templates the enforcer serves do not mark that rule as
required.

`just setup-ecash` downloads the latest signed eCash release and writes an
integration env file for it.

# Regtest

The enforcer follows the node's network. A wallet-enabled enforcer also needs an
Electrum or Esplora server for that network; on regtest, run one locally. There
are multiple implementations of Electrum servers, an easy-to-use one is
[`mempool/electrs`](https://github.com/mempool/electrs).

For complete instructions on how to do this, consult the
[official docs](https://github.com/mempool/electrs).

A quickstart (that might not work, in case you're missing some dependencies):

```bash
$ git clone https://github.com/mempool/electrs

$ cd electrs

$ cargo run --bin electrs --release -- \
    --network regtest \
    --cookie=user:password \
    --jsonrpc-import
```

# Logging

The application uses the `tracing` crate for logging. Logging is configured
through setting the `--log-level` argument. Some examples:

```bash
# Prints ALL debug logs
$ cargo run ... --log-level DEBUG
```

Logs can also be configured via env vars, which take precedence over CLI args.

```bash
# Prints logs at the "info" level and above, plus our logs the "debug" level and above
$ RUST_LOG=info,bip360p_enforcer_lib=debug cargo run ...
```

# Working with the proto files

The proto definitions are vendored under [`proto/`](./proto/), and the generated
Rust code is checked in under [`lib/proto/generated/`](./lib/proto/generated/).
Generation is performed by the remote
[`buf.build/anthropics/buffa`](https://buf.build/anthropics/buffa) (message
types) and [`buf.build/connectrpc/rust`](https://buf.build/connectrpc/rust)
(Connect RPC service stubs) plugins, pinned in [`buf.gen.yaml`](./buf.gen.yaml)
to the versions matching the `buffa` and `connectrpc` crates in `Cargo.toml`.

To regenerate after editing protos:

```bash
$ just generate
```

# Code formatting

Rust code is formatted with nightly
[rustfmt](https://github.com/rust-lang/rustfmt): `rustfmt.toml` uses
nightly-only options (`group_imports`, `imports_granularity`), so stable
`cargo fmt` does not give a clean check.

```bash
$ just fmt          # cargo +nightly fmt, Prettier for Markdown/YAML, buf format for protos
$ just fmt-check    # cargo +nightly fmt --check
```

`just fmt` runs Prettier through `bunx` or `npx`, and skips it, or `buf format`,
with a note when the tool is not on `PATH`.

# Linting Rust code

Rust code is linted with Clippy.

```bash
$ just clippy                                        # format check + workspace clippy
# or directly:
$ cargo clippy --workspace --all-targets -- -D warnings
```

# Unit tests

```bash
$ just test-unit                                     # the library's unit tests
$ just test-pqc                                      # P2QH / PQC validation tests only
```

# Integration tests

Integration tests can be run using

```bash
$ just setup-core            # download stock Bitcoin Core, write integrationtests.env
$ just setup-ecash           # download the eCash node, write its env file
$ just it-all                # run the full trial suite against bitcoind
$ just it <trial_name>       # run one trial
```

The trials read `integrationtests.env` (see `integration_tests/example.env`).
Point `BIP360P_ENFORCER_INTEGRATION_TEST_ENV` at the eCash env file to run them
against eCash.

# Profiling

```bash
# Generate a flamegraph for Rust code. This does NOT
# measure syscalls/IO wait
# https://github.com/flamegraph-rs/flamegraph
$ cargo install flamegraph
$ cargo flamegraph --  --data-dir ./datadir \
          --node-rpc-addr=localhost:38332 \
          --node-rpc-user=user \
          --node-rpc-pass=password \
          --enable-mempool --exit-after-sync 100000

# macOS only
$ just trace-macos
```

# Syncing with upstream

This is a fork of
[bip300301_enforcer](https://github.com/LayerTwo-Labs/bip300301_enforcer).
Upstream changes are brought in with a merge commit:

```bash
$ git remote add upstream https://github.com/LayerTwo-Labs/bip300301_enforcer.git
$ git fetch upstream --no-tags
$ git merge <upstream tag>
```

Merge the sync PR with a merge commit (not squash or rebase), so the next sync
only brings in new changes.
