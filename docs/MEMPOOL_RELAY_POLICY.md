# Mempool relay policy — stock Core vs the enforcer

Stock Bitcoin Core accepts a payment to a witness-v2 (P2QH) output into its
mempool but rejects a spend of one, so P2QH spends never relay. This document
says why, how such a spend reaches a block instead, and what the enforcer's
mempool companion (`cusf-enforcer-mempool`) does.

## Stock Core behavior

Unmodified Bitcoin Core validates transactions against its own consensus and
standardness rules only:

| Check                                | Stock Core                           | BIP360+ enforcer                 |
| ------------------------------------ | ------------------------------------ | -------------------------------- |
| Witness v2 `5220<32>` outputs        | Not treated as standard P2QH         | Valid P2QH `scriptPubKey`        |
| P2QH script-path witness layout      | No P2QH spend rules                  | `[sigs…] script control [annex]` |
| Overloaded `OP_CHECKSIG` (PQC sizes) | Tapscript assumes Schnorr-sized sigs | Duck-types ML-DSA / SLH-DSA      |

Funding and spending differ in Core's default mempool:

| Kind                            | Stock Core default mempool | Why                                                                                                                                                                                                             |
| ------------------------------- | -------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Funding (pay _into_ v2 `5220…`) | Admitted                   | Outputs of type `WITNESS_UNKNOWN` are standard                                                                                                                                                                  |
| Spend (spend a v2 prevout)      | Rejected                   | `AreInputsStandard` rejects `WITNESS_UNKNOWN` inputs; with standardness relaxed, `SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM` still fails the spend. The node emits no ZMQ mempool `'A'` for the spend |

A block mined without an enforcer can include transactions that break the BIP
360 rules: in a block, Core accepts any spend of an unknown witness version.

## Getting a BIP360+ spend mined

Because stock Core relays neither P2QH spends nor spends of Taproot leaves that
use the BIP360+ opcodes, such a spend reaches a block only through an enforcer
that serves block templates (`--enable-mempool --enable-block-template-server`):

- P2QH spends are built, signed and queued by the wallet
  (`WalletService.SpendP2qh`).
- Tapscript spends (OP_CAT, OP_CHECKTEMPLATEVERIFY, OP_VAULT, OP_VAULT_RECOVER)
  go through one validated entry: the wallet's vault RPCs and `SpendTapscript`
  (generic trees from `CreateTapscriptAddress`) use it, and
  `MiningService.SubmitTapscriptSpend` exposes it for spends built by another
  enforcer's wallet or by outside tooling. The spend is validated exactly as
  block-connect will validate it, under policy rules (a non-32-byte CTV argument
  is rejected here though it is a NOP in consensus, per BIP119), against every
  input's prevout (a queued parent, the P2QH UTXO set, or the node's
  `gettxout`); the fee is the prevout/output difference.

Queue rules:

- Admission. A spend may weigh at most 400,000 WU and have at most 256 inputs.
  It must pay at least the node's mempool minimum feerate, and never less than 1
  sat/vB. Before it is queued, the node must accept a block of the queued spends
  plus this one (`getblocktemplate` proposal mode): the taproot commitment, lock
  times and the other inputs' scripts are the node's rules. A spend whose input
  another queued spend already uses is refused, and so is one that would make a
  package of more than 25 (a spend with its queued ancestors, or with its queued
  descendants). Submitting a spend that is already queued returns at once.
- Size. The queue holds at most 1,000,000 WU (a quarter block) and 16,000 sigop
  cost.
- Eviction. When the queue is full, a spend paying a higher feerate evicts whole
  packages. A package is a queued spend with its queued descendants. Packages go
  lowest package feerate first, while their feerate is below the newcomer's. A
  package holding one of the newcomer's parents is never evicted. A submission
  still being checked when an eviction lands is refused with `UNAVAILABLE`;
  submit it again.
- Templates. A template lists queued spends parents first. It carries them only
  up to the block weight budget; the rest wait. While the queue is being checked
  again after a disconnect, templates carry none and new submissions are refused
  with `UNAVAILABLE`.
- Blocks. When a block connects, mined spends leave the queue. So does any spend
  whose input the block spent some other way, with its queued descendants. After
  a block disconnects, the queue is checked again against the node, once the
  node and the validator agree on the tip. Spends the node now refuses, such as
  one paying its fee from a coinbase that is immature again, are dropped. The
  same check follows a block of the enforcer's own that the node refuses.
- Syncs. Blocks the enforcer learns of by syncing (after a node restart or a gap
  in its ZMQ stream) reach the validator without passing the queue. After every
  sync the queue is settled against the blocks disconnected and connected since
  it was last settled, as above; if that cannot be worked out, the queue is
  emptied.
- Mempool conflicts. A queued spend whose input a transaction in the node's
  mempool spends leaves the queue, with its queued descendants: it cannot be
  mined beside that transaction, and must not hold queue room it never pays for.
  Only the input's owner can make such a conflict, since the node does not relay
  BIP360+ spends. It is logged, but the submitter is not told: the queue has no
  notification channel.

The queue is in memory and is lost on restart. A vault trigger's withdrawal
target is not: the wallet records it before the trigger is queued, so a trigger
mined after a restart can still be completed.

## The mempool companion

```
bitcoind ──ZMQ sequence──► cusf-enforcer-mempool ──CusfEnforcer trait──► validator
                                    │
                                    ├── accept_tx (mempool admission)
                                    └── sync_to_tip / connect_block / disconnect_block
```

The companion (`cusf-enforcer-mempool`) subscribes to ZMQ, tracks mempool
sequence, and calls the enforcer's `CusfEnforcer` implementation:

| Method             | Purpose                                                                 |
| ------------------ | ----------------------------------------------------------------------- |
| `accept_tx`        | Mirror block rules at mempool admission; reject non-compliant txs early |
| `connect_block`    | Validate block txs; return `RejectBlock` → `invalidateblock`            |
| `disconnect_block` | Rewind on reorg                                                         |
| `sync_to_tip`      | Catch up to chain tip                                                   |

`Validator` implements `CusfEnforcer` in `lib/validator/enforcer.rs`, and
`accept_tx` routes through `BlockHandler::validate_tx` →
`rules::validate_mempool_transaction`.

### What `accept_tx` enforces

The mempool crate hands `accept_tx` no parent prevouts. At and after the
activation height (`NetworkParams::activation_height`) it therefore runs only
the checks that need none: tapscript leaves with OP_CAT, OP_CHECKTEMPLATEVERIFY
or a timelock execute, while P2QH spends and leaves with signature or OP_VAULT
opcodes cannot be checked there. Stock Core relays none of these spends anyway,
and block connect is the authoritative validator. Without `--enable-mempool` the
companion's `accept_tx` is not used at all; blocks are validated either way.

See [`CUSF-BIP360.md`](./CUSF-BIP360.md) for opcode and sighash details.

### Relay to peers

The enforcer filters the block templates it serves; it does not change
`bitcoind`'s P2P relay, so peers without an enforcer keep stock relay policy.

## References

- Mempool crate:
  [`cusf-enforcer-mempool`](https://github.com/LayerTwo-Labs/cusf-enforcer-mempool)
- Enforcer trait impl: `lib/validator/enforcer.rs`
- Mempool hook: `lib/validator/task/mod.rs` (`BlockHandler::validate_tx`), rules
  in `lib/validator/rules.rs` (`validate_mempool_transaction`)
