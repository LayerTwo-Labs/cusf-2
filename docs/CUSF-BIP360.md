# BIP 360 P2QH enforcement

This document describes the P2QH rule group: BIP 360 outputs and their
post-quantum signature spends (`lib/validator/pqc/`). It runs beside the
tapscript opcode rules (`lib/validator/tapscript/`); `lib/validator/rules.rs`
calls both for every block and transaction, and a rejection names the group that
fired.

BIP 360 calls these outputs P2MR (Pay-to-Merkle-Root). This enforcer names them
P2QH throughout: in code, RPCs and addresses.

The enforcer validates six spend schemes against a stock Bitcoin Core or eCash
node: ML-DSA-44, ML-DSA-65 and ML-DSA-87 (lattice-based), and SLH-DSA-SHA2-128s,
SLH-DSA-SHA2-192s and SLH-DSA-SHAKE-256s (hash-based). NIST categories 3 and 5
each have one scheme of each family, whose security rests on different
assumptions, so a two-site leaf can require both. Their key and signature sizes
are in the table under "Overloaded tapscript signature opcodes"; the
[README](../README.md) lists their families and NIST categories.

## Activation height

The rules apply at and after `NetworkParams::activation_height`
(`lib/types.rs`). It is resolved from the node's fork and chain: each eCash
fork's height on its mainnet, and genesis on regtest and signets.
`--activation-height` overrides it, and is required on Bitcoin mainnet, testnet3
and testnet4 and on the eCash test chains: those chains have history, so without
it the enforcer refuses to start rather than apply the rules to all of it. The
wallet hands out no P2QH, vault or tapscript address, and builds no spend, until
the rules apply to the next block.

## Spend validation (BIP 360 draft 0.13.0)

A P2QH spend's witness is `[stack..., leaf_script, control_block]`, with an
optional annex (a last element starting `0x50`, behind at least two others) that
is stripped and committed by the sighash. The control block is one byte `c`
followed by `32 * m` merkle-path nodes, `m <= 128`; `c & 0xfe` is the leaf
version and the low bit of `c` must be set (there is no internal key). The leaf
is hashed under that version and folded up the path to the output's root.

As in the BIP, a leaf version other than `0xc0` succeeds without execution, on
the merkle check alone. Every `0xc0` leaf is executed, at any depth: one
signature per signature site, under the per-input signature weight limit. A
depth-zero tree (`m = 0`, a one-byte control block) is an ordinary spend whose
root is the leaf's TapLeaf hash; draft 0.12 of the BIP made it anyone-can-spend,
and draft 0.13.0 (2026-12-04) restored execution. The wallet still builds every
address as a two-leaf tree, the signing leaf beside the TapLeaf hash of
`OP_RETURN`, and spends with a 33-byte control block: the BIP leaves that to
wallet policy, and every address handed out so far commits to that shape.

## Overloaded tapscript signature opcodes

P2QH leaves reuse existing BIP 342 tapscript signature-check opcodes, with no
new opcode numbers:

| Opcode                   | Byte | Role                                                                      |
| ------------------------ | ---- | ------------------------------------------------------------------------- |
| `OP_CHECKSIG`            | 0xac | Primary overloaded verifier                                               |
| `OP_CHECKSIGVERIFY`      | 0xad | Same as `OP_CHECKSIG`, fails on invalid sig                               |
| `OP_CHECKSIGADD`         | 0xba | Overloaded verifier (one sig site per opcode; see BIP342 deviation below) |
| `OP_CHECKMULTISIG`       | 0xae | N-site overload (`OP_0 PUSH pk… OP_N`); not Bitcoin M-of-N                |
| `OP_CHECKMULTISIGVERIFY` | 0xaf | Same as `OP_CHECKMULTISIG`, fails on invalid sig                          |

### BIP342 deviations

`OP_CHECKSIGADD`: BIP342 pops `(pubkey, accumulator, sig)` from the stack and
increments the accumulator on success (MuSig2-style scripts). P2QH leaves treat
each `OP_CHECKSIGADD` like `OP_CHECKSIG`: one preceding pubkey push and one
witness signature per site. Key-aggregation scripts that rely on stack semantics
are not supported.

`OP_CHECKMULTISIG` / `OP_CHECKMULTISIGVERIFY`: Bitcoin classic multisig is
M-of-N (the witness supplies M ≤ N signatures). P2QH leaves require exactly N
witness signatures for the N pubkey pushes before `OP_N`, and each (pubkey, sig)
pair is verified independently via size-gated duck typing. For example,
`OP_0 PUSH pk₁ PUSH pk₂ OP_2 OP_CHECKMULTISIG` requires two witness signatures,
not one as a 1-of-2 would. `OP_N` must equal the number of pushes after the
`OP_0`.

At each signature-check site the enforcer
(`schemes::verify_overloaded_checksig`):

1. Extracts the pubkey from the immediately preceding push
   (`PUSH <pk> OP_CHECKSIG`).
2. The signature's size (witness element, in script order) selects the scheme;
   every scheme has a distinct signature length.
3. The pubkey's size must be the selected scheme's. Mismatches are rejected.
4. Parses the optional trailing sighash byte (a bare canonical-length signature
   means `SIGHASH_DEFAULT`).
5. Recomputes the tapscript sighash with the parsed type and verifies, in the
   scheme's pure mode with an empty context.

| Sig size (bytes) | Scheme                        | Pubkey size |
| ---------------- | ----------------------------- | ----------- |
| 2420             | ML-DSA-44 (FIPS 204)          | 1312        |
| 3309             | ML-DSA-65 (FIPS 204)          | 1952        |
| 4627             | ML-DSA-87 (FIPS 204)          | 2592        |
| 7856             | SLH-DSA-SHA2-128s (FIPS 205)  | 32          |
| 16224            | SLH-DSA-SHA2-192s (FIPS 205)  | 48          |
| 29792            | SLH-DSA-SHAKE-256s (FIPS 205) | 64          |

A P2QH leaf is matched against a template, not executed. It must be exactly a
sequence of signature sites, each one of:

- `PUSH <pk>` followed directly by `OP_CHECKSIG`, `OP_CHECKSIGVERIFY` or
  `OP_CHECKSIGADD`;
- `OP_0`, then N pubkey pushes, then `OP_N`, then `OP_CHECKMULTISIG` or
  `OP_CHECKMULTISIGVERIFY`;

each optionally followed by one `OP_BOOLAND` or `OP_VERIFY`, every push in its
minimal form. Every site's signature must verify. So the matcher refuses:

- any other opcode: an `OP_SUCCESSx`, a timelock, a hash lock, a branch;
- a push no site consumes, before, between or after the sites;
- an `OP_N` that does not lead directly to its `OP_CHECKMULTISIG` (so a trailing
  `OP_1`, or Bitcoin's leading `OP_M` of an M-of-N), a missing `OP_0`, or an
  `OP_N` other than the number of keys;
- a Schnorr (32-byte) key with a 64 or 65-byte signature. BIP 360 itself would
  run this as an ordinary BIP 340 check; it is refused here on purpose, so that
  a P2QH output can only ever be spent by a post-quantum signature as a matter
  of rule, not of which leaves a wallet chose to commit to.

A leaf BIP342 would fail on its final stack (`<pk> OP_CHECKSIGVERIFY`, two
`OP_CHECKSIG` sites in a row) is accepted once its signatures verify.

The witness carries one signature per site, in script order: witness element `i`
is the signature for site `i`. That is the reverse of BIP342, where the first
signature check pops the last witness element.

Multi-site leaves (`OP_CHECKSIGADD`, `OP_CHECKMULTISIG`) consume one signature
per site in script execution order. An input's signatures together may weigh at
most 65,536 WU (`MAX_PQC_SIG_WU_PER_INPUT` in `limits.rs`): room for the two
largest, SLH-DSA-SHAKE-256s (29,792 bytes) and ML-DSA-87 (4,627 bytes), with
their sighash bytes, so a two-site leaf can pair a category-5 scheme of each
family. The cap is what bounds the verification work one input can demand, since
a stock node counts no sigops for a witness-v2 input.

Exclusion (different algorithms in different leaves) is a wallet/miner concern;
the enforcer validates whichever leaf is revealed.

## Enforcement points

The enforcer runs beside one unmodified node and follows its tip and mempool
over ZMQ `sequence`.

- Block connect (`CusfEnforcer::connect_block`): validates every non-coinbase
  transaction of every block the node connects. Prevouts come from the
  persistent P2QH UTXO set, the block's own outputs, and, for the co-inputs a
  P2QH or vault spend needs from earlier blocks, the node (`getblock` verbosity
  3). A failed fetch aborts the sync to be retried; it is never a verdict on the
  block.
- Mempool (`accept_tx`): checked at the next block's height. No parent prevouts
  are available there, so P2QH spends cannot be checked. Stock Core never relays
  them; the wallet builds and queues them for the enforcer's own block template,
  and block connect is authoritative.
- Block proposals (`getblocktemplate` proposal mode): the rules run as at block
  connect, with the prevouts they need from the node's UTXO set (`gettxout`),
  since the node has not seen the block.
- A rejected block is invalidated on the node (`invalidateblock`), so the node's
  chain follows the stricter rules.

## Replay protection on eCash

On an eCash fork every P2QH spend the wallet builds carries the fork's
replay-protection lock time with a non-final input, so it never confirms on
Bitcoin. The tapscript rules refuse that lock time under
`OP_CHECKLOCKTIMEVERIFY`, as eCash's nodes do.

## Dependencies

- `libcrux-ml-dsa`: ML-DSA (FIPS 204), pure Rust with formally verified
  arithmetic.
- `slh-dsa`: SLH-DSA (FIPS 205), pure Rust (RustCrypto).

Both run in pure mode with an empty context; `validator/pqc/pq.rs` wraps them.
NIST's ACVP signature-verification vectors (`validator/pqc/vectors/`, extracted
by `scripts/extract_acvp_sigver.py`) run as unit tests.

## Module layout

The rule group is `lib/validator/pqc/`: `mod.rs` holds the entry points, and
`signer.rs` the spend construction the wallet and the tests use.
`lib/validator/rule_params.rs` carries the activation height and the
replay-protection lock time, and `lib/validator/dbs/p2qh_utxos.rs` is the LMDB
store of confirmed P2QH outputs and of every P2QH scriptPubKey ever seen.

## Wallet-derived keys

P2QH keys and the BIP 345 vault's Key #1 belong to the enforcer's own BDK wallet
(`--enable-wallet`) and derive from its 12-word BIP39 mnemonic, so the words
alone recover them. The P2QH and vault RPCs live on `WalletService` and need the
wallet; block validation stays wallet-less.

The wallet derives one root from its seed,
`HMAC-SHA512("bip360p/p2qh/root/<SLIP-44 coin type>", BIP39 seed)[..32]`, and
every P2QH key and vault Key #1 is HKDF-SHA512 of that root at a per-scheme
index, see `lib/wallet/p2qh_derive.rs`. The chain from seed to post-quantum key
is hash-only, and there is no xpub-style public derivation (BIP 360 notes that
xpubs leak quantum-vulnerable keys). The root is held in memory while the wallet
is unlocked; `p2qh.mdb` holds a fingerprint of it plus the derived records,
never the root. Restoring a different mnemonic into a data dir that already
derived keys is refused.

- `CreateP2qhAddress` hands out the next index per scheme; `SpendP2qh` change
  goes to the next index. Keys are never random.
- Like Core's keypool, the store keeps 20 derived-but-unused records per scheme,
  so a payment to a key minted elsewhere from the same seed is recognised as it
  confirms.
- The validator records every P2QH scriptPubKey it has ever seen (spent or not)
  next to its UTXO set. After a restore into a fresh data dir the wallet walks
  the indices from 0 against that set once it is at tip, stopping 100 never-seen
  indices past the last seen one, so a run of spent-out change indices does not
  hide later keys. It reruns on every start until it once succeeds. There is no
  rescan RPC. `ListP2qhOutputs` lists the confirmed P2QH outputs paying any
  derived key.
- Vault keys. The vault has two keys:
  - Key #1, the trigger key, is hot. It derives from the seed and only starts a
    withdrawal, which waits out the spend delay.
  - Key #2, the recovery key, is cold. The caller supplies it as an address, an
    xpub or a descriptor, and it is never derived from the seed. During the
    delay, anyone holding the vault's parameters can sweep the coins to it.
- Key #1's index. It follows from the vault parameters alone: the first four
  bytes of
  `tagged_hash("bip360p/vault-index", recovery scriptPubKey || spend delay LE)`,
  read little-endian, with the top bit cleared. The same parameters always give
  the same vault address. The parameters (Key #2 and the spend delay) are public
  data, not seed-derived, so back them up next to the words.
- Restoring a vault. In a fresh data dir, run `ConfigureVault` with the same
  parameters. The enforcer derives that one vault address and scans the node's
  UTXO set (`scantxoutset`) for outputs paying it, so the vaulted coins
  reappear. Deposits to every vault configured before are tracked as well.
- Withdrawals under way at a restore. A trigger output commits only to a hash of
  its destination, so no scan finds it. `ConfigureVault` with new parameters
  therefore applies the last `spend delay` blocks before the scan again, and
  recognises a trigger by the leaf it reveals: a withdrawal (or a thief's
  trigger) started in that window is tracked and recoverable to Key #2. One
  started earlier may already be completable and is not looked for. Every
  trigger of a tracked vault is tracked, whatever target its witness names, so
  one made with a stolen Key #1 can be recovered.
- Fees for triggers and recoveries. Both carry their whole input value, so the
  wallet adds a confirmed coin of its own to pay the fee, at the queue's minimum
  feerate. That coin stays out of every other spend the wallet builds, and a
  send that names it is refused, until the vault spend is mined or leaves the
  queue: spending it elsewhere would drop the vault spend.
- A caller-funded recovery. If the wallet has been drained, the recovery fee can
  come from outside: `RecoverVault` takes a `funding_psbt`, whose rules are in
  the comment on `RecoverVaultRequest` in
  `proto/cusf/mainchain/v1/wallet.proto`. The enforcer appends the vault input.
  Its recovery witness holds no signature, and an `ANYONECANPAY` signature
  commits to neither the other inputs nor its own index, so the funder's
  signatures stay valid.
- The withdrawal's fee. It is fixed when the withdrawal is triggered (CTV
  commits to it), so a trigger whose withdrawal fee is already below the queue's
  feerate is refused. `CompleteUnvault` pays exactly that fee and cannot add to
  it, so a withdrawal whose fee has since fallen below the queue's floor waits
  until the floor drops again. Leave headroom when choosing the withdrawal fee.
- How the stores follow the chain. The vault and tapscript stores keep a cursor,
  the last block they applied. On every block they catch up from it: they unwind
  to the common ancestor after a reorg and replay any blocks they missed while
  the enforcer was down or the wallet locked.

The wallet has its own mnemonic, shared with no other wallet. The regular coins
that fund P2QH addresses and pay fees come from its own balance. A frontend that
manages several wallets can derive this phrase from one master seed (BIP 85, for
instance) so a single backup still covers everything; the enforcer only ever
sees the 12 words in its seed file.

## Verification

```bash
just test-pqc                     # P2QH unit tests: per-scheme roundtrips, rejection matrix, NIST and BIP 360 vectors
just verify                       # fmt-check, unit tests, clippy, integration build
just it bip360_wallet_lifecycle   # end-to-end trial against stock bitcoind
cargo run --example integration_tests -- --list   # every trial
```

Each `bip360_*` trial describes itself in its module doc. Together they cover
the wallet lifecycle and restore, enforcement in every mode, invalid spends and
the spend shapes the wallet never builds, the spend queue through reorgs, and
the vault and tapscript flows.
