# KDR v1 in ProVerif

A symbolic model of the KEM double ratchet (`hpqc::protocols::kdr`) in
[ProVerif](https://bblanchet.gitlabpages.inria.fr/proverif/). It is for
people who review or change KDR and want to know which security claims a
machine has checked, and under which assumptions. The protocol is
specified in [`docs/kdr.md`](../../docs/kdr.md).

## Is it for you?

The model checks the protocol, not the Rust code. It checks a fixed
script of six messages, with an ideal KEM and AEAD and an active network
attacker who can also read the parties' state at chosen points. Within
that, it checks secrecy, authentication, forward secrecy, header secrecy,
and recovery after a state leak. It does not cover the handshake that
produces the shared secret, the skipped-key limits, persistence, or
computational security.

## Run it

Install ProVerif 2.05 from its source tarball (it needs OCaml; run
`./build`). Then, from this directory, run one scenario at a time:

    proverif -lib kdr scenarios/secrecy.pv

Each query prints one `RESULT` line. A file takes between 3 s and 22 min
(`heal_repeat_he.pv`) and at most 2 GB of memory. The exception is
`he_counters.pv`, which does not finish (see the results).

## Map

- [`kdr.pvl`](kdr.pvl): the model, loaded by every scenario as a
  ProVerif library (`-lib` requires the `.pvl` extension).
- [`scenarios/`](scenarios/): one file per compromise scenario and
  header mode, each with its queries and a comment naming its leaks.

## What is modeled

The script is `A1_0 A1_1 | B1_0 | A2_0 | B2_0 | A3_0`. Every message
except `A1_1` starts a new chain with a KEM ratchet step. B may receive
the A1 chain out of order, which stores and later uses a skipped key.
The KDFs, labels, header layout, AEAD associated data and header keys
follow `kdr.rs`. A state leak gives the attacker everything the
`Ratchet` holds at that point, including any stored skipped keys.

Abstractions and deliberate restrictions:

- The KEM is one ideal IND-CCA KEM. The hybrid combiner and ML-KEM's
  implicit rejection are not modeled; decapsulating a foreign ciphertext
  fails.
- AES-256-GCM-SIV is an ideal AEAD. HKDF, BLAKE2b and BLAKE2Xb are
  random functions; `lp()` encodings are tuples.
- With a working RNG, the hedged seed `HKDF(r, rk, hedge)` is a fresh
  secret. It is computed exactly in the failed-RNG scenario.
- At each step, a receiver accepts only the path the script expects. The
  code would also accept a forged later message in a chain the attacker
  already holds, or a ratchet step where the script has a chain message.
  These are capabilities the attacker already has in the compromise
  scenarios, at other positions.
- `n` must match the script; `max_skip`, `max_skipped_total`,
  `max_skipped_age`, `DuplicateMessage` beyond single delivery, and
  `to_bytes`/`from_bytes` are not modeled.

No difference was found between the model and `kdr.rs` in the KDF
inputs, header contents, the header key used at each step, or the state
contents at each leak point.

## Results

Without compromise (`secrecy`, `auth_none`, `auth_badrng`, `header`):

| Property | Result |
|---|---|
| Script runs to its end (sanity check) | reachable |
| Every plaintext is secret, working or failed RNG | true |
| Every plaintext is accepted once, only as sent, at its position (injective) | true, both RNG cases |
| Header encryption: header `pk` and `ct` are secret | true |
| Plain headers: `pk` is public (sanity check) | false, as expected |
| Header encryption hides the counters (`he_counters`, equivalence) | unresolved: not proved, no attack found within 60 min |

Forward secrecy (`fs_*`): each of A1_0, A1_1, B1_0, A2_0 and B2_0 stays
secret when both parties' states leak at every point after each has
processed it. All true.

Healing (`heal_<scenario>_<plain|he>`). For every message T after the
leak, four queries are asked: S, T is secret if every earlier delivery
was passive; S\*, T is secret against an active attacker; U, T is
authentic if every earlier delivery was passive; U\*, T is authentic
against an active attacker. Both header modes give the same results
except one: S\* for A3_0 under A_POST is false with plain headers and
cannot be proved with header encryption.

| Scenario | Leak | Lost (S false) | Secret again from (S true) | Authentic again from (U true) |
|---|---|---|---|---|
| A_MID | A, between A1_0 and A1_1 | A1_1, B1_0 | A2_0 | B2_0 |
| A_PRE | A, before its A2 turn | B1_0 | A2_0 | B2_0 |
| A_POST | A, after its A2 key pair is drawn | A2_0, B2_0 | A3_0 | past the script |
| B_POST | B, after its B1 key pair is drawn | B1_0, A2_0 | B2_0 | A3_0 |
| B_PRE | B, before its B2 turn | A2_0 | B2_0 | A3_0 |
| BOTH_PRE | A_PRE and B_PRE together | A2_0 | B2_0 | A3_0 |
| B_SKIP | B, holding A1_0's skipped key | A1_0, B1_0, A2_0 | B2_0 | A3_0 |
| REPEAT | A, mid-chain and again after A2_0 | A1_1, B1_0; then B2_0 | A2_0; then A3_0 | past the script |

How to read the results:

- Secrecy returns at the first message encapsulated to a key pair drawn
  after the leak, provided the message carrying that public key was
  delivered as sent.
- Authentication returns one message later. Until the receiver completes
  its own turn, the attacker can compute its next root key and forge the
  next epoch. Any ratchet without signed epochs has this limit.
- Every S\* and U\* after a leak is false or cannot be proved. An
  attacker who stays active can forge the message that carries the new
  public key and sit in the middle. This is inherent without long-term
  authentication.
- A leaked skipped key exposes only its own message (B_SKIP heals like
  B_POST).

Every false result is one of these expected limits. ProVerif found no
attack beyond them.

## Status

The model covers KDR v1 (header version `0x01`) and was checked with
ProVerif 2.05. Change it together with `kdr.rs` and `docs/kdr.md`, and
rerun the affected scenarios.
