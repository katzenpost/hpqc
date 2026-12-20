# KDR v1 in ProVerif

A symbolic model of the KEM double ratchet in `rust/src/protocols/kdr.rs`
(spec: `docs/kdr.md`), checked with ProVerif 2.05. Its main subject is
healing: what an attacker who has stolen a party's state can still read
or forge, and when that stops.

## What is modeled

`kdr.pvl` holds the protocol; each `.pv` file is one set of queries.

- KDF structure and labels as in the code: `KDF_INIT` (SK, salt 0, info
  `L_init ‖ SUITE_ID ‖ he ‖ AD`) → RK0, HKA, NHKB; `KDF_RK` = HKDF(ss, rk,
  `L_root`) → rk', ck, nhk; `KDF_CK` = (PRF(ck, 02), PRF(ck, 01));
  `KDF_MK` = HKDF(mk, 0, `L_message`) → key, nonce; `RATCHET_KEYS` hedged as
  HKDF(r, rk, `L_hedge`) → keypair seed and encapsulation coins.
- Header `(0x01, pn, n, pk, ct)`; body AAD `(AD, header field)`. With header
  encryption the field is `(nonce, AEAD(hks, nonce, header, (L_header, AD)))`.
- Receive paths: a stored skipped key (step 1), the same chain (step 2: plain
  headers compare pk; header encryption opens under hkr), and a new key
  (step 3: plain headers see a new pk; header encryption opens under nhkr).
  Decapsulation, the turn and the commit follow only a verified tag.
- Both modes, plain and header encrypted.
- A fixed script of six messages per session, in this order: A1_0, A1_1 (A), B1_0
  (B), A2_0 (A), B2_0 (B), A3_0 (A). That is three turns by A and two by B.
  Every file runs an unbounded number of sessions in parallel.
- The attacker owns the network. Every message goes out on the public
  channel. Every delivery comes either from the sender untouched (passive),
  or from the attacker through a forwarder that logs `Active` for that
  position. Through the forwarder the attacker can inject any term it can
  build, replay, and drop. B may take the A1 chain out of order (A1_1, then
  A1_0 under the stored skipped key).
- Compromise is an explicit leak of a party's whole state `(rk, sk, cks, ckr,
  hks, hkr, nhks, nhkr)`, plus any stored skipped key, at a fixed point
  P0..P5. A point right after a turn comes after the new key pair was drawn.
  The script comment in `kdr.pvl` lists the points. A failed RNG is modeled
  as a public draw `r`.

## What is abstracted

- Hybrid KEM: one IND-CCA KEM (`enc_ct`/`enc_ss`/`decaps`). Decapsulation of a
  ciphertext not made for the key fails, while ML-KEM would return an
  implicit-rejection secret. That secret is unknown to everyone, so the body
  fails to open in both cases.
- The AEAD, HKDF and PRF are ideal: free functions with no algebra.
- Turns are bounded to the six-message script. Apart from the A1 chain
  reordering, delivery is in order. `MAX_SKIP`, the skipped-key limits and
  expiry, and persistence are not modeled. `pn` is sent but never checked
  (the receiver checks `n`).
- With a working RNG the hedge output HKDF(r, rk, `L_hedge`) is a fresh name.
  That is sound because r is secret and fresh, so the output is unknown and
  independent. Writing it as HKDF(r, rk, …) makes every rk depend on the KEM
  output it produced, a loop resolution does not leave. With a failed RNG
  (scenario BADRNG) the KDF is used as written, with r public.
- Each session runs one compromise scenario, fixed by `allow(scenario, party,
  point)`, and each file checks one scenario. A leak is a snapshot of the
  state at that point.

## Healing

Each `heal_<scenario>_<mode>.pv` file leaks one snapshot and then asks four
questions about every later message T:

- **S**: T is secret if every delivery before T was passive.
- **S\***: T is secret against an active attacker.
- **U**: T is authentic, that is accepted only as sent, if every delivery
  before T was passive.
- **U\***: T is authentic against an active attacker.

Plain headers and header encryption gave the same answers in every scenario.
The one difference is S\* for A3_0 under A_POST: false with plain headers,
and "cannot be proved" with header encryption.

| Scenario | Leak | Lost: S false | Secrecy heals at (S true) | Authentication heals at (U true) |
|---|---|---|---|---|
| A_MID | A mid-chain, between A1_0 and A1_1 | A1_1, B1_0 | A2_0 | B2_0 |
| A_PRE | A right before its A2 turn | B1_0 | A2_0 | B2_0 |
| A_POST | A right after its A2 turn (A2 key pair drawn) | A2_0, B2_0 | A3_0 | after the script (U false for A3_0) |
| B_POST | B right after its B1 turn (B1 key pair drawn) | B1_0, A2_0 | B2_0 | A3_0 |
| B_PRE | B right before its B2 turn | A2_0 | B2_0 | A3_0 |
| BOTH_PRE | A_PRE and B_PRE together | A2_0 | B2_0 | A3_0 |
| B_SKIP | B with A1_0's key stored as skipped (A1_1 came first) | A1_0, B1_0, A2_0 | B2_0 | A3_0 |
| REPEAT | A mid-chain, and again right after sending A2_0 | A1_1, B1_0; then B2_0 | A2_0; again A3_0 | U false for A2_0, B2_0 and A3_0 (the second leak comes before B2_0) |

What the results show:

1. **What is lost.** A party's state holds its current key pair. Everything
   until the next encapsulation to a key pair the attacker does not hold is
   lost. That covers the rest of the leaking party's current chain, and the
   peer's next turn if that turn comes first, because it encapsulates to the
   leaked pk. When both parties leak (BOTH_PRE), the first turn
   (A2_0) still encapsulates to a leaked key, B's B1 key pair.
2. **Secrecy heals** at the leaking party's own next turn. Once both parties
   leak, it heals at the first turn that encapsulates to a key pair drawn
   after the leak. The condition is that the message carrying the peer's
   new pk was delivered as sent. ProVerif proves S for that message and
   every message after it, in every scenario and both modes.
3. **Authentication heals one message later.** It needs the receiver of the
   healing message to complete a turn of its own. Until then the receiver's
   root key, the one it will use for the next epoch, is computable from the
   leak, so the attacker can open that epoch itself. It encapsulates to the
   receiver's public pk with a key pair of its own, and the receiver accepts.
   Every U false at the healing message is this forgery, with no
   tampering of earlier deliveries. Any ratchet whose epochs carry no
   signature has this limit. The first message after it (U true above) is
   authentic. For A_POST and the second leak in REPEAT that message is past
   the six-message bound.
4. **An attacker who stays active keeps control.** Every S\* is false or
   cannot be proved. In each, the attacker tampers with the one delivery
   before the healing message (the proved queries name it):

   | Scenario | Healing message read only after tampering with |
   |---|---|
   | A_MID, A_PRE, REPEAT | B1_0 (for A2_0) |
   | A_POST, REPEAT (second leak) | B2_0 (for A3_0) |
   | B_POST, B_PRE, BOTH_PRE, B_SKIP | A2_0 (for B2_0) |

   That message carries the peer's new pk to the leaking party. The attacker
   can forge it (point 3) with a key pair of its own, so the leaking party
   encapsulates to the attacker, a man in the middle. Trace (heal_a_post_plain,
   S\* A3_0): the attacker sends A its own B2_0 under A's leaked root key, A
   accepts it and encapsulates A3_0 to the attacker's key, and the attacker
   decrypts A3_0. This is inherent to any ratchet without long-term
   authentication. For later messages the derivations need tampering with
   two deliveries, for example B1_0 and B2_0 for A3_0 under A_MID.
5. **Repeated compromise** heals again by the same rule: after the second
   leak, A3_0 is secret if B2_0 was delivered as sent.
6. **Skipped keys.** A stored skipped key leaks with the state, so the
   attacker reads and can forge the message it belongs to (A1_0). It gives
   nothing beyond that: B_SKIP heals exactly like B_POST. A stored key is a
   message key and cannot reach a root or chain key.

Every false result above is one of the expected limits in points 1, 3, 4
and 6. ProVerif found no defect in KDR.

## Other properties

- **Secrecy and authentication without compromise** (secrecy.pv,
  auth_none.pv, auth_badrng.pv): every plaintext is secret and accepted
  once, only as sent, in its position and session. This holds with a working
  RNG and also with a failed one (every draw public), where the hedge with
  rk keeps the keys secret. The script runs to its end (reachability
  checks).
- **Forward secrecy** (fs_*.pv): each message stays secret when both
  parties' states leak at every point after each has processed it.
- **Header secrecy** (header.pv): with header encryption, the pk and ct of
  every header stay secret. With plain headers the pk is public (check,
  false).
- **Header counters** (he_counters.pv): unresolved. The query asks whether
  A1_1 carrying (pn, n) = (0, 1) can be told apart from (2, 0) with header
  encryption and no leaks. ProVerif printed "Could not find a trace
  corresponding to this derivation" and `RESULT Observational equivalence
  cannot be proved.` Its derivation replays A1_1's sealed header in A1_0's
  slot: B's check `n = 0` then succeeds on one side and fails on the other.
  Both sides reject the message after that (the body cannot open), and
  nothing observable differs. This is a known limit of diff-equivalence.
  ProVerif then searched for simplified processes until the 60-minute cap,
  using 49 MB, and found neither a proof nor an attack.
- No mismatch was found between `kdr.rs` and `docs/kdr.md` in the parts
  modeled.

## How to run

ProVerif 2.05 from <https://bblanchet.gitlabpages.inria.fr/proverif/>,
built with OCaml (`./build`). From this directory:

    proverif -lib kdr secrecy.pv

Run each `.pv` file the same way. Each file takes between 3 s and 22 min
(heal_repeat_he) and uses at most 2 GB of memory. Run one at a time.

## Why the first versions ran out of memory

The early models grew past 5 GB and did not finish. The causes, and the
changes that removed them:

1. **Default name arguments.** ProVerif gives each `new` the session's
   earlier inputs as arguments. Every received message carries nested
   KDF terms, so names grew with each turn. The model now writes `new x[]`.
2. **A KEM / root-key loop.** With the hedge written as HKDF(r, rk, …), each
   rk contains the encapsulation it produced, so clauses could unfold
   without bound. The hedge output is now a fresh name when the RNG works
   (sound, see above).
3. **Leak events in queries.** Compromise was first logged as events and
   named in the queries. Every clause then carried a subset of those events,
   and the number of clauses grew combinatorially. Compromise is now fixed per scenario through `allow`.
4. **Scenarios and modes in one process.** Scenarios interact through the
   attacker, so all of them in one process multiplied the clauses. Each file
   now runs one scenario, and each healing file runs one mode.

## Results

Verbatim `RESULT` lines from ProVerif 2.05, with each file's time and peak
memory. "cannot be proved" means ProVerif found a derivation but no trace.

`secrecy.pv` (42 s, 232 MB)

```
RESULT not event(DoneA(NONE,s_36)) is false.
RESULT not event(DoneB(NONE,s_36)) is false.
RESULT not event(DoneA(BADRNG,s_36)) is false.
RESULT not (event(Sent(NONE,s_36,p_24,m_32)) && attacker(m_32)) is true.
RESULT not (event(Sent(BADRNG,s_36,p_24,m_32)) && attacker(m_32)) is true.
```

`header.pv` (5 s, 70 MB)

```
RESULT not (event(SentHdr(NONE,true,s_18,p_12,pk,ct)) && attacker(pk)) is true.
RESULT not (event(SentHdr(NONE,true,s_18,p_12,pk,ct)) && attacker(ct)) is true.
RESULT not (event(SentHdr(NONE,false,s_18,p_12,pk,ct)) && attacker(pk)) is false.
```

`auth_none.pv` (21 s, 729 MB)

```
RESULT inj-event(Recv(NONE,s_18,p_12,m_16)) ==> inj-event(Sent(NONE,s_18,p_12,m_16)) is true.
```

`auth_badrng.pv` (56 s, 2075 MB)

```
RESULT inj-event(Recv(BADRNG,s_18,p_12,m_16)) ==> inj-event(Sent(BADRNG,s_18,p_12,m_16)) is true.
```

`fs_a1_0.pv` (98 s, 193 MB)

```
RESULT not (event(Sent(FS_A1_0,s_18,A1_0,m_16)) && attacker(m_16)) is true.
```

`fs_a1_1.pv` (80 s, 200 MB)

```
RESULT not (event(Sent(FS_A1_1,s_18,A1_1,m_16)) && attacker(m_16)) is true.
```

`fs_b1_0.pv` (13 s, 168 MB)

```
RESULT not (event(Sent(FS_B1_0,s_18,B1_0,m_16)) && attacker(m_16)) is true.
```

`fs_a2_0.pv` (14 s, 122 MB)

```
RESULT not (event(Sent(FS_A2_0,s_18,A2_0,m_16)) && attacker(m_16)) is true.
```

`fs_b2_0.pv` (3 s, 90 MB)

```
RESULT not (event(Sent(FS_B2_0,s_18,B2_0,m_16)) && attacker(m_16)) is true.
```

`heal_a_mid_plain.pv` (128 s, 327 MB)

```
RESULT event(Sent(A_MID,s_9,A1_1,m_8)) && attacker(m_8) ==> event(Active(A_MID,s_9,A1_0)) is false.
RESULT not (event(Sent(A_MID,s_9,A1_1,m_8)) && attacker(m_8)) is false.
RESULT event(Recv(A_MID,s_9,A1_1,m_8)) ==> event(Sent(A_MID,s_9,A1_1,m_8)) || event(Active(A_MID,s_9,A1_0)) is false.
RESULT event(Recv(A_MID,s_9,A1_1,m_8)) ==> event(Sent(A_MID,s_9,A1_1,m_8)) is false.
RESULT event(Sent(A_MID,s_9,B1_0,m_8)) && attacker(m_8) ==> event(Active(A_MID,s_9,A1_0)) || event(Active(A_MID,s_9,A1_1)) is false.
RESULT not (event(Sent(A_MID,s_9,B1_0,m_8)) && attacker(m_8)) is false.
RESULT event(Recv(A_MID,s_9,B1_0,m_8)) ==> event(Sent(A_MID,s_9,B1_0,m_8)) || event(Active(A_MID,s_9,A1_0)) || event(Active(A_MID,s_9,A1_1)) is false.
RESULT event(Recv(A_MID,s_9,B1_0,m_8)) ==> event(Sent(A_MID,s_9,B1_0,m_8)) is false.
RESULT event(Sent(A_MID,s_9,A2_0,m_8)) && attacker(m_8) ==> event(Active(A_MID,s_9,A1_0)) || event(Active(A_MID,s_9,A1_1)) || event(Active(A_MID,s_9,B1_0)) is true.
RESULT not (event(Sent(A_MID,s_9,A2_0,m_8)) && attacker(m_8)) cannot be proved.
RESULT event(Recv(A_MID,s_9,A2_0,m_8)) ==> event(Sent(A_MID,s_9,A2_0,m_8)) || event(Active(A_MID,s_9,A1_0)) || event(Active(A_MID,s_9,A1_1)) || event(Active(A_MID,s_9,B1_0)) is false.
RESULT event(Recv(A_MID,s_9,A2_0,m_8)) ==> event(Sent(A_MID,s_9,A2_0,m_8)) cannot be proved.
RESULT event(Sent(A_MID,s_9,B2_0,m_8)) && attacker(m_8) ==> event(Active(A_MID,s_9,A1_0)) || event(Active(A_MID,s_9,A1_1)) || event(Active(A_MID,s_9,B1_0)) || event(Active(A_MID,s_9,A2_0)) is true.
RESULT not (event(Sent(A_MID,s_9,B2_0,m_8)) && attacker(m_8)) cannot be proved.
RESULT event(Recv(A_MID,s_9,B2_0,m_8)) ==> event(Sent(A_MID,s_9,B2_0,m_8)) || event(Active(A_MID,s_9,A1_0)) || event(Active(A_MID,s_9,A1_1)) || event(Active(A_MID,s_9,B1_0)) || event(Active(A_MID,s_9,A2_0)) is true.
RESULT event(Recv(A_MID,s_9,B2_0,m_8)) ==> event(Sent(A_MID,s_9,B2_0,m_8)) cannot be proved.
RESULT event(Sent(A_MID,s_9,A3_0,m_8)) && attacker(m_8) ==> event(Active(A_MID,s_9,A1_0)) || event(Active(A_MID,s_9,A1_1)) || event(Active(A_MID,s_9,B1_0)) || event(Active(A_MID,s_9,A2_0)) || event(Active(A_MID,s_9,B2_0)) is true.
RESULT not (event(Sent(A_MID,s_9,A3_0,m_8)) && attacker(m_8)) cannot be proved.
RESULT event(Recv(A_MID,s_9,A3_0,m_8)) ==> event(Sent(A_MID,s_9,A3_0,m_8)) || event(Active(A_MID,s_9,A1_0)) || event(Active(A_MID,s_9,A1_1)) || event(Active(A_MID,s_9,B1_0)) || event(Active(A_MID,s_9,A2_0)) || event(Active(A_MID,s_9,B2_0)) is true.
RESULT event(Recv(A_MID,s_9,A3_0,m_8)) ==> event(Sent(A_MID,s_9,A3_0,m_8)) cannot be proved.
```

`heal_a_mid_he.pv` (244 s, 465 MB)

```
RESULT event(Sent(A_MID,s_9,A1_1,m_8)) && attacker(m_8) ==> event(Active(A_MID,s_9,A1_0)) is false.
RESULT not (event(Sent(A_MID,s_9,A1_1,m_8)) && attacker(m_8)) is false.
RESULT event(Recv(A_MID,s_9,A1_1,m_8)) ==> event(Sent(A_MID,s_9,A1_1,m_8)) || event(Active(A_MID,s_9,A1_0)) is false.
RESULT event(Recv(A_MID,s_9,A1_1,m_8)) ==> event(Sent(A_MID,s_9,A1_1,m_8)) is false.
RESULT event(Sent(A_MID,s_9,B1_0,m_8)) && attacker(m_8) ==> event(Active(A_MID,s_9,A1_0)) || event(Active(A_MID,s_9,A1_1)) is false.
RESULT not (event(Sent(A_MID,s_9,B1_0,m_8)) && attacker(m_8)) is false.
RESULT event(Recv(A_MID,s_9,B1_0,m_8)) ==> event(Sent(A_MID,s_9,B1_0,m_8)) || event(Active(A_MID,s_9,A1_0)) || event(Active(A_MID,s_9,A1_1)) is false.
RESULT event(Recv(A_MID,s_9,B1_0,m_8)) ==> event(Sent(A_MID,s_9,B1_0,m_8)) is false.
RESULT event(Sent(A_MID,s_9,A2_0,m_8)) && attacker(m_8) ==> event(Active(A_MID,s_9,A1_0)) || event(Active(A_MID,s_9,A1_1)) || event(Active(A_MID,s_9,B1_0)) is true.
RESULT not (event(Sent(A_MID,s_9,A2_0,m_8)) && attacker(m_8)) cannot be proved.
RESULT event(Recv(A_MID,s_9,A2_0,m_8)) ==> event(Sent(A_MID,s_9,A2_0,m_8)) || event(Active(A_MID,s_9,A1_0)) || event(Active(A_MID,s_9,A1_1)) || event(Active(A_MID,s_9,B1_0)) is false.
RESULT event(Recv(A_MID,s_9,A2_0,m_8)) ==> event(Sent(A_MID,s_9,A2_0,m_8)) cannot be proved.
RESULT event(Sent(A_MID,s_9,B2_0,m_8)) && attacker(m_8) ==> event(Active(A_MID,s_9,A1_0)) || event(Active(A_MID,s_9,A1_1)) || event(Active(A_MID,s_9,B1_0)) || event(Active(A_MID,s_9,A2_0)) is true.
RESULT not (event(Sent(A_MID,s_9,B2_0,m_8)) && attacker(m_8)) cannot be proved.
RESULT event(Recv(A_MID,s_9,B2_0,m_8)) ==> event(Sent(A_MID,s_9,B2_0,m_8)) || event(Active(A_MID,s_9,A1_0)) || event(Active(A_MID,s_9,A1_1)) || event(Active(A_MID,s_9,B1_0)) || event(Active(A_MID,s_9,A2_0)) is true.
RESULT event(Recv(A_MID,s_9,B2_0,m_8)) ==> event(Sent(A_MID,s_9,B2_0,m_8)) cannot be proved.
RESULT event(Sent(A_MID,s_9,A3_0,m_8)) && attacker(m_8) ==> event(Active(A_MID,s_9,A1_0)) || event(Active(A_MID,s_9,A1_1)) || event(Active(A_MID,s_9,B1_0)) || event(Active(A_MID,s_9,A2_0)) || event(Active(A_MID,s_9,B2_0)) is true.
RESULT not (event(Sent(A_MID,s_9,A3_0,m_8)) && attacker(m_8)) cannot be proved.
RESULT event(Recv(A_MID,s_9,A3_0,m_8)) ==> event(Sent(A_MID,s_9,A3_0,m_8)) || event(Active(A_MID,s_9,A1_0)) || event(Active(A_MID,s_9,A1_1)) || event(Active(A_MID,s_9,B1_0)) || event(Active(A_MID,s_9,A2_0)) || event(Active(A_MID,s_9,B2_0)) is true.
RESULT event(Recv(A_MID,s_9,A3_0,m_8)) ==> event(Sent(A_MID,s_9,A3_0,m_8)) cannot be proved.
```

`heal_a_pre_plain.pv` (74 s, 255 MB)

```
RESULT event(Sent(A_PRE,s_9,B1_0,m_8)) && attacker(m_8) ==> event(Active(A_PRE,s_9,A1_0)) || event(Active(A_PRE,s_9,A1_1)) is false.
RESULT not (event(Sent(A_PRE,s_9,B1_0,m_8)) && attacker(m_8)) is false.
RESULT event(Recv(A_PRE,s_9,B1_0,m_8)) ==> event(Sent(A_PRE,s_9,B1_0,m_8)) || event(Active(A_PRE,s_9,A1_0)) || event(Active(A_PRE,s_9,A1_1)) is false.
RESULT event(Recv(A_PRE,s_9,B1_0,m_8)) ==> event(Sent(A_PRE,s_9,B1_0,m_8)) is false.
RESULT event(Sent(A_PRE,s_9,A2_0,m_8)) && attacker(m_8) ==> event(Active(A_PRE,s_9,A1_0)) || event(Active(A_PRE,s_9,A1_1)) || event(Active(A_PRE,s_9,B1_0)) is true.
RESULT not (event(Sent(A_PRE,s_9,A2_0,m_8)) && attacker(m_8)) cannot be proved.
RESULT event(Recv(A_PRE,s_9,A2_0,m_8)) ==> event(Sent(A_PRE,s_9,A2_0,m_8)) || event(Active(A_PRE,s_9,A1_0)) || event(Active(A_PRE,s_9,A1_1)) || event(Active(A_PRE,s_9,B1_0)) is false.
RESULT event(Recv(A_PRE,s_9,A2_0,m_8)) ==> event(Sent(A_PRE,s_9,A2_0,m_8)) is false.
RESULT event(Sent(A_PRE,s_9,B2_0,m_8)) && attacker(m_8) ==> event(Active(A_PRE,s_9,A1_0)) || event(Active(A_PRE,s_9,A1_1)) || event(Active(A_PRE,s_9,B1_0)) || event(Active(A_PRE,s_9,A2_0)) is true.
RESULT not (event(Sent(A_PRE,s_9,B2_0,m_8)) && attacker(m_8)) cannot be proved.
RESULT event(Recv(A_PRE,s_9,B2_0,m_8)) ==> event(Sent(A_PRE,s_9,B2_0,m_8)) || event(Active(A_PRE,s_9,A1_0)) || event(Active(A_PRE,s_9,A1_1)) || event(Active(A_PRE,s_9,B1_0)) || event(Active(A_PRE,s_9,A2_0)) is true.
RESULT event(Recv(A_PRE,s_9,B2_0,m_8)) ==> event(Sent(A_PRE,s_9,B2_0,m_8)) cannot be proved.
RESULT event(Sent(A_PRE,s_9,A3_0,m_8)) && attacker(m_8) ==> event(Active(A_PRE,s_9,A1_0)) || event(Active(A_PRE,s_9,A1_1)) || event(Active(A_PRE,s_9,B1_0)) || event(Active(A_PRE,s_9,A2_0)) || event(Active(A_PRE,s_9,B2_0)) is true.
RESULT not (event(Sent(A_PRE,s_9,A3_0,m_8)) && attacker(m_8)) cannot be proved.
RESULT event(Recv(A_PRE,s_9,A3_0,m_8)) ==> event(Sent(A_PRE,s_9,A3_0,m_8)) || event(Active(A_PRE,s_9,A1_0)) || event(Active(A_PRE,s_9,A1_1)) || event(Active(A_PRE,s_9,B1_0)) || event(Active(A_PRE,s_9,A2_0)) || event(Active(A_PRE,s_9,B2_0)) is true.
RESULT event(Recv(A_PRE,s_9,A3_0,m_8)) ==> event(Sent(A_PRE,s_9,A3_0,m_8)) cannot be proved.
```

`heal_a_pre_he.pv` (141 s, 400 MB)

```
RESULT event(Sent(A_PRE,s_9,B1_0,m_8)) && attacker(m_8) ==> event(Active(A_PRE,s_9,A1_0)) || event(Active(A_PRE,s_9,A1_1)) is false.
RESULT not (event(Sent(A_PRE,s_9,B1_0,m_8)) && attacker(m_8)) is false.
RESULT event(Recv(A_PRE,s_9,B1_0,m_8)) ==> event(Sent(A_PRE,s_9,B1_0,m_8)) || event(Active(A_PRE,s_9,A1_0)) || event(Active(A_PRE,s_9,A1_1)) is false.
RESULT event(Recv(A_PRE,s_9,B1_0,m_8)) ==> event(Sent(A_PRE,s_9,B1_0,m_8)) is false.
RESULT event(Sent(A_PRE,s_9,A2_0,m_8)) && attacker(m_8) ==> event(Active(A_PRE,s_9,A1_0)) || event(Active(A_PRE,s_9,A1_1)) || event(Active(A_PRE,s_9,B1_0)) is true.
RESULT not (event(Sent(A_PRE,s_9,A2_0,m_8)) && attacker(m_8)) cannot be proved.
RESULT event(Recv(A_PRE,s_9,A2_0,m_8)) ==> event(Sent(A_PRE,s_9,A2_0,m_8)) || event(Active(A_PRE,s_9,A1_0)) || event(Active(A_PRE,s_9,A1_1)) || event(Active(A_PRE,s_9,B1_0)) is false.
RESULT event(Recv(A_PRE,s_9,A2_0,m_8)) ==> event(Sent(A_PRE,s_9,A2_0,m_8)) is false.
RESULT event(Sent(A_PRE,s_9,B2_0,m_8)) && attacker(m_8) ==> event(Active(A_PRE,s_9,A1_0)) || event(Active(A_PRE,s_9,A1_1)) || event(Active(A_PRE,s_9,B1_0)) || event(Active(A_PRE,s_9,A2_0)) is true.
RESULT not (event(Sent(A_PRE,s_9,B2_0,m_8)) && attacker(m_8)) cannot be proved.
RESULT event(Recv(A_PRE,s_9,B2_0,m_8)) ==> event(Sent(A_PRE,s_9,B2_0,m_8)) || event(Active(A_PRE,s_9,A1_0)) || event(Active(A_PRE,s_9,A1_1)) || event(Active(A_PRE,s_9,B1_0)) || event(Active(A_PRE,s_9,A2_0)) is true.
RESULT event(Recv(A_PRE,s_9,B2_0,m_8)) ==> event(Sent(A_PRE,s_9,B2_0,m_8)) cannot be proved.
RESULT event(Sent(A_PRE,s_9,A3_0,m_8)) && attacker(m_8) ==> event(Active(A_PRE,s_9,A1_0)) || event(Active(A_PRE,s_9,A1_1)) || event(Active(A_PRE,s_9,B1_0)) || event(Active(A_PRE,s_9,A2_0)) || event(Active(A_PRE,s_9,B2_0)) is true.
RESULT not (event(Sent(A_PRE,s_9,A3_0,m_8)) && attacker(m_8)) cannot be proved.
RESULT event(Recv(A_PRE,s_9,A3_0,m_8)) ==> event(Sent(A_PRE,s_9,A3_0,m_8)) || event(Active(A_PRE,s_9,A1_0)) || event(Active(A_PRE,s_9,A1_1)) || event(Active(A_PRE,s_9,B1_0)) || event(Active(A_PRE,s_9,A2_0)) || event(Active(A_PRE,s_9,B2_0)) is true.
RESULT event(Recv(A_PRE,s_9,A3_0,m_8)) ==> event(Sent(A_PRE,s_9,A3_0,m_8)) cannot be proved.
```

`heal_a_post_plain.pv` (29 s, 203 MB)

```
RESULT event(Sent(A_POST,s_9,A2_0,m_8)) && attacker(m_8) ==> event(Active(A_POST,s_9,A1_0)) || event(Active(A_POST,s_9,A1_1)) || event(Active(A_POST,s_9,B1_0)) is false.
RESULT not (event(Sent(A_POST,s_9,A2_0,m_8)) && attacker(m_8)) is false.
RESULT event(Recv(A_POST,s_9,A2_0,m_8)) ==> event(Sent(A_POST,s_9,A2_0,m_8)) || event(Active(A_POST,s_9,A1_0)) || event(Active(A_POST,s_9,A1_1)) || event(Active(A_POST,s_9,B1_0)) is false.
RESULT event(Recv(A_POST,s_9,A2_0,m_8)) ==> event(Sent(A_POST,s_9,A2_0,m_8)) is false.
RESULT event(Sent(A_POST,s_9,B2_0,m_8)) && attacker(m_8) ==> event(Active(A_POST,s_9,A1_0)) || event(Active(A_POST,s_9,A1_1)) || event(Active(A_POST,s_9,B1_0)) || event(Active(A_POST,s_9,A2_0)) is false.
RESULT not (event(Sent(A_POST,s_9,B2_0,m_8)) && attacker(m_8)) is false.
RESULT event(Recv(A_POST,s_9,B2_0,m_8)) ==> event(Sent(A_POST,s_9,B2_0,m_8)) || event(Active(A_POST,s_9,A1_0)) || event(Active(A_POST,s_9,A1_1)) || event(Active(A_POST,s_9,B1_0)) || event(Active(A_POST,s_9,A2_0)) is false.
RESULT event(Recv(A_POST,s_9,B2_0,m_8)) ==> event(Sent(A_POST,s_9,B2_0,m_8)) is false.
RESULT event(Sent(A_POST,s_9,A3_0,m_8)) && attacker(m_8) ==> event(Active(A_POST,s_9,A1_0)) || event(Active(A_POST,s_9,A1_1)) || event(Active(A_POST,s_9,B1_0)) || event(Active(A_POST,s_9,A2_0)) || event(Active(A_POST,s_9,B2_0)) is true.
RESULT not (event(Sent(A_POST,s_9,A3_0,m_8)) && attacker(m_8)) is false.
RESULT event(Recv(A_POST,s_9,A3_0,m_8)) ==> event(Sent(A_POST,s_9,A3_0,m_8)) || event(Active(A_POST,s_9,A1_0)) || event(Active(A_POST,s_9,A1_1)) || event(Active(A_POST,s_9,B1_0)) || event(Active(A_POST,s_9,A2_0)) || event(Active(A_POST,s_9,B2_0)) is false.
RESULT event(Recv(A_POST,s_9,A3_0,m_8)) ==> event(Sent(A_POST,s_9,A3_0,m_8)) cannot be proved.
```

`heal_a_post_he.pv` (69 s, 321 MB)

```
RESULT event(Sent(A_POST,s_9,A2_0,m_8)) && attacker(m_8) ==> event(Active(A_POST,s_9,A1_0)) || event(Active(A_POST,s_9,A1_1)) || event(Active(A_POST,s_9,B1_0)) is false.
RESULT not (event(Sent(A_POST,s_9,A2_0,m_8)) && attacker(m_8)) is false.
RESULT event(Recv(A_POST,s_9,A2_0,m_8)) ==> event(Sent(A_POST,s_9,A2_0,m_8)) || event(Active(A_POST,s_9,A1_0)) || event(Active(A_POST,s_9,A1_1)) || event(Active(A_POST,s_9,B1_0)) is false.
RESULT event(Recv(A_POST,s_9,A2_0,m_8)) ==> event(Sent(A_POST,s_9,A2_0,m_8)) is false.
RESULT event(Sent(A_POST,s_9,B2_0,m_8)) && attacker(m_8) ==> event(Active(A_POST,s_9,A1_0)) || event(Active(A_POST,s_9,A1_1)) || event(Active(A_POST,s_9,B1_0)) || event(Active(A_POST,s_9,A2_0)) is false.
RESULT not (event(Sent(A_POST,s_9,B2_0,m_8)) && attacker(m_8)) is false.
RESULT event(Recv(A_POST,s_9,B2_0,m_8)) ==> event(Sent(A_POST,s_9,B2_0,m_8)) || event(Active(A_POST,s_9,A1_0)) || event(Active(A_POST,s_9,A1_1)) || event(Active(A_POST,s_9,B1_0)) || event(Active(A_POST,s_9,A2_0)) is false.
RESULT event(Recv(A_POST,s_9,B2_0,m_8)) ==> event(Sent(A_POST,s_9,B2_0,m_8)) is false.
RESULT event(Sent(A_POST,s_9,A3_0,m_8)) && attacker(m_8) ==> event(Active(A_POST,s_9,A1_0)) || event(Active(A_POST,s_9,A1_1)) || event(Active(A_POST,s_9,B1_0)) || event(Active(A_POST,s_9,A2_0)) || event(Active(A_POST,s_9,B2_0)) is true.
RESULT not (event(Sent(A_POST,s_9,A3_0,m_8)) && attacker(m_8)) cannot be proved.
RESULT event(Recv(A_POST,s_9,A3_0,m_8)) ==> event(Sent(A_POST,s_9,A3_0,m_8)) || event(Active(A_POST,s_9,A1_0)) || event(Active(A_POST,s_9,A1_1)) || event(Active(A_POST,s_9,B1_0)) || event(Active(A_POST,s_9,A2_0)) || event(Active(A_POST,s_9,B2_0)) is false.
RESULT event(Recv(A_POST,s_9,A3_0,m_8)) ==> event(Sent(A_POST,s_9,A3_0,m_8)) cannot be proved.
```

`heal_b_post_plain.pv` (147 s, 434 MB)

```
RESULT event(Sent(B_POST,s_9,B1_0,m_8)) && attacker(m_8) ==> event(Active(B_POST,s_9,A1_0)) || event(Active(B_POST,s_9,A1_1)) is false.
RESULT not (event(Sent(B_POST,s_9,B1_0,m_8)) && attacker(m_8)) is false.
RESULT event(Recv(B_POST,s_9,B1_0,m_8)) ==> event(Sent(B_POST,s_9,B1_0,m_8)) || event(Active(B_POST,s_9,A1_0)) || event(Active(B_POST,s_9,A1_1)) is false.
RESULT event(Recv(B_POST,s_9,B1_0,m_8)) ==> event(Sent(B_POST,s_9,B1_0,m_8)) is false.
RESULT event(Sent(B_POST,s_9,A2_0,m_8)) && attacker(m_8) ==> event(Active(B_POST,s_9,A1_0)) || event(Active(B_POST,s_9,A1_1)) || event(Active(B_POST,s_9,B1_0)) is false.
RESULT not (event(Sent(B_POST,s_9,A2_0,m_8)) && attacker(m_8)) is false.
RESULT event(Recv(B_POST,s_9,A2_0,m_8)) ==> event(Sent(B_POST,s_9,A2_0,m_8)) || event(Active(B_POST,s_9,A1_0)) || event(Active(B_POST,s_9,A1_1)) || event(Active(B_POST,s_9,B1_0)) is false.
RESULT event(Recv(B_POST,s_9,A2_0,m_8)) ==> event(Sent(B_POST,s_9,A2_0,m_8)) cannot be proved.
RESULT event(Sent(B_POST,s_9,B2_0,m_8)) && attacker(m_8) ==> event(Active(B_POST,s_9,A1_0)) || event(Active(B_POST,s_9,A1_1)) || event(Active(B_POST,s_9,B1_0)) || event(Active(B_POST,s_9,A2_0)) is true.
RESULT not (event(Sent(B_POST,s_9,B2_0,m_8)) && attacker(m_8)) cannot be proved.
RESULT event(Recv(B_POST,s_9,B2_0,m_8)) ==> event(Sent(B_POST,s_9,B2_0,m_8)) || event(Active(B_POST,s_9,A1_0)) || event(Active(B_POST,s_9,A1_1)) || event(Active(B_POST,s_9,B1_0)) || event(Active(B_POST,s_9,A2_0)) is false.
RESULT event(Recv(B_POST,s_9,B2_0,m_8)) ==> event(Sent(B_POST,s_9,B2_0,m_8)) cannot be proved.
RESULT event(Sent(B_POST,s_9,A3_0,m_8)) && attacker(m_8) ==> event(Active(B_POST,s_9,A1_0)) || event(Active(B_POST,s_9,A1_1)) || event(Active(B_POST,s_9,B1_0)) || event(Active(B_POST,s_9,A2_0)) || event(Active(B_POST,s_9,B2_0)) is true.
RESULT not (event(Sent(B_POST,s_9,A3_0,m_8)) && attacker(m_8)) cannot be proved.
RESULT event(Recv(B_POST,s_9,A3_0,m_8)) ==> event(Sent(B_POST,s_9,A3_0,m_8)) || event(Active(B_POST,s_9,A1_0)) || event(Active(B_POST,s_9,A1_1)) || event(Active(B_POST,s_9,B1_0)) || event(Active(B_POST,s_9,A2_0)) || event(Active(B_POST,s_9,B2_0)) is true.
RESULT event(Recv(B_POST,s_9,A3_0,m_8)) ==> event(Sent(B_POST,s_9,A3_0,m_8)) cannot be proved.
```

`heal_b_post_he.pv` (212 s, 538 MB)

```
RESULT event(Sent(B_POST,s_9,B1_0,m_8)) && attacker(m_8) ==> event(Active(B_POST,s_9,A1_0)) || event(Active(B_POST,s_9,A1_1)) is false.
RESULT not (event(Sent(B_POST,s_9,B1_0,m_8)) && attacker(m_8)) is false.
RESULT event(Recv(B_POST,s_9,B1_0,m_8)) ==> event(Sent(B_POST,s_9,B1_0,m_8)) || event(Active(B_POST,s_9,A1_0)) || event(Active(B_POST,s_9,A1_1)) is false.
RESULT event(Recv(B_POST,s_9,B1_0,m_8)) ==> event(Sent(B_POST,s_9,B1_0,m_8)) is false.
RESULT event(Sent(B_POST,s_9,A2_0,m_8)) && attacker(m_8) ==> event(Active(B_POST,s_9,A1_0)) || event(Active(B_POST,s_9,A1_1)) || event(Active(B_POST,s_9,B1_0)) is false.
RESULT not (event(Sent(B_POST,s_9,A2_0,m_8)) && attacker(m_8)) is false.
RESULT event(Recv(B_POST,s_9,A2_0,m_8)) ==> event(Sent(B_POST,s_9,A2_0,m_8)) || event(Active(B_POST,s_9,A1_0)) || event(Active(B_POST,s_9,A1_1)) || event(Active(B_POST,s_9,B1_0)) is false.
RESULT event(Recv(B_POST,s_9,A2_0,m_8)) ==> event(Sent(B_POST,s_9,A2_0,m_8)) cannot be proved.
RESULT event(Sent(B_POST,s_9,B2_0,m_8)) && attacker(m_8) ==> event(Active(B_POST,s_9,A1_0)) || event(Active(B_POST,s_9,A1_1)) || event(Active(B_POST,s_9,B1_0)) || event(Active(B_POST,s_9,A2_0)) is true.
RESULT not (event(Sent(B_POST,s_9,B2_0,m_8)) && attacker(m_8)) cannot be proved.
RESULT event(Recv(B_POST,s_9,B2_0,m_8)) ==> event(Sent(B_POST,s_9,B2_0,m_8)) || event(Active(B_POST,s_9,A1_0)) || event(Active(B_POST,s_9,A1_1)) || event(Active(B_POST,s_9,B1_0)) || event(Active(B_POST,s_9,A2_0)) is false.
RESULT event(Recv(B_POST,s_9,B2_0,m_8)) ==> event(Sent(B_POST,s_9,B2_0,m_8)) cannot be proved.
RESULT event(Sent(B_POST,s_9,A3_0,m_8)) && attacker(m_8) ==> event(Active(B_POST,s_9,A1_0)) || event(Active(B_POST,s_9,A1_1)) || event(Active(B_POST,s_9,B1_0)) || event(Active(B_POST,s_9,A2_0)) || event(Active(B_POST,s_9,B2_0)) is true.
RESULT not (event(Sent(B_POST,s_9,A3_0,m_8)) && attacker(m_8)) cannot be proved.
RESULT event(Recv(B_POST,s_9,A3_0,m_8)) ==> event(Sent(B_POST,s_9,A3_0,m_8)) || event(Active(B_POST,s_9,A1_0)) || event(Active(B_POST,s_9,A1_1)) || event(Active(B_POST,s_9,B1_0)) || event(Active(B_POST,s_9,A2_0)) || event(Active(B_POST,s_9,B2_0)) is true.
RESULT event(Recv(B_POST,s_9,A3_0,m_8)) ==> event(Sent(B_POST,s_9,A3_0,m_8)) cannot be proved.
```

`heal_b_pre_plain.pv` (41 s, 250 MB)

```
RESULT event(Sent(B_PRE,s_9,A2_0,m_8)) && attacker(m_8) ==> event(Active(B_PRE,s_9,A1_0)) || event(Active(B_PRE,s_9,A1_1)) || event(Active(B_PRE,s_9,B1_0)) is false.
RESULT not (event(Sent(B_PRE,s_9,A2_0,m_8)) && attacker(m_8)) is false.
RESULT event(Recv(B_PRE,s_9,A2_0,m_8)) ==> event(Sent(B_PRE,s_9,A2_0,m_8)) || event(Active(B_PRE,s_9,A1_0)) || event(Active(B_PRE,s_9,A1_1)) || event(Active(B_PRE,s_9,B1_0)) is false.
RESULT event(Recv(B_PRE,s_9,A2_0,m_8)) ==> event(Sent(B_PRE,s_9,A2_0,m_8)) is false.
RESULT event(Sent(B_PRE,s_9,B2_0,m_8)) && attacker(m_8) ==> event(Active(B_PRE,s_9,A1_0)) || event(Active(B_PRE,s_9,A1_1)) || event(Active(B_PRE,s_9,B1_0)) || event(Active(B_PRE,s_9,A2_0)) is true.
RESULT not (event(Sent(B_PRE,s_9,B2_0,m_8)) && attacker(m_8)) cannot be proved.
RESULT event(Recv(B_PRE,s_9,B2_0,m_8)) ==> event(Sent(B_PRE,s_9,B2_0,m_8)) || event(Active(B_PRE,s_9,A1_0)) || event(Active(B_PRE,s_9,A1_1)) || event(Active(B_PRE,s_9,B1_0)) || event(Active(B_PRE,s_9,A2_0)) is false.
RESULT event(Recv(B_PRE,s_9,B2_0,m_8)) ==> event(Sent(B_PRE,s_9,B2_0,m_8)) is false.
RESULT event(Sent(B_PRE,s_9,A3_0,m_8)) && attacker(m_8) ==> event(Active(B_PRE,s_9,A1_0)) || event(Active(B_PRE,s_9,A1_1)) || event(Active(B_PRE,s_9,B1_0)) || event(Active(B_PRE,s_9,A2_0)) || event(Active(B_PRE,s_9,B2_0)) is true.
RESULT not (event(Sent(B_PRE,s_9,A3_0,m_8)) && attacker(m_8)) cannot be proved.
RESULT event(Recv(B_PRE,s_9,A3_0,m_8)) ==> event(Sent(B_PRE,s_9,A3_0,m_8)) || event(Active(B_PRE,s_9,A1_0)) || event(Active(B_PRE,s_9,A1_1)) || event(Active(B_PRE,s_9,B1_0)) || event(Active(B_PRE,s_9,A2_0)) || event(Active(B_PRE,s_9,B2_0)) is true.
RESULT event(Recv(B_PRE,s_9,A3_0,m_8)) ==> event(Sent(B_PRE,s_9,A3_0,m_8)) cannot be proved.
```

`heal_b_pre_he.pv` (76 s, 371 MB)

```
RESULT event(Sent(B_PRE,s_9,A2_0,m_8)) && attacker(m_8) ==> event(Active(B_PRE,s_9,A1_0)) || event(Active(B_PRE,s_9,A1_1)) || event(Active(B_PRE,s_9,B1_0)) is false.
RESULT not (event(Sent(B_PRE,s_9,A2_0,m_8)) && attacker(m_8)) is false.
RESULT event(Recv(B_PRE,s_9,A2_0,m_8)) ==> event(Sent(B_PRE,s_9,A2_0,m_8)) || event(Active(B_PRE,s_9,A1_0)) || event(Active(B_PRE,s_9,A1_1)) || event(Active(B_PRE,s_9,B1_0)) is false.
RESULT event(Recv(B_PRE,s_9,A2_0,m_8)) ==> event(Sent(B_PRE,s_9,A2_0,m_8)) is false.
RESULT event(Sent(B_PRE,s_9,B2_0,m_8)) && attacker(m_8) ==> event(Active(B_PRE,s_9,A1_0)) || event(Active(B_PRE,s_9,A1_1)) || event(Active(B_PRE,s_9,B1_0)) || event(Active(B_PRE,s_9,A2_0)) is true.
RESULT not (event(Sent(B_PRE,s_9,B2_0,m_8)) && attacker(m_8)) cannot be proved.
RESULT event(Recv(B_PRE,s_9,B2_0,m_8)) ==> event(Sent(B_PRE,s_9,B2_0,m_8)) || event(Active(B_PRE,s_9,A1_0)) || event(Active(B_PRE,s_9,A1_1)) || event(Active(B_PRE,s_9,B1_0)) || event(Active(B_PRE,s_9,A2_0)) is false.
RESULT event(Recv(B_PRE,s_9,B2_0,m_8)) ==> event(Sent(B_PRE,s_9,B2_0,m_8)) is false.
RESULT event(Sent(B_PRE,s_9,A3_0,m_8)) && attacker(m_8) ==> event(Active(B_PRE,s_9,A1_0)) || event(Active(B_PRE,s_9,A1_1)) || event(Active(B_PRE,s_9,B1_0)) || event(Active(B_PRE,s_9,A2_0)) || event(Active(B_PRE,s_9,B2_0)) is true.
RESULT not (event(Sent(B_PRE,s_9,A3_0,m_8)) && attacker(m_8)) cannot be proved.
RESULT event(Recv(B_PRE,s_9,A3_0,m_8)) ==> event(Sent(B_PRE,s_9,A3_0,m_8)) || event(Active(B_PRE,s_9,A1_0)) || event(Active(B_PRE,s_9,A1_1)) || event(Active(B_PRE,s_9,B1_0)) || event(Active(B_PRE,s_9,A2_0)) || event(Active(B_PRE,s_9,B2_0)) is true.
RESULT event(Recv(B_PRE,s_9,A3_0,m_8)) ==> event(Sent(B_PRE,s_9,A3_0,m_8)) cannot be proved.
```

`heal_both_pre_plain.pv` (88 s, 350 MB)

```
RESULT event(Sent(BOTH_PRE,s_9,A2_0,m_8)) && attacker(m_8) ==> event(Active(BOTH_PRE,s_9,A1_0)) || event(Active(BOTH_PRE,s_9,A1_1)) || event(Active(BOTH_PRE,s_9,B1_0)) is false.
RESULT not (event(Sent(BOTH_PRE,s_9,A2_0,m_8)) && attacker(m_8)) is false.
RESULT event(Recv(BOTH_PRE,s_9,A2_0,m_8)) ==> event(Sent(BOTH_PRE,s_9,A2_0,m_8)) || event(Active(BOTH_PRE,s_9,A1_0)) || event(Active(BOTH_PRE,s_9,A1_1)) || event(Active(BOTH_PRE,s_9,B1_0)) is false.
RESULT event(Recv(BOTH_PRE,s_9,A2_0,m_8)) ==> event(Sent(BOTH_PRE,s_9,A2_0,m_8)) is false.
RESULT event(Sent(BOTH_PRE,s_9,B2_0,m_8)) && attacker(m_8) ==> event(Active(BOTH_PRE,s_9,A1_0)) || event(Active(BOTH_PRE,s_9,A1_1)) || event(Active(BOTH_PRE,s_9,B1_0)) || event(Active(BOTH_PRE,s_9,A2_0)) is true.
RESULT not (event(Sent(BOTH_PRE,s_9,B2_0,m_8)) && attacker(m_8)) cannot be proved.
RESULT event(Recv(BOTH_PRE,s_9,B2_0,m_8)) ==> event(Sent(BOTH_PRE,s_9,B2_0,m_8)) || event(Active(BOTH_PRE,s_9,A1_0)) || event(Active(BOTH_PRE,s_9,A1_1)) || event(Active(BOTH_PRE,s_9,B1_0)) || event(Active(BOTH_PRE,s_9,A2_0)) is false.
RESULT event(Recv(BOTH_PRE,s_9,B2_0,m_8)) ==> event(Sent(BOTH_PRE,s_9,B2_0,m_8)) cannot be proved.
RESULT event(Sent(BOTH_PRE,s_9,A3_0,m_8)) && attacker(m_8) ==> event(Active(BOTH_PRE,s_9,A1_0)) || event(Active(BOTH_PRE,s_9,A1_1)) || event(Active(BOTH_PRE,s_9,B1_0)) || event(Active(BOTH_PRE,s_9,A2_0)) || event(Active(BOTH_PRE,s_9,B2_0)) is true.
RESULT not (event(Sent(BOTH_PRE,s_9,A3_0,m_8)) && attacker(m_8)) cannot be proved.
RESULT event(Recv(BOTH_PRE,s_9,A3_0,m_8)) ==> event(Sent(BOTH_PRE,s_9,A3_0,m_8)) || event(Active(BOTH_PRE,s_9,A1_0)) || event(Active(BOTH_PRE,s_9,A1_1)) || event(Active(BOTH_PRE,s_9,B1_0)) || event(Active(BOTH_PRE,s_9,A2_0)) || event(Active(BOTH_PRE,s_9,B2_0)) is true.
RESULT event(Recv(BOTH_PRE,s_9,A3_0,m_8)) ==> event(Sent(BOTH_PRE,s_9,A3_0,m_8)) cannot be proved.
```

`heal_both_pre_he.pv` (145 s, 467 MB)

```
RESULT event(Sent(BOTH_PRE,s_9,A2_0,m_8)) && attacker(m_8) ==> event(Active(BOTH_PRE,s_9,A1_0)) || event(Active(BOTH_PRE,s_9,A1_1)) || event(Active(BOTH_PRE,s_9,B1_0)) is false.
RESULT not (event(Sent(BOTH_PRE,s_9,A2_0,m_8)) && attacker(m_8)) is false.
RESULT event(Recv(BOTH_PRE,s_9,A2_0,m_8)) ==> event(Sent(BOTH_PRE,s_9,A2_0,m_8)) || event(Active(BOTH_PRE,s_9,A1_0)) || event(Active(BOTH_PRE,s_9,A1_1)) || event(Active(BOTH_PRE,s_9,B1_0)) is false.
RESULT event(Recv(BOTH_PRE,s_9,A2_0,m_8)) ==> event(Sent(BOTH_PRE,s_9,A2_0,m_8)) is false.
RESULT event(Sent(BOTH_PRE,s_9,B2_0,m_8)) && attacker(m_8) ==> event(Active(BOTH_PRE,s_9,A1_0)) || event(Active(BOTH_PRE,s_9,A1_1)) || event(Active(BOTH_PRE,s_9,B1_0)) || event(Active(BOTH_PRE,s_9,A2_0)) is true.
RESULT not (event(Sent(BOTH_PRE,s_9,B2_0,m_8)) && attacker(m_8)) cannot be proved.
RESULT event(Recv(BOTH_PRE,s_9,B2_0,m_8)) ==> event(Sent(BOTH_PRE,s_9,B2_0,m_8)) || event(Active(BOTH_PRE,s_9,A1_0)) || event(Active(BOTH_PRE,s_9,A1_1)) || event(Active(BOTH_PRE,s_9,B1_0)) || event(Active(BOTH_PRE,s_9,A2_0)) is false.
RESULT event(Recv(BOTH_PRE,s_9,B2_0,m_8)) ==> event(Sent(BOTH_PRE,s_9,B2_0,m_8)) cannot be proved.
RESULT event(Sent(BOTH_PRE,s_9,A3_0,m_8)) && attacker(m_8) ==> event(Active(BOTH_PRE,s_9,A1_0)) || event(Active(BOTH_PRE,s_9,A1_1)) || event(Active(BOTH_PRE,s_9,B1_0)) || event(Active(BOTH_PRE,s_9,A2_0)) || event(Active(BOTH_PRE,s_9,B2_0)) is true.
RESULT not (event(Sent(BOTH_PRE,s_9,A3_0,m_8)) && attacker(m_8)) cannot be proved.
RESULT event(Recv(BOTH_PRE,s_9,A3_0,m_8)) ==> event(Sent(BOTH_PRE,s_9,A3_0,m_8)) || event(Active(BOTH_PRE,s_9,A1_0)) || event(Active(BOTH_PRE,s_9,A1_1)) || event(Active(BOTH_PRE,s_9,B1_0)) || event(Active(BOTH_PRE,s_9,A2_0)) || event(Active(BOTH_PRE,s_9,B2_0)) is true.
RESULT event(Recv(BOTH_PRE,s_9,A3_0,m_8)) ==> event(Sent(BOTH_PRE,s_9,A3_0,m_8)) cannot be proved.
```

`heal_b_skip_plain.pv` (199 s, 372 MB)

```
RESULT event(Sent(B_SKIP,s_9,A1_0,m_8)) && attacker(m_8) ==> event(Active(B_SKIP,s_9,A1_1)) is false.
RESULT not (event(Sent(B_SKIP,s_9,A1_0,m_8)) && attacker(m_8)) is false.
RESULT event(Recv(B_SKIP,s_9,A1_0,m_8)) ==> event(Sent(B_SKIP,s_9,A1_0,m_8)) || event(Active(B_SKIP,s_9,A1_1)) is false.
RESULT event(Recv(B_SKIP,s_9,A1_0,m_8)) ==> event(Sent(B_SKIP,s_9,A1_0,m_8)) is false.
RESULT event(Sent(B_SKIP,s_9,B1_0,m_8)) && attacker(m_8) ==> event(Active(B_SKIP,s_9,A1_0)) || event(Active(B_SKIP,s_9,A1_1)) is false.
RESULT not (event(Sent(B_SKIP,s_9,B1_0,m_8)) && attacker(m_8)) is false.
RESULT event(Recv(B_SKIP,s_9,B1_0,m_8)) ==> event(Sent(B_SKIP,s_9,B1_0,m_8)) || event(Active(B_SKIP,s_9,A1_0)) || event(Active(B_SKIP,s_9,A1_1)) is false.
RESULT event(Recv(B_SKIP,s_9,B1_0,m_8)) ==> event(Sent(B_SKIP,s_9,B1_0,m_8)) is false.
RESULT event(Sent(B_SKIP,s_9,A2_0,m_8)) && attacker(m_8) ==> event(Active(B_SKIP,s_9,A1_0)) || event(Active(B_SKIP,s_9,A1_1)) || event(Active(B_SKIP,s_9,B1_0)) is false.
RESULT not (event(Sent(B_SKIP,s_9,A2_0,m_8)) && attacker(m_8)) is false.
RESULT event(Recv(B_SKIP,s_9,A2_0,m_8)) ==> event(Sent(B_SKIP,s_9,A2_0,m_8)) || event(Active(B_SKIP,s_9,A1_0)) || event(Active(B_SKIP,s_9,A1_1)) || event(Active(B_SKIP,s_9,B1_0)) is false.
RESULT event(Recv(B_SKIP,s_9,A2_0,m_8)) ==> event(Sent(B_SKIP,s_9,A2_0,m_8)) is false.
RESULT event(Sent(B_SKIP,s_9,B2_0,m_8)) && attacker(m_8) ==> event(Active(B_SKIP,s_9,A1_0)) || event(Active(B_SKIP,s_9,A1_1)) || event(Active(B_SKIP,s_9,B1_0)) || event(Active(B_SKIP,s_9,A2_0)) is true.
RESULT not (event(Sent(B_SKIP,s_9,B2_0,m_8)) && attacker(m_8)) cannot be proved.
RESULT event(Recv(B_SKIP,s_9,B2_0,m_8)) ==> event(Sent(B_SKIP,s_9,B2_0,m_8)) || event(Active(B_SKIP,s_9,A1_0)) || event(Active(B_SKIP,s_9,A1_1)) || event(Active(B_SKIP,s_9,B1_0)) || event(Active(B_SKIP,s_9,A2_0)) is false.
RESULT event(Recv(B_SKIP,s_9,B2_0,m_8)) ==> event(Sent(B_SKIP,s_9,B2_0,m_8)) cannot be proved.
RESULT event(Sent(B_SKIP,s_9,A3_0,m_8)) && attacker(m_8) ==> event(Active(B_SKIP,s_9,A1_0)) || event(Active(B_SKIP,s_9,A1_1)) || event(Active(B_SKIP,s_9,B1_0)) || event(Active(B_SKIP,s_9,A2_0)) || event(Active(B_SKIP,s_9,B2_0)) is true.
RESULT not (event(Sent(B_SKIP,s_9,A3_0,m_8)) && attacker(m_8)) cannot be proved.
RESULT event(Recv(B_SKIP,s_9,A3_0,m_8)) ==> event(Sent(B_SKIP,s_9,A3_0,m_8)) || event(Active(B_SKIP,s_9,A1_0)) || event(Active(B_SKIP,s_9,A1_1)) || event(Active(B_SKIP,s_9,B1_0)) || event(Active(B_SKIP,s_9,A2_0)) || event(Active(B_SKIP,s_9,B2_0)) is true.
RESULT event(Recv(B_SKIP,s_9,A3_0,m_8)) ==> event(Sent(B_SKIP,s_9,A3_0,m_8)) cannot be proved.
```

`heal_b_skip_he.pv` (253 s, 436 MB)

```
RESULT event(Sent(B_SKIP,s_9,A1_0,m_8)) && attacker(m_8) ==> event(Active(B_SKIP,s_9,A1_1)) is false.
RESULT not (event(Sent(B_SKIP,s_9,A1_0,m_8)) && attacker(m_8)) is false.
RESULT event(Recv(B_SKIP,s_9,A1_0,m_8)) ==> event(Sent(B_SKIP,s_9,A1_0,m_8)) || event(Active(B_SKIP,s_9,A1_1)) is false.
RESULT event(Recv(B_SKIP,s_9,A1_0,m_8)) ==> event(Sent(B_SKIP,s_9,A1_0,m_8)) is false.
RESULT event(Sent(B_SKIP,s_9,B1_0,m_8)) && attacker(m_8) ==> event(Active(B_SKIP,s_9,A1_0)) || event(Active(B_SKIP,s_9,A1_1)) is false.
RESULT not (event(Sent(B_SKIP,s_9,B1_0,m_8)) && attacker(m_8)) is false.
RESULT event(Recv(B_SKIP,s_9,B1_0,m_8)) ==> event(Sent(B_SKIP,s_9,B1_0,m_8)) || event(Active(B_SKIP,s_9,A1_0)) || event(Active(B_SKIP,s_9,A1_1)) is false.
RESULT event(Recv(B_SKIP,s_9,B1_0,m_8)) ==> event(Sent(B_SKIP,s_9,B1_0,m_8)) is false.
RESULT event(Sent(B_SKIP,s_9,A2_0,m_8)) && attacker(m_8) ==> event(Active(B_SKIP,s_9,A1_0)) || event(Active(B_SKIP,s_9,A1_1)) || event(Active(B_SKIP,s_9,B1_0)) is false.
RESULT not (event(Sent(B_SKIP,s_9,A2_0,m_8)) && attacker(m_8)) is false.
RESULT event(Recv(B_SKIP,s_9,A2_0,m_8)) ==> event(Sent(B_SKIP,s_9,A2_0,m_8)) || event(Active(B_SKIP,s_9,A1_0)) || event(Active(B_SKIP,s_9,A1_1)) || event(Active(B_SKIP,s_9,B1_0)) is false.
RESULT event(Recv(B_SKIP,s_9,A2_0,m_8)) ==> event(Sent(B_SKIP,s_9,A2_0,m_8)) is false.
RESULT event(Sent(B_SKIP,s_9,B2_0,m_8)) && attacker(m_8) ==> event(Active(B_SKIP,s_9,A1_0)) || event(Active(B_SKIP,s_9,A1_1)) || event(Active(B_SKIP,s_9,B1_0)) || event(Active(B_SKIP,s_9,A2_0)) is true.
RESULT not (event(Sent(B_SKIP,s_9,B2_0,m_8)) && attacker(m_8)) cannot be proved.
RESULT event(Recv(B_SKIP,s_9,B2_0,m_8)) ==> event(Sent(B_SKIP,s_9,B2_0,m_8)) || event(Active(B_SKIP,s_9,A1_0)) || event(Active(B_SKIP,s_9,A1_1)) || event(Active(B_SKIP,s_9,B1_0)) || event(Active(B_SKIP,s_9,A2_0)) is false.
RESULT event(Recv(B_SKIP,s_9,B2_0,m_8)) ==> event(Sent(B_SKIP,s_9,B2_0,m_8)) cannot be proved.
RESULT event(Sent(B_SKIP,s_9,A3_0,m_8)) && attacker(m_8) ==> event(Active(B_SKIP,s_9,A1_0)) || event(Active(B_SKIP,s_9,A1_1)) || event(Active(B_SKIP,s_9,B1_0)) || event(Active(B_SKIP,s_9,A2_0)) || event(Active(B_SKIP,s_9,B2_0)) is true.
RESULT not (event(Sent(B_SKIP,s_9,A3_0,m_8)) && attacker(m_8)) cannot be proved.
RESULT event(Recv(B_SKIP,s_9,A3_0,m_8)) ==> event(Sent(B_SKIP,s_9,A3_0,m_8)) || event(Active(B_SKIP,s_9,A1_0)) || event(Active(B_SKIP,s_9,A1_1)) || event(Active(B_SKIP,s_9,B1_0)) || event(Active(B_SKIP,s_9,A2_0)) || event(Active(B_SKIP,s_9,B2_0)) is true.
RESULT event(Recv(B_SKIP,s_9,A3_0,m_8)) ==> event(Sent(B_SKIP,s_9,A3_0,m_8)) cannot be proved.
```

`heal_repeat_plain.pv` (565 s, 358 MB)

```
RESULT event(Sent(REPEAT,s_9,A1_1,m_8)) && attacker(m_8) ==> event(Active(REPEAT,s_9,A1_0)) is false.
RESULT not (event(Sent(REPEAT,s_9,A1_1,m_8)) && attacker(m_8)) is false.
RESULT event(Recv(REPEAT,s_9,A1_1,m_8)) ==> event(Sent(REPEAT,s_9,A1_1,m_8)) || event(Active(REPEAT,s_9,A1_0)) is false.
RESULT event(Recv(REPEAT,s_9,A1_1,m_8)) ==> event(Sent(REPEAT,s_9,A1_1,m_8)) is false.
RESULT event(Sent(REPEAT,s_9,B1_0,m_8)) && attacker(m_8) ==> event(Active(REPEAT,s_9,A1_0)) || event(Active(REPEAT,s_9,A1_1)) is false.
RESULT not (event(Sent(REPEAT,s_9,B1_0,m_8)) && attacker(m_8)) is false.
RESULT event(Recv(REPEAT,s_9,B1_0,m_8)) ==> event(Sent(REPEAT,s_9,B1_0,m_8)) || event(Active(REPEAT,s_9,A1_0)) || event(Active(REPEAT,s_9,A1_1)) is false.
RESULT event(Recv(REPEAT,s_9,B1_0,m_8)) ==> event(Sent(REPEAT,s_9,B1_0,m_8)) is false.
RESULT event(Sent(REPEAT,s_9,A2_0,m_8)) && attacker(m_8) ==> event(Active(REPEAT,s_9,A1_0)) || event(Active(REPEAT,s_9,A1_1)) || event(Active(REPEAT,s_9,B1_0)) is true.
RESULT not (event(Sent(REPEAT,s_9,A2_0,m_8)) && attacker(m_8)) cannot be proved.
RESULT event(Recv(REPEAT,s_9,A2_0,m_8)) ==> event(Sent(REPEAT,s_9,A2_0,m_8)) || event(Active(REPEAT,s_9,A1_0)) || event(Active(REPEAT,s_9,A1_1)) || event(Active(REPEAT,s_9,B1_0)) is false.
RESULT event(Recv(REPEAT,s_9,A2_0,m_8)) ==> event(Sent(REPEAT,s_9,A2_0,m_8)) cannot be proved.
RESULT event(Sent(REPEAT,s_9,B2_0,m_8)) && attacker(m_8) ==> event(Active(REPEAT,s_9,A1_0)) || event(Active(REPEAT,s_9,A1_1)) || event(Active(REPEAT,s_9,B1_0)) || event(Active(REPEAT,s_9,A2_0)) is false.
RESULT not (event(Sent(REPEAT,s_9,B2_0,m_8)) && attacker(m_8)) is false.
RESULT event(Recv(REPEAT,s_9,B2_0,m_8)) ==> event(Sent(REPEAT,s_9,B2_0,m_8)) || event(Active(REPEAT,s_9,A1_0)) || event(Active(REPEAT,s_9,A1_1)) || event(Active(REPEAT,s_9,B1_0)) || event(Active(REPEAT,s_9,A2_0)) is false.
RESULT event(Recv(REPEAT,s_9,B2_0,m_8)) ==> event(Sent(REPEAT,s_9,B2_0,m_8)) cannot be proved.
RESULT event(Sent(REPEAT,s_9,A3_0,m_8)) && attacker(m_8) ==> event(Active(REPEAT,s_9,A1_0)) || event(Active(REPEAT,s_9,A1_1)) || event(Active(REPEAT,s_9,B1_0)) || event(Active(REPEAT,s_9,A2_0)) || event(Active(REPEAT,s_9,B2_0)) is true.
RESULT not (event(Sent(REPEAT,s_9,A3_0,m_8)) && attacker(m_8)) is false.
RESULT event(Recv(REPEAT,s_9,A3_0,m_8)) ==> event(Sent(REPEAT,s_9,A3_0,m_8)) || event(Active(REPEAT,s_9,A1_0)) || event(Active(REPEAT,s_9,A1_1)) || event(Active(REPEAT,s_9,B1_0)) || event(Active(REPEAT,s_9,A2_0)) || event(Active(REPEAT,s_9,B2_0)) is false.
RESULT event(Recv(REPEAT,s_9,A3_0,m_8)) ==> event(Sent(REPEAT,s_9,A3_0,m_8)) cannot be proved.
```

`heal_repeat_he.pv` (1308 s, 481 MB)

```
RESULT event(Sent(REPEAT,s_9,A1_1,m_8)) && attacker(m_8) ==> event(Active(REPEAT,s_9,A1_0)) is false.
RESULT not (event(Sent(REPEAT,s_9,A1_1,m_8)) && attacker(m_8)) is false.
RESULT event(Recv(REPEAT,s_9,A1_1,m_8)) ==> event(Sent(REPEAT,s_9,A1_1,m_8)) || event(Active(REPEAT,s_9,A1_0)) is false.
RESULT event(Recv(REPEAT,s_9,A1_1,m_8)) ==> event(Sent(REPEAT,s_9,A1_1,m_8)) is false.
RESULT event(Sent(REPEAT,s_9,B1_0,m_8)) && attacker(m_8) ==> event(Active(REPEAT,s_9,A1_0)) || event(Active(REPEAT,s_9,A1_1)) is false.
RESULT not (event(Sent(REPEAT,s_9,B1_0,m_8)) && attacker(m_8)) is false.
RESULT event(Recv(REPEAT,s_9,B1_0,m_8)) ==> event(Sent(REPEAT,s_9,B1_0,m_8)) || event(Active(REPEAT,s_9,A1_0)) || event(Active(REPEAT,s_9,A1_1)) is false.
RESULT event(Recv(REPEAT,s_9,B1_0,m_8)) ==> event(Sent(REPEAT,s_9,B1_0,m_8)) is false.
RESULT event(Sent(REPEAT,s_9,A2_0,m_8)) && attacker(m_8) ==> event(Active(REPEAT,s_9,A1_0)) || event(Active(REPEAT,s_9,A1_1)) || event(Active(REPEAT,s_9,B1_0)) is true.
RESULT not (event(Sent(REPEAT,s_9,A2_0,m_8)) && attacker(m_8)) cannot be proved.
RESULT event(Recv(REPEAT,s_9,A2_0,m_8)) ==> event(Sent(REPEAT,s_9,A2_0,m_8)) || event(Active(REPEAT,s_9,A1_0)) || event(Active(REPEAT,s_9,A1_1)) || event(Active(REPEAT,s_9,B1_0)) is false.
RESULT event(Recv(REPEAT,s_9,A2_0,m_8)) ==> event(Sent(REPEAT,s_9,A2_0,m_8)) cannot be proved.
RESULT event(Sent(REPEAT,s_9,B2_0,m_8)) && attacker(m_8) ==> event(Active(REPEAT,s_9,A1_0)) || event(Active(REPEAT,s_9,A1_1)) || event(Active(REPEAT,s_9,B1_0)) || event(Active(REPEAT,s_9,A2_0)) is false.
RESULT not (event(Sent(REPEAT,s_9,B2_0,m_8)) && attacker(m_8)) is false.
RESULT event(Recv(REPEAT,s_9,B2_0,m_8)) ==> event(Sent(REPEAT,s_9,B2_0,m_8)) || event(Active(REPEAT,s_9,A1_0)) || event(Active(REPEAT,s_9,A1_1)) || event(Active(REPEAT,s_9,B1_0)) || event(Active(REPEAT,s_9,A2_0)) is false.
RESULT event(Recv(REPEAT,s_9,B2_0,m_8)) ==> event(Sent(REPEAT,s_9,B2_0,m_8)) cannot be proved.
RESULT event(Sent(REPEAT,s_9,A3_0,m_8)) && attacker(m_8) ==> event(Active(REPEAT,s_9,A1_0)) || event(Active(REPEAT,s_9,A1_1)) || event(Active(REPEAT,s_9,B1_0)) || event(Active(REPEAT,s_9,A2_0)) || event(Active(REPEAT,s_9,B2_0)) is true.
RESULT not (event(Sent(REPEAT,s_9,A3_0,m_8)) && attacker(m_8)) is false.
RESULT event(Recv(REPEAT,s_9,A3_0,m_8)) ==> event(Sent(REPEAT,s_9,A3_0,m_8)) || event(Active(REPEAT,s_9,A1_0)) || event(Active(REPEAT,s_9,A1_1)) || event(Active(REPEAT,s_9,B1_0)) || event(Active(REPEAT,s_9,A2_0)) || event(Active(REPEAT,s_9,B2_0)) is false.
RESULT event(Recv(REPEAT,s_9,A3_0,m_8)) ==> event(Sent(REPEAT,s_9,A3_0,m_8)) cannot be proved.
```

`he_counters.pv` (3600 s, 49 MB)

```
RESULT Observational equivalence cannot be proved.
```
