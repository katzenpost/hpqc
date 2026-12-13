# KEM Double Ratchet (KDR) v1

The design of `hpqc::protocols::kdr`, the Rust crate's KEM double ratchet.
Back to [Constructions](constructions.md).

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 1. Overview

KDR is the double ratchet with the Diffie-Hellman ratchet step replaced by KEM encapsulation.
Two parties share a secret `SK` from an authenticated handshake. They then exchange messages, and every message is encrypted under a fresh message key.

- **Symmetric chains.** Each direction has a chain key. Every message advances it one step through a PRF, which yields that message's key, so earlier message keys cannot be recomputed from later state.
- **KEM ratchet.** Each party holds one KEM key pair at a time and sends its public key in every message header. When a party receives a new public key from its peer, it does two things. First, it decapsulates the ciphertext in that header with its own current private key, which yields the secret for the new receiving chain. Second, it generates a fresh key pair and encapsulates to the peer's new public key, which yields the secret for its new sending chain. Every header carries the sender's current public key and the ciphertext that sender produced at its last ratchet step.
- **Root chain.** Every KEM shared secret is mixed into a root key, which produces the next chain key.

How the Diffie-Hellman ratchet's parts map to KDR's:

| Diffie-Hellman ratchet | KDR |
|---|---|
| `DHs` key pair | `sk_self` / `pk_self` (KEM key pair) |
| `DHr` | `pk_peer` |
| `DH(DHs, DHr)` on receive | `Decaps(sk_self, header.ct)` |
| `DHs = GENERATE_DH(); DH(DHs, DHr)` on receive | `sk_self = KeyGen(); (ct_out, ss) = Encaps(pk_peer)` |
| header `(dh, pn, n)` | header `(pn, n, pk, ct)` |

A Diffie-Hellman public key does two jobs: it is the next key to send to, and it is the ciphertext of the current step. A KEM needs two values for these two jobs, so every KDR header carries both a public key and a ciphertext (section 11).

## 2. Goals and threat model

The adversary controls the network: it reads, drops, delays, reorders, replays and injects messages. It may at times read a party's whole state and its randomness. It may record traffic now and use a quantum computer later.

KDR provides:

- **Confidentiality and integrity** of every message, under keys derived from `SK`. A message is accepted only if its AEAD tag verifies under the key for its position.
- **Forward secrecy.** Reading a party's state does not reveal messages that party already decrypted or encrypted. Message keys, chain keys, root keys and KEM private keys are deleted as soon as they are used (section 12).
- **Post-compromise security.** Suppose an adversary reads party A's state and then stays passive. A's next KEM ratchet step uses fresh randomness and encapsulates to a public key whose private key the adversary does not have, so every chain after that step is secret again. Two chains are exposed before that point: A's current sending chain, and the peer's next sending chain, because that chain encapsulates to A's stolen key. An active adversary that holds the full state can impersonate a party indefinitely. KDR does not prevent this.
- **Out-of-order and lost messages.** A message decrypts whenever it arrives, as long as no more than `max_skip` keys must be skipped to reach it and its skipped key has not expired (section 9). A lost message never blocks later messages.
- **Quantum resistance.** With the default hybrid KEM (`MLKEM768-X25519`), every ratchet secret stays confidential while either X25519 or ML-KEM-768 is unbroken. Symmetric keys are 256 bits. Authentication comes from the handshake: KDR is quantum-safe against active adversaries only if the handshake that produced `SK` is.

Out of scope: the handshake itself, identity and authentication, metadata and traffic analysis (the transport's job), padding, group messaging, multiple devices, and detecting state rollback or cloning.

## 3. Notation and primitives

- `a || b` is concatenation. `u32be(x)` and `u64be(x)` are big-endian encodings. `lp(x) = u32be(len(x)) || x`.
- `x[i:j]` is bytes `i` (inclusive) to `j` (exclusive).
- `HKDF(ikm, salt, info, L)` is RFC 5869 HKDF over HMAC-BLAKE2b-512: `hpqc::hash::hkdf_blake2b(secret = ikm, salt, info, out)` with `out.len() == L`. An empty salt means 64 zero bytes, as that function does.
- `PRF(k, x)` is keyed BLAKE2b with a 32-byte output: `hpqc::hash::blake2b_256(key = k, data = x)`.
- `H(x)` is unkeyed BLAKE2b-256: `hpqc::hash::blake2b_256(&[], x)`.
- `AEAD` is AES-256-GCM-SIV (RFC 8452), from the `aes-gcm-siv` crate that BACAP also uses. The key is 32 bytes, the nonce 12 bytes and the tag 16 bytes. `Seal(key, nonce, pt, aad)` returns `ct || tag`. `Open` returns the plaintext or fails.
- `K` is the KEM, an `Arc<dyn hpqc::kem::Scheme>`:
  - `K.Encaps(pk, rng) -> (ct, ss)` is `encapsulate`.
  - `K.Decaps(sk, ct) -> ss` is `decapsulate`.
  - `K.DeriveKey(seed) -> sk` is `derive_key`.
  - `PK_LEN`, `CT_LEN`, `SS_LEN` and `SEED_LEN` are `public_key_size()`, `ciphertext_size()`, `shared_secret_size()` and `seed_size()`.
  - `K.name()` is the registry name.
  - Public keys travel as `to_bytes()` and are parsed with `public_key_from_bytes`.

### 3.1 Suites

A suite fixes the KEM. The hash, the KDF and the AEAD are fixed for v1.

```
SUITE_ID = K.name() || "/HKDF-BLAKE2b-512/AES-256-GCM-SIV"      (ASCII)
```

| Suite (`K.name()`) | `PK_LEN` | `CT_LEN` | `SS_LEN` | private key | `SEED_LEN` | Status |
|---|---:|---:|---:|---:|---:|---|
| `MLKEM768-X25519` | 1216 | 1120 | 32 | 1280 | 96 | **default** |
| `MLKEM1024-X25519` | 1600 | 1600 | 32 | 1664 | 96 | higher security |
| `MLKEM1024-X448` | 1624 | 1624 | 32 | 1688 | 96 | higher security |
| `MLKEM512-X25519` | 832 | 800 | 32 | 896 | 96 | smaller |
| `x25519` | 32 | 32 | 32 | 32 | 32 | test and classical only |

Every hybrid in the table is hpqc's `kem::combiner::Combiner`, registered under the same name in Go and Rust. Its components are the X25519 or X448 NIKE turned into a KEM (`kem::adapter::NikeKem`) and ML-KEM (FIPS 203, with hpqc's SHA3-256 pre-hash of the encapsulation randomness). Its 32-byte secret is the split PRF over every component's secret and ciphertext.

A KEM whose `PK_LEN + CT_LEN` exceeds `MAX_KEM_LEN` MUST be refused, because every message carries both. This rules out Classic McEliece, whose public keys alone are 261 KB or more.

### 3.2 Constants

| Name | Value | Meaning |
|---|---|---|
| `VERSION` | `0x01` | header version byte |
| `max_skip` | 1000 | most message keys one received message may skip in one chain |
| `max_skipped_total` | 2000 | most skipped message keys stored; the oldest is evicted first |
| `max_skipped_age` | 10 | skipped keys are deleted after this many further receive ratchet steps |
| `MAX_AD_LEN` | 1024 | longest associated data |
| `MAX_KEM_LEN` | 65536 | most bytes `PK_LEN + CT_LEN` may take |
| `HEADER_LEN` | `9 + PK_LEN + CT_LEN` | 2345 for the default suite |
| `ENC_HEADER_LEN` | `12 + HEADER_LEN + 16` | header-encryption mode only |
| `TAG_LEN` | 16 | AEAD tag |

`max_skip`, `max_skipped_total` and `max_skipped_age` are configuration (`Config`) with these defaults. The two parties need not agree on them.

### 3.3 Domain separation labels

All labels are ASCII. Each is used in exactly one place.

| Label | Used in |
|---|---|
| `"hpqc-kdr-v1/init"` | `KDF_INIT` |
| `"hpqc-kdr-v1/root"` | `KDF_RK` |
| `"hpqc-kdr-v1/message"` | `KDF_MK` |
| `"hpqc-kdr-v1/hedge"` | `RATCHET_KEYS` |
| `"hpqc-kdr-v1/header"` | header encryption AAD |
| byte `0x01`, byte `0x02` | `KDF_CK` |

## 4. Key derivation

```
KDF_INIT(SK, AD, he):                        # SK: 32 bytes; he: 0 or 1
    okm  = HKDF(ikm = SK, salt = "",
                info = "hpqc-kdr-v1/init" || lp(SUITE_ID) || u8(he) || lp(AD),
                L = 96)
    return (RK0 = okm[0:32], HKA = okm[32:64], NHKB = okm[64:96])

KDF_RK(rk, ss):                              # rk: 32 bytes; ss: SS_LEN bytes
    okm  = HKDF(ikm = ss, salt = rk, info = "hpqc-kdr-v1/root", L = 96)
    return (rk' = okm[0:32], ck = okm[32:64], nhk = okm[64:96])

KDF_CK(ck):                                  # ck: 32 bytes
    mk   = PRF(ck, 0x01)
    ck'  = PRF(ck, 0x02)
    return (ck', mk)

KDF_MK(mk):                                  # mk: 32 bytes
    okm  = HKDF(ikm = mk, salt = "", info = "hpqc-kdr-v1/message", L = 44)
    return (key = okm[0:32], nonce = okm[32:44])
```

`HKA` and `NHKB` are used only in header-encryption mode, and `nhk` likewise. In plain mode they are still derived and then discarded, so both modes share one code path. Discarded values MUST be zeroized.

### 4.1 Ratchet randomness

Every new KEM key pair and every encapsulation draws on fresh randomness, hedged with the current root key. If the system RNG fails, an adversary still cannot predict the keys without the root key. If the state is stolen, fresh RNG output still lets the ratchet heal.

```
RATCHET_KEYS(rk, pk_peer, rng):              # rk: current root key; pk_peer: parsed key
    r     = 32 bytes from rng                # the caller's CSPRNG
    okm   = HKDF(ikm = r, salt = rk, info = "hpqc-kdr-v1/hedge", L = SEED_LEN + 32)
    sk    = K.DeriveKey(okm[0:SEED_LEN])
    erng  = BLAKE2Xb XOF, unbounded length, empty key, absorbing okm[SEED_LEN:SEED_LEN+32]
    (ct, ss) = K.Encaps(pk_peer, erng)
    zeroize r, okm
    return (sk, ct, ss)
```

In Rust the XOF RNG is:

```rust
let mut xof = hpqc::hash::Blake2Xb::new(None, &[])?;
xof.update(&okm[seed_len..seed_len + 32]);
let mut erng = hpqc::rand_core::UnwrapErr(xof.finalize_xof());
let (ct, ss) = kem.encapsulate(&*peer_pk, &mut erng)?;
```

This is the same construction `kem::adapter::NikeKem::derive_key` uses. The stream holds 2^38 bytes, of which an encapsulation reads a few dozen.
`K.Encaps` can fail (`Error::LowOrderPoint` for an X25519 component, `Error::InvalidKey` for a malformed key). When it fails, the operation that called it fails and the state does not change.

## 5. State

The logical state of one party:

| Field | Meaning |
|---|---|
| `kem`, `he`, limits | the `Config` |
| `AD` | associated data from the handshake |
| `rk` | root key |
| `sk_self`, `pk_self` | this party's current KEM key pair; `pk_self` is sent in every header |
| `ct_out` | ciphertext of this party's last ratchet step, sent in every header |
| `pk_peer` | the peer's current public key |
| `cks`, `ckr` | sending and receiving chain keys |
| `ns`, `nr` | messages sent in the current sending chain, received in the current receiving chain |
| `pn` | length of this party's previous sending chain |
| `steps` | receive ratchet steps done (local, for expiry) |
| `skipped` | skipped message keys, in insertion order |
| `hks`, `hkr`, `nhks`, `nhkr` | header keys, header-encryption mode only |

A skipped key is `(chain_id, n, step, mk)`. Its `chain_id` is `H(pk_peer)` of its chain in plain mode, and that chain's header key `hkr` in header-encryption mode. `step` is the value of `steps` when it was stored. Keys are looked up by `(chain_id, n)`.

The fields obey these invariants, which the Rust implementation makes structural by grouping them:

- `cks` and `ct_out` are present together (absent only for the responder before its first receive), and so is `hks` in header-encryption mode.
- `ckr` is present only with `pk_peer`, and with `hkr` in header-encryption mode.
- `nhks` and `nhkr` are present exactly in header-encryption mode, and the other header keys only in that mode.

The state MUST NOT be copyable, and MUST NOT print secrets in any debug output. It is moved, not copied.

## 6. Initialization

The handshake that produces the inputs is outside this design. It MUST provide:

- `SK`: 32 bytes, uniformly random and known only to the two parties.
- `AD`: bytes that bind the session to both identities, such as a transcript hash or the encodings of both identity keys. It is at most `MAX_AD_LEN` bytes and SHOULD NOT be empty.
- The responder's initial ratchet key pair `(sk_B0, pk_B0)`, with `pk_B0` authenticated to the initiator.

There are two ways to supply `pk_B0`:

- **Interactive** (a PQ Noise handshake, for example): the responder generates a fresh key pair and sends `pk_B0` inside its encrypted handshake payload.
- **Asynchronous**: `pk_B0` is a signed KEM prekey that the responder publishes. A one-time prekey gives the first chain full forward secrecy. A reused prekey gives the first chain forward secrecy only after that prekey is rotated and deleted.

`pk_B0` MUST be a key of the suite's KEM, and its private key MUST be used only for this session's first ratchet step, or deleted when the prekey is rotated.

```
InitInitiator(SK, AD, pk_B0, he, rng):        # Alice
    (RK0, HKA, NHKB) = KDF_INIT(SK, AD, he)
    pk_peer          = pk_B0
    (sk_self, ct_out, ss) = RATCHET_KEYS(RK0, pk_B0, rng)
    pk_self          = sk_self.public_key().to_bytes()
    (rk, cks, nhks)  = KDF_RK(RK0, ss)
    ckr = None; ns = nr = pn = 0; steps = 0; skipped = {}
    if he: hks = HKA; nhkr = NHKB; hkr = None     # nhks as derived above
    zeroize RK0, ss, and every unused key

InitResponder(SK, AD, (sk_B0, pk_B0), he):     # Bob
    (RK0, HKA, NHKB) = KDF_INIT(SK, AD, he)
    sk_self = sk_B0; pk_self = pk_B0; ct_out = None
    rk = RK0; pk_peer = None; cks = ckr = None
    ns = nr = pn = 0; steps = 0; skipped = {}
    if he: hks = None; nhks = NHKB; hkr = None; nhkr = HKA
    zeroize HKA/NHKB when he = 0
```

Both refuse an `AD` longer than `MAX_AD_LEN` and a KEM over `MAX_KEM_LEN` (section 3.1). The initiator refuses a `pk_B0` that `public_key_from_bytes` rejects. The responder re-parses `sk_B0` with `private_key_from_bytes`, so a key of another scheme is refused at once.

The responder cannot send until it has received a message: `encrypt` fails with `NotReady` while `cks` is absent.

## 7. Header and message format

```
header (HEADER_LEN bytes):
  offset  length   field
  0       1        version = 0x01
  1       4        pn   u32be   number of messages in the sender's previous sending chain
  5       4        n    u32be   number of this message in the current sending chain
  9       PK_LEN   pk           the sender's pk_self
  9+PK    CT_LEN   ct           the sender's ct_out

message (plain mode):              header || body
message (header-encryption mode):  enc_header || body
body = AEAD.Seal(key, nonce, plaintext, aad = lp(AD) || H_FIELD)
  where (key, nonce) = KDF_MK(mk) and H_FIELD is header (plain) or enc_header (header encryption)
```

A message is `HEADER_LEN + 16 + len(plaintext)` bytes in plain mode, and `ENC_HEADER_LEN + 16 + len(plaintext)` with header encryption. Both lengths are fixed per suite, so a message parses without length fields.
The receiver MUST reject, in this order and before using any key:

- a message shorter than `HEADER_LEN + 16` (or `ENC_HEADER_LEN + 16`);
- a version byte other than `0x01`;
- a `pk` that `public_key_from_bytes` rejects.

## 8. Encrypt

```
Encrypt(state, plaintext, rng):
    if cks is None: fail NotReady
    if ns == u32::MAX: fail ChainExhausted
    (cks', mk) = KDF_CK(cks)
    header    = VERSION || u32be(pn) || u32be(ns) || pk_self || ct_out
    if he:
        nonce_h    = 12 bytes from rng
        enc_header = nonce_h || AEAD.Seal(hks, nonce_h, header, aad = "hpqc-kdr-v1/header" || lp(AD))
        hf = enc_header
    else:
        hf = header
    (key, nonce) = KDF_MK(mk)
    body = AEAD.Seal(key, nonce, plaintext, aad = lp(AD) || hf)
    cks = cks'; ns += 1
    zeroize mk, key, nonce
    return hf || body
```

`ct_out` and `pk_self` stay the same in every message of a sending chain. They change only at a ratchet step (section 9.3). Repeating them is what lets the peer process any one message of the chain, whichever arrives first. `rng` is used only for the header nonce; in plain mode nothing is drawn. On failure the state is unchanged.

## 9. Decrypt

### 9.1 Transactional rule

`Decrypt` MUST NOT change the state unless it returns a plaintext.
The implementation reads the state immutably and builds an update: the new root key and receiving chain, the counters, the new KEM key pair and `ct_out`, the skipped keys to insert (those skipped before the ratchet step, then those after it), and the skipped key to remove. It applies the update with one infallible commit after the AEAD tag has verified. The commit inserts the keys skipped before the step, then applies the step and its expiry, then inserts the keys skipped after it, which matches the order of the algorithm below. The KEM private key is not copied for this.

### 9.2 Plain mode

```
Decrypt(state, message, rng):
    header, body = parse(message)                         # section 7 checks
    P = a pending update over state

    # 1. a stored skipped key
    id = H(header.pk)
    if (id, header.n) in skipped:
        mk = skipped[(id, header.n)]
        pt = AEAD.Open(KDF_MK(mk), body, aad = lp(AD) || header) or fail DecryptionFailed
        P.remove_skipped(id, header.n); commit(P); return pt

    # 2. the current receiving chain
    if pk_peer is Some and header.pk == pk_peer:
        if header.n < nr: fail DuplicateMessage           # already used or expired
        P.skip(header.n)                                  # fails TooManySkipped
    # 3. a new peer public key: KEM ratchet step, receive half
    else:
        P.skip(header.pn)                                 # rest of the old receiving chain
        P.ratchet_receive(header)                         # 9.3; Decaps may fail
        P.skip(header.n)

    if P.ckr is None: fail DecryptionFailed
    (P.ckr, mk) = KDF_CK(P.ckr); P.nr += 1
    pt = AEAD.Open(KDF_MK(mk), body, aad = lp(AD) || header) or fail DecryptionFailed

    if step 3 ran:
        P.ratchet_send(rng)                               # 9.3; Encaps may fail -> fail, no commit
    commit(P)
    return pt
```

`P.skip(until)`:

```
    if until > P.nr + max_skip: fail TooManySkipped
    if P.ckr is Some:
        while P.nr < until:
            (P.ckr, mk) = KDF_CK(P.ckr)
            P.insert_skipped(chain_id = H(P.pk_peer), n = P.nr, step = P.steps, mk)
            P.nr += 1
```

The `chain_id` for each skip is that of the chain being skipped: before `ratchet_receive` it is the old peer key, after it the new one.
`insert_skipped` evicts the oldest entries once more than `max_skipped_total` keys are stored.

### 9.3 KEM ratchet step

```
P.ratchet_receive(header):                     # before the AEAD check
    P.pn = P.ns; P.ns = 0; P.nr = 0
    P.pk_peer = header.pk
    ss = K.Decaps(sk_self, header.ct)          # MUST use the current sk_self
    (P.rk, P.ckr, nhkr') = KDF_RK(P.rk, ss)
    if he: P.hks = P.nhks; P.hkr = P.nhkr; P.nhkr = nhkr'
    P.steps += 1
    P.expire_skipped()                         # delete entries with P.steps - step > max_skipped_age
    zeroize ss

P.ratchet_send(rng):                           # after the AEAD check
    (sk_new, ct_new, ss) = RATCHET_KEYS(P.rk, P.pk_peer, rng)
    P.sk_self = sk_new; P.pk_self = sk_new.public_key().to_bytes(); P.ct_out = ct_new
    (P.rk, P.cks, nhks') = KDF_RK(P.rk, ss)
    if he: P.nhks = nhks'
    zeroize ss
```

On commit, the old `sk_self` and the old `cks` are dropped and zeroized. The old `sk_self` is never needed again: the peer encapsulates only to the newest key it has received, which is now `pk_self`.
The sending half runs at receive time, after the tag check. So a forged message costs one decapsulation and at most `2 * max_skip` PRF calls, and draws nothing from the RNG.

A message from an old chain whose key was never stored, or has expired, carries a `pk` other than `pk_peer`. It takes path 3, and decapsulation yields an unrelated secret: ML-KEM rejects implicitly, and the X25519 component yields a different value or a low-order point. Either way the message fails and the state is unchanged.

### 9.4 Header-encryption mode

The header-encryption mode differs from the plain mode in four ways:

- **Skipped keys.** Try each distinct `chain_id` (a header key) among the stored skipped keys, comparing keys in constant time. If the header decrypts under it and `(chain_id, n)` is stored, use that key and remove it.
- **Header decryption.** First try `hkr`: if the header decrypts, this is the current chain (path 2). Otherwise try `nhkr`: if it decrypts, this is a new peer public key (path 3). If neither works, fail `DecryptionFailed`. To decrypt a header, take `nonce_h = enc_header[0:12]` and open the rest with `AEAD.Open(hk, nonce_h, ..., aad = "hpqc-kdr-v1/header" || lp(AD))`. The decrypted header then gets the version and `pk` checks of section 7.
- **Chain IDs.** `chain_id` is the current `hkr`, not `H(pk_peer)`. Path 2 does not compare `pk`.
- **AAD.** The body AAD is `lp(AD) || enc_header`.

The initiator's first header is encrypted under `HKA`. The responder finds it with `nhkr = HKA`.

## 10. AEAD and associated data

- The body AEAD is AES-256-GCM-SIV under a key and nonce from `KDF_MK(mk)`. Each message key is used once. If a key is reused after a state rollback, GCM-SIV does not leak the authentication key; it reveals only whether two plaintexts were equal.
- The AAD is `lp(AD) || header`, or `lp(AD) || enc_header`. This authenticates `pk` and `ct` before they are used: `pk_peer` and the new `ct_out` take effect only at commit, after the tag has verified.
- Header encryption uses a random 12-byte nonce, because one header key encrypts every header of a chain. GCM-SIV tolerates nonce collisions.
- Plaintext padding is the application's job. KDR adds no length hiding.

## 11. Bandwidth

Per-message overhead is `HEADER_LEN + 16` bytes in plain mode, and `ENC_HEADER_LEN + 16` with header encryption (`Ratchet::overhead`).

| Suite | `pk + ct` | Plain overhead | Header-encryption overhead |
|---|---:|---:|---:|
| `x25519` | 64 | 89 | 117 |
| `MLKEM512-X25519` | 1632 | 1657 | 1685 |
| **`MLKEM768-X25519`** | 2336 | **2361** | 2389 |
| `MLKEM1024-X25519` | 3200 | 3225 | 3253 |
| `MLKEM1024-X448` | 3248 | 3273 | 3301 |

For comparison, an X25519 double ratchet carries about 40 header bytes plus the tag.

Katzenpost's Pigeonhole box payload is `UserForwardPayloadLength - 451` bytes (`tools/mixnet-params` in katzenpost):

| UFPL | Box payload | Default-suite overhead as a share of one box |
|---:|---:|---|
| 2000 (namenlos, and the tool's default) | 1549 | does not fit: needs at least 2 boxes per message |
| 8000 | 7549 | 31% |
| 32000 (docker test network) | 31549 | 7.5% |

What v1 does about it:

- **Every message carries the full `pk` and `ct`.** This is the simplest design, and it is the one that makes out-of-order and lost messages work.
- **Not in v1: material only in the first message of a chain.** The other messages would carry only a chain identifier. This saves about 2.3 KB per message after the first. But losing the first message would make the rest of the chain undecryptable, and the ping-pong structure gives no acknowledgement to recover with.
- **Not in v1: chunked or sparse KEM material.** The material would be spread over many messages with an erasure code, as a second, slower ratchet beside a cheap per-message ratchet. That is a different protocol with its own state machine.
- **On small-box deployments**, the transport splits a KDR message across as many boxes as it needs, as Pigeonhole already does for large payloads.

## 12. Deletion and zeroization

An implementation MUST:

1. Hold every secret in `zeroize::Zeroizing` or in a type that zeroizes on drop. This covers `rk`, `cks`, `ckr`, every `mk`, `key`, `nonce`, `ss`, every `okm`, `r`, the header keys, and `sk_self`. hpqc returns secrets as `SecretBytes = Zeroizing<Vec<u8>>`. Its ML-KEM private key wraps `ml_kem::DecapsulationKey`, which is `ZeroizeOnDrop` with the `zeroize` feature that hpqc enables, and x25519-dalek's `StaticSecret` zeroizes with its default `zeroize` feature.
2. Not leave copies of secrets in freed memory when a collection grows. The Rust implementation boxes each skipped key when it is derived, and sizes the `to_bytes` buffer before writing to it.
3. Delete each message key right after its one encryption or decryption, and each skipped key right after use. Expire skipped keys by `max_skipped_age` and `max_skipped_total`. An application MAY also expire them by wall-clock time.
4. Replace `ck` with `ck'` on every `KDF_CK`, and `rk` on every `KDF_RK`, with no copy kept.
5. Drop the old `sk_self` at the commit that replaces it, which is the first commit after it has decapsulated.
6. Never log, debug-print or serialize secrets, except in `to_bytes` for persistence.
7. Persist the state only encrypted at rest, and overwrite the previous version. Restoring an old state (a backup or a VM snapshot) reuses message keys and breaks forward secrecy. Applications MUST NOT restore an old state.
8. Not branch on secret data. Comparisons of secrets, such as skipped-key chain IDs, are constant time (`subtle`). Comparing `header.pk` with `pk_peer` compares public data.

## 13. State persistence encoding

`to_bytes()` returns `Result<SecretBytes>`. It fails only if a length does not fit its `u32` prefix. `from_bytes(config, bytes)` rebuilds the state for `config`'s KEM and header mode. Fields come in this order; `opt(x)` is `0x00` when `x` is absent and `0x01 || x` when present; integers are big-endian.

```
u8   0x01                          encoding version
lp   K.name()
u8   he
lp   AD
32   rk
lp   sk_self.to_bytes()
lp   pk_self
opt  lp(ct_out)
opt  lp(pk_peer)
opt  cks[32]       opt ckr[32]
u32  ns    u32 nr    u32 pn    u64 steps
opt  hks[32]   opt hkr[32]   opt nhks[32]   opt nhkr[32]
u32  count of skipped keys, then for each in insertion order:
     chain_id[32] || u32 n || u64 step || mk[32]
```

`from_bytes` MUST refuse each of the following:

- an encoding version other than `0x01`;
- a `K.name()` other than the configured KEM's;
- an `he` other than the configured header mode;
- `AD` or a KEM over the limits;
- a `sk_self` the KEM rejects, or whose public key is not `pk_self`;
- a `pk_peer` the KEM rejects;
- a `ct_out` of the wrong length;
- any combination of present and absent fields that breaks the invariants of section 5;
- truncated input or trailing bytes.

The limits come from `config`, not from the encoding.
`H(to_bytes())` is the state digest that the test vectors compare (section 15).

## 14. Errors

The Rust implementation reports these as `hpqc::Error` variants:

| Condition | Error |
|---|---|
| responder sends before receiving | `NotReady` |
| `ns == u32::MAX` | `ChainExhausted` |
| more than `max_skip` keys to skip | `TooManySkipped` |
| `n` below `nr` in the current chain | `DuplicateMessage` |
| tag or header does not verify | `DecryptionFailed` |
| message shorter than the minimum | `InvalidInput("ratchet message too short")` |
| version byte other than `0x01` | `Unsupported("ratchet message version")` |
| invalid `pk` | the KEM's error, `InvalidKey` for ML-KEM |
| X25519 low-order ciphertext | `LowOrderPoint` |
| `AD` over `MAX_AD_LEN` | `InvalidInput` |
| KEM over `MAX_KEM_LEN` | `Unsupported("KEM too large for a ratchet")` |

Every error from `decrypt` and `encrypt` leaves the state unchanged.

## 15. Test vectors

The vectors live in hpqc's shared `testvectors/kdr/`, in the envelope the other vector files use. The Rust crate generates them (`rust/src/protocols/kdr/vectors.rs`); its tests fail when the committed files differ. `rust/tests/kdr_vectors.rs` checks them through the public API alone, as another implementation would. All randomness enters through `rng`, and the vectors record every byte drawn, so a harness replays them with a scripted RNG.

- **`kdf.json`**:
  - `KDF_INIT` for each suite of section 3.1, in both modes;
  - `KDF_RK`;
  - `KDF_CK` over three steps;
  - `KDF_MK`;
  - `RATCHET_KEYS` (inputs `rk`, peer seed and `r`; outputs private key, public key, `ct` and `ss`) for each suite.
- **`session_*.json`**: two-party scripts, one file per scenario, over `x25519` and `MLKEM768-X25519`. The ping-pong file also has `MLKEM1024-X448`, and the ping-pong, burst, reorder, late and lost files are repeated in header-encryption mode. Each event is `{party, op: init|encrypt|decrypt|reload, inputs, rng_hex, outputs or error, state_digest_hex}`. Decrypt events can XOR bytes into the message (`tamper`) or cut it (`truncate`). The scenarios:
  - `pingpong`: ten messages taking turns, after the responder is refused for sending first.
  - `burst`: five messages, a reply, then five more, with an empty and a 200-byte plaintext.
  - `reorder`: messages reordered within a chain, in both directions.
  - `late`: messages of a previous chain, received through its `pn` skip.
  - `lost`: messages never delivered.
  - `max_skip`: with `max_skip = 4`, messages beyond the bound are refused (within a chain and through `pn`) with the digest unchanged, and decrypt once in range.
  - `tamper`: each of the version, `pn`, `n`, `pk`, `ct` and the last body byte changed; a message cut one byte short; and with ML-KEM an invalid public key. These are applied to a message of the current chain and to one that starts a new chain, and each is refused with the digest unchanged.
  - `replay`: delivered messages replayed, refused as `DuplicateMessage`, or as `DecryptionFailed` once their chain is gone.
  - `expiry`: with `max_skipped_total = 3` and `max_skipped_age = 2`, the oldest keys are evicted and the rest expire.
  - `persist`: the burst script with both states encoded and decoded after every event.

Further Rust tests, not vectors:

- random schedules of encrypt, deliver, drop, replay and forge, checking that every first delivery decrypts and everything else fails with the state unchanged;
- garbage messages;
- every truncation and single-bit flip of a state encoding.

## 16. Design defaults (open for review)

1. **Default suite: `MLKEM768-X25519`**, the hpqc combiner in both Go and Rust. The alternatives are:
   - X-Wing (`XWING`), in both Go and Rust hpqc;
   - `MLKEM1024-X25519`, about 860 more bytes per message;
   - `MLKEM512-X25519`, smaller, NIST category 1.
2. **Full `pk` and `ct` in every message.** Small Pigeonhole boxes are left to the transport, which splits messages across boxes. There is no sparse or chunked mode in v1. Revisit it only if measured traffic shows the cost matters.
3. **Plain headers by default**, with header encryption (section 9.4) behind `Config::header_encryption`. Inside Pigeonhole, KDR messages already sit in BACAP-encrypted boxes. Header encryption matters before any transport that exposes headers.
4. **Session start.** The API takes `(SK, AD, pk_B0)` for the initiator and `(SK, AD, sk_B0)` for the responder, and leaves the handshake to the application. An interactive start uses PQ Noise with `pk_B0` in the responder's payload. An asynchronous start uses a signed one-time KEM prekey. The handshake gets its own design.
5. **Code location.** A module in hpqc's Rust crate behind the `kdr` feature, with vectors in `testvectors/kdr/`, so other ports can share them.
6. **Hash and AEAD.** HKDF over BLAKE2b-512, keyed BLAKE2b-256 and AES-256-GCM-SIV, which hpqc and BACAP already use. The alternatives are HKDF-SHA-256 with ChaCha20-Poly1305.
7. **Skipped-key limits.** `max_skip = 1000`, `max_skipped_total = 2000` and `max_skipped_age = 10` receive steps, all configurable. Tune them after measuring loss and reordering on namenlos.
8. **When the sending half runs.** At receive time, after the tag check (section 9.3). The alternative is to defer it to the first `Encrypt` after a receive. Then a state stolen between a receive and the next send would hold no fresh sending key, but the step structure would change.

## 17. Rust API

```rust
pub struct Config {
    pub kem: Arc<dyn hpqc::kem::Scheme>,
    pub header_encryption: bool,
    pub max_skip: u32,               // 1000
    pub max_skipped_total: usize,    // 2000
    pub max_skipped_age: u64,        // 10
}

impl Config {
    pub fn new(kem: Arc<dyn Scheme>) -> Self;    // plain headers, default limits
    pub fn recommended() -> Result<Self>;        // MLKEM768-X25519
}

impl Ratchet {
    pub fn init_initiator(config: Config, shared_secret: &[u8; 32], ad: &[u8],
                          peer_public_key: &[u8], rng: &mut dyn CryptoRng) -> Result<Self>;
    pub fn init_responder(config: Config, shared_secret: &[u8; 32], ad: &[u8],
                          private_key: Box<dyn hpqc::kem::PrivateKey>) -> Result<Self>;
    pub fn encrypt(&mut self, plaintext: &[u8], rng: &mut dyn CryptoRng) -> Result<Vec<u8>>;
    pub fn decrypt(&mut self, message: &[u8], rng: &mut dyn CryptoRng) -> Result<Vec<u8>>;
    pub fn overhead(&self) -> usize;
    pub fn config(&self) -> &Config;
    pub fn to_bytes(&self) -> Result<hpqc::SecretBytes>;
    pub fn from_bytes(config: Config, bytes: &[u8]) -> Result<Self>;
}
```

`Result` is `hpqc::Result`. `encrypt` uses `rng` only for header nonces. `decrypt` uses it only for `RATCHET_KEYS`. Both take `&mut dyn CryptoRng`, as hpqc's KEM interface does, so tests can inject scripted randomness.
