# KEM Double Ratchet (KDR) v1

The design of `hpqc::protocols::kdr` (Rust, `kdr` feature). Back to [Constructions](constructions.md).

KDR is the Signal double ratchet with the Diffie-Hellman step replaced by a KEM. A Diffie-Hellman public key is both the next key to send to and the ciphertext of the current step; a KEM needs two values, so every header carries the sender's current public key `pk` and the ciphertext `ct` of its last ratchet step. The handshake that produces the shared secret is out of scope.

## 1. Primitives

- `lp(x) = u32be(len(x)) || x`.
- `HKDF(ikm, salt, info, L)`: HKDF over HMAC-BLAKE2b-512 (`hash::hkdf_blake2b`); an empty salt is 64 zero bytes.
- `PRF(k, x)`: keyed BLAKE2b-256. `H(x)`: unkeyed BLAKE2b-256.
- `AEAD`: AES-256-GCM-SIV, 32-byte key, 12-byte nonce, 16-byte tag.
- `K`: any `kem::Scheme`. `SUITE_ID = K.name() || "/HKDF-BLAKE2b-512/AES-256-GCM-SIV"`.

A KEM with `PK_LEN + CT_LEN > MAX_KEM_LEN` (65536) is refused, which rules out Classic McEliece. `AD` longer than `MAX_AD_LEN` (1024) is refused.

## 2. Key derivation

```
KDF_INIT(SK, AD, he) = HKDF(SK, "", "hpqc-kdr-v1/init" || lp(SUITE_ID) || u8(he) || lp(AD), 96)
                     = RK0 || HKA || NHKB
KDF_RK(rk, ss)       = HKDF(ss, rk, "hpqc-kdr-v1/root", 96) = rk' || ck || nhk
KDF_CK(ck)           = (ck' = PRF(ck, 0x02), mk = PRF(ck, 0x01))
KDF_MK(mk)           = HKDF(mk, "", "hpqc-kdr-v1/message", 44) = key[32] || nonce[12]

RATCHET_KEYS(rk, pk_peer, rng):
    r        = 32 bytes from rng
    okm      = HKDF(r, rk, "hpqc-kdr-v1/hedge", SEED_LEN + 32)
    sk       = K.DeriveKey(okm[0:SEED_LEN])
    (ct, ss) = K.Encaps(pk_peer, BLAKE2Xb XOF seeded with okm[SEED_LEN:])
    return (sk, ct, ss)
```

`HKA`, `NHKB` and `nhk` are header keys, used only with header encryption. Hedging with `rk` means a failed RNG alone does not make the ratchet keys predictable.

## 3. State

`rk`; the own key pair `sk_self`/`pk_self` and `ct_out` (sent in every header); `pk_peer`; chain keys `cks`, `ckr`; counters `ns`, `nr`, `pn` (length of the previous sending chain) and `steps` (receive ratchet steps, for expiry); the skipped keys `(chain_id, n, step, mk)` in insertion order; and, with header encryption, `hks`, `hkr`, `nhks`, `nhkr`. A skipped key's `chain_id` is `H(pk_peer)` of its chain, or that chain's `hkr` with header encryption.

`Ratchet` is not `Clone`, its `Debug` prints only counters, and every secret is held in `Zeroizing`.

## 4. Initialization

```
init_initiator(SK, AD, pk_B0, rng):
    (RK0, HKA, NHKB)      = KDF_INIT(SK, AD, he)
    pk_peer               = pk_B0
    (sk_self, ct_out, ss) = RATCHET_KEYS(RK0, pk_B0, rng)
    (rk, cks, nhks)       = KDF_RK(RK0, ss)
    if he: hks = HKA; nhkr = NHKB

init_responder(SK, AD, sk_B0):
    (RK0, HKA, NHKB) = KDF_INIT(SK, AD, he)
    rk = RK0; sk_self = sk_B0; no cks, ckr, pk_peer or ct_out
    if he: nhks = NHKB; nhkr = HKA
```

All counters start at 0. The responder cannot send (`NotReady`) until it has received. `pk_B0` must be authenticated by the handshake; `sk_B0` is re-parsed through `K`, so a key of another scheme is refused.

## 5. Message format

```
header  = 0x01 || u32be(pn) || u32be(n) || pk_self || ct_out          (9 + PK_LEN + CT_LEN bytes)
message = hf || AEAD(key, nonce, plaintext, aad = lp(AD) || hf),  (key, nonce) = KDF_MK(mk)
hf      = header                                                     (plain)
        = nonce_h[12] || AEAD(hks, nonce_h, header,
                              aad = "hpqc-kdr-v1/header" || lp(AD))   (header encryption)
```

`nonce_h` is random; it is the only randomness `encrypt` draws. Lengths are fixed per suite. Before using any key, the receiver refuses a message that is too short, a version other than `0x01`, and a `pk` the KEM rejects.

Overhead per message (`Ratchet::overhead`): 2361 bytes for `MLKEM768-X25519` (2389 with header encryption), 89 for `x25519`.

## 6. Encrypt

```
if cks is None: NotReady;  if ns == u32::MAX: ChainExhausted
(cks, mk) = KDF_CK(cks); send header(pn, ns); ns += 1
```

## 7. Decrypt

`decrypt` builds a pending update `P` from the state and commits it only after the body's tag verifies. Every error leaves the state unchanged, and no randomness is drawn before the tag verifies.

```
1. if (H(header.pk), n) is a stored skipped key: open with it, remove it, commit.
2. elif header.pk == pk_peer:
       if n < nr: DuplicateMessage
       P.skip(n)
3. else:                                       # new peer key: ratchet step
       P.skip(pn)                              # rest of the old receiving chain
       P.pn = P.ns; P.ns = P.nr = 0; P.pk_peer = header.pk
       ss = K.Decaps(sk_self, header.ct)
       (P.rk, P.ckr, nhkr') = KDF_RK(P.rk, ss)
       if he: P.hks = P.nhks; P.hkr = P.nhkr; P.nhkr = nhkr'
       P.steps += 1; expire skipped keys with P.steps - step > max_skipped_age
       P.skip(n)
(P.ckr, mk) = KDF_CK(P.ckr); P.nr += 1
open body with KDF_MK(mk), or DecryptionFailed
if step 3 ran:                                 # sending half, after the tag check
    (sk_self, ct_out, ss) = RATCHET_KEYS(P.rk, P.pk_peer, rng)
    (P.rk, P.cks, nhks') = KDF_RK(P.rk, ss); if he: P.nhks = nhks'
commit P
```

`P.skip(until)` fails with `TooManySkipped` if `until > nr + max_skip`; otherwise, if there is a receiving chain, it stores each skipped message key under the current chain's `chain_id`. Once more than `max_skipped_total` keys are stored, the oldest are evicted.

A message from a chain whose keys were never stored or have expired takes path 3, decapsulates to an unrelated secret, and fails.

**Header encryption.** Path 1 tries the header key of each stored chain. Otherwise the header is opened under `hkr` (path 2, without comparing `pk`), then `nhkr` (path 3); if neither opens it, `DecryptionFailed`. The initiator's first header is under `HKA`, which the responder holds as `nhkr`.

## 8. Errors

`hpqc::Error` variants: `NotReady`, `ChainExhausted`, `TooManySkipped`, `DuplicateMessage`, `DecryptionFailed` (tag or header), `InvalidInput("ratchet message too short")`, `Unsupported("ratchet message version")`, and the KEM's own errors (`InvalidKey`, `LowOrderPoint`). Oversized `AD` is `InvalidInput`; an oversized KEM is `Unsupported("KEM too large for a ratchet")`.

## 9. Persistence

`to_bytes() -> Result<SecretBytes>` and `from_bytes(config, bytes)`. `opt(x)` is `0x00`, or `0x01 || x`; integers are big-endian.

```
u8 0x01 | lp K.name() | u8 he | lp AD | rk[32] | lp sk_self | lp pk_self
opt lp(ct_out) | opt lp(pk_peer) | opt cks[32] | opt ckr[32]
u32 ns | u32 nr | u32 pn | u64 steps | opt hks | opt hkr | opt nhks | opt nhkr  (32 bytes each)
u32 count, then per skipped key: chain_id[32] || u32 n || u64 step || mk[32]
```

`from_bytes` refuses another version, KEM or header mode, values over the limits (more skipped keys than `max_skipped_total`, or a skipped key from a later step or older than `max_skipped_age`; a state over a tighter `config` is refused, not pruned), a key the KEM rejects, a `sk_self` whose public key is not `pk_self`, a `ct_out` of the wrong length, inconsistent present and absent fields (such as a chain key without `pk_peer`), and truncated or trailing bytes. The limits come from `config`. Persist the state encrypted, and never restore an old copy: that reuses message keys.

## 10. Configuration

`Config { kem, header_encryption, max_skip, max_skipped_total, max_skipped_age }`. `Config::new(kem)` gives plain headers and the default limits; `Config::recommended()` also picks the default KEM. The parties need not agree on the limits. Plain headers suit a transport that already hides them, such as a mixnet; on a cleartext transport, enable `header_encryption`.

| Setting | Default |
|---|---|
| `kem` | `MLKEM768-X25519` |
| `header_encryption` | `false` |
| `max_skip` | 1000 |
| `max_skipped_total` | 2000 |
| `max_skipped_age` | 10 receive steps |

## 11. Test vectors

`testvectors/kdr/kdf.json` covers the KDFs and `RATCHET_KEYS`. The `session_*.json` files are two-party scripts (pingpong, burst, reorder, late, lost, max_skip, tamper, replay, expiry, persist) over `x25519` and `MLKEM768-X25519`, plus `MLKEM1024-X448` for pingpong, and some in header-encryption mode. Each event records the randomness drawn and `H(to_bytes())` afterwards. `rust/src/protocols/kdr/vectors.rs` generates them, and `rust/tests/kdr_vectors.rs` checks them through the public API.
