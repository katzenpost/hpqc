# Breaking changes

1. **BACAP nonce 16 → 12 bytes.** `bacap.MessageBoxIndex.{Encrypt,Decrypt}ForContext` now feeds RFC 8452-compliant 12-byte nonces (`mICtx[:12]`) to AES-256-GCM-SIV. Old ciphertexts no longer decrypt. See [#96](https://github.com/katzenpost/hpqc/issues/96).

2. **`kem/combiner` SplitPRF construction.** The combiner now uses BLAKE2b-256 in keyed mode as the per-component PRF, with the key derived from the shared secret via an unkeyed BLAKE2b-256 hash:

	`key_i  := BLAKE2b-256(ss_i)`
	`hash_i := BLAKE2b-256(key=key_i, msg="splitprf-v1" || u32be(n) || u32be(len(cct_j)) || cct_j …)`
	`return hash_1 XOR … XOR hash_n`

   Every hybrid KEM in `kem/schemes` (MLKEM768-X25519, MLKEM768-X448, Kyber768-X25519, the McEliece+X25519 family, Frodo640-SHAKE-X448, sntrup4591761-X448, CTIDH512-X25519, CTIDH1024-X448) produces a different shared secret for the same inputs. The legacy `kem/hybrid` package was removed; Kyber768-X25519 is now built via `kem/combiner` like the others.

3. **BACAP `StatefulReader` and `StatefulWriter` removed.** Use positions (`ReadPosition`, `WritePosition`), which bind a capability to one box on its stream, so a capability can't be paired with another stream's index. The Python port's `hpqc.bacap.StatefulReader`/`StatefulWriter` are removed too.

   | Old | New |
   |---|---|
   | `NewStatefulReader(readCap, ctx)` | `readCap.Start()` |
   | `NewStatefulReaderWithIndex(readCap, ctx, idx)` | `readCap.PositionAt(idx)`, which also checks `idx` is on the cap's stream |
   | `StatefulReader.NextBoxID()` | `ReadPosition.BoxID(ctx)` |
   | `StatefulReader.DecryptNext(ctx, box, ct, sig)` | `ReadPosition.Open(ctx, box, ct, sig)`, then `Next()` |
   | `NewStatefulWriter(writeCap, ctx)` | `writeCap.Start()` |
   | `NewStatefulWriterWithIndex(writeCap, ctx, idx)` | `writeCap.PositionAt(idx)` |
   | `StatefulWriter.NextBoxID()` | `WritePosition.BoxID(ctx)` |
   | `StatefulWriter.PrepareNext(pt)` | `WritePosition.Encrypt(ctx, pt)` |
   | `StatefulWriter.AdvanceState()` | `WritePosition.Next()` |
   | `StatefulWriter.EncryptNext(pt)` | `WritePosition.Encrypt(ctx, pt)`, then `Next()` |
   | `GetCurrentMessageIndex()` / `GetNextMessageIndex()` | `Index()` on the position, or on its `Next()` |
   | `NewStatefulReaderFromBytes`, `NewStatefulWriterFromBytes` | `UnmarshalReadPosition`, `UnmarshalWritePosition` |

   A stateful type was stored as a CBOR blob; a position is stored as its capability's bytes followed by its index (`MarshalBinary`). To migrate stored state, decode each old blob with hpqc v0.0.90 (`NewStatefulReaderFromBytes`, `NewStatefulWriterFromBytes`) and keep its capability and next index; with this release, `PositionAt` turns those into a position. Code that keeps its own indexes can use the stateless methods on `MessageBoxIndex` (`EncryptForContext`, `OpenForContext`, `NextIndex`), checking an index from outside with `ReadCap.Contains` or `WriteCap.Contains`.

4. **`kem/mkem` moved to `protocols/mkem`.** MKEM is a protocol built on a NIKE, not a KEM, so it now lives beside the new `protocols/sealedbox`. The API is unchanged; update the import path from `github.com/katzenpost/hpqc/kem/mkem` to `github.com/katzenpost/hpqc/protocols/mkem`. The Python port moves the same way, from `hpqc.kem.mkem` to `hpqc.protocols.mkem`.

5. **HQC v5.0 → v5.1.** `HQC-128`, `HQC-192` and `HQC-256` now implement HQC spec v5.1 (reference v5.1.1), in Go through `github.com/katzenpost/go-hqc` and in Rust through katzenpost's fork of `hqc-kem`. v5.1 changes the weights, the GF(2^8) polynomial, the Reed-Muller generator matrix, the sampler and the XOF domain separator, so every key, ciphertext and shared secret differs from v5.0. A private key is now the 32-byte seed (it was 2321, 4602 or 7333 bytes); public key and ciphertext sizes are unchanged. Every hybrid with an HQC leg breaks the same way: `HQC-128-X25519`, `HQC-192-X25519`, `HQC-256-X25519`, `HQC-256-X448`, `MLKEM768-X25519-HQC`, `MLKEM768-X448-HQC`, `MLKEM1024-X448-HQC` and `X448-CTIDH1024-sntrup761-HQC{128,192,256}`. Stored HQC keys must be regenerated, and both peers switched together.

6. **FrodoKEM scheme names.** The FrodoKEM schemes are renamed in Go and Rust, matching names such as `MLKEM1024` and `CTIDH1024`: `FrodoKEM-640-SHAKE`, `FrodoKEM-976-SHAKE` and `FrodoKEM-1344-SHAKE` are now `FrodoKEM640`, `FrodoKEM976` and `FrodoKEM1344`, and the hybrids `FrodoKEM-640-SHAKE-X448`, `FrodoKEM-976-SHAKE-X448`, `FrodoKEM-1344-SHAKE-X448` and `MLKEM1024-X448-FrodoKEM-1344-SHAKE` are now `FrodoKEM640-X448`, `FrodoKEM976-X448`, `FrodoKEM1344-X448` and `MLKEM1024-X448-FrodoKEM1344`. hpqc has only the SHAKE variants. Keys, ciphertexts and shared secrets are unchanged, but the old names are not kept as aliases, so a lookup by an old name (`schemes.ByName`, configuration files) finds nothing.
