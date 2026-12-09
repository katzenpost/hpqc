package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"filippo.io/mldsa"
	circlschemes "github.com/katzenpost/circl/kem/schemes"

	"github.com/katzenpost/hpqc/kem"
	kemschemes "github.com/katzenpost/hpqc/kem/schemes"
	"github.com/katzenpost/hpqc/nike"
	nikeschemes "github.com/katzenpost/hpqc/nike/schemes"
	"github.com/katzenpost/hpqc/sign/ed25519"
	signschemes "github.com/katzenpost/hpqc/sign/schemes"
)

type signSchemeVector struct {
	Name          string `json:"name"`
	Scheme        string `json:"scheme"`
	SeedHex       string `json:"seed_hex"`
	PublicKeyHex  string `json:"public_key_hex"`
	PrivateKeyHex string `json:"private_key_hex"`
	MessageHex    string `json:"message_hex"`
	SignatureHex  string `json:"signature_hex"`
}

var mldsaParams = map[string]*mldsa.Parameters{
	"ML-DSA-44": mldsa.MLDSA44(),
	"ML-DSA-65": mldsa.MLDSA65(),
	"ML-DSA-87": mldsa.MLDSA87(),
}

// signDeterministic signs with the deterministic variant of each component:
// hpqc's ML-DSA signs hedged, which would make the vectors change on every
// run. Hybrid signatures are the concatenation of the halves.
func signDeterministic(scheme string, seed, msg []byte) []byte {
	if scheme == "Ed25519" {
		_, sk := ed25519.Scheme().DeriveKey(seed)
		sig, err := sk.Sign(nil, msg, nil)
		must(err)
		return sig
	}
	if params, ok := mldsaParams[scheme]; ok {
		sk, err := mldsa.NewPrivateKey(params, seed)
		must(err)
		sig, err := sk.SignDeterministic(msg, nil)
		must(err)
		return sig
	}
	pq := scheme[:len("ML-DSA-xx")]
	return append(signDeterministic(pq, seed[:32], msg), signDeterministic("Ed25519", seed[32:], msg)...)
}

func genSignSchemes() vectorFile {
	names := []string{
		"Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
		"ML-DSA-44-Ed25519", "ML-DSA-65-Ed25519", "ML-DSA-87-Ed25519",
	}
	var vs []signSchemeVector
	for _, name := range names {
		scheme := signschemes.ByName(name)
		for _, c := range signVerifyCases[:3] {
			vname := name + "/" + c.name
			seed := deterministicBytes("sign_scheme_seed", vname, scheme.SeedSize())
			pk, sk := scheme.DeriveKey(seed)
			sig := signDeterministic(name, seed, c.msg)
			if !scheme.Verify(pk, c.msg, sig, nil) {
				panic("sign scheme vector " + vname + ": verify failed")
			}
			pkb, err := pk.MarshalBinary()
			must(err)
			skb, err := sk.MarshalBinary()
			must(err)
			vs = append(vs, signSchemeVector{
				Name:          vname,
				Scheme:        name,
				SeedHex:       hex.EncodeToString(seed),
				PublicKeyHex:  hex.EncodeToString(pkb),
				PrivateKeyHex: hex.EncodeToString(skb),
				MessageHex:    hex.EncodeToString(c.msg),
				SignatureHex:  hex.EncodeToString(sig),
			})
		}
	}
	return vectorFile{
		FormatVersion: formatVersion,
		Generator:     generatorName,
		Primitive:     "sign_schemes",
		Description: "Key derivation and encodings of the registered signature schemes. For each " +
			"vector the keys are sign.Scheme.DeriveKey(seed) of the named scheme, encoded with " +
			"MarshalBinary. The signature is the deterministic variant (FIPS 204 deterministic " +
			"ML-DSA with an empty context, RFC 8032 Ed25519); a hybrid signature concatenates its " +
			"halves, each signed with its half of the seed. hpqc itself signs ML-DSA hedged, so its " +
			"signatures differ but verify the same way. Vectors are deterministic.",
		Vectors: vs,
	}
}

type nikeSchemeVector struct {
	Name               string `json:"name"`
	Scheme             string `json:"scheme"`
	AlicePrivateKeyHex string `json:"alice_private_key_hex"`
	AlicePublicKeyHex  string `json:"alice_public_key_hex"`
	BobPrivateKeyHex   string `json:"bob_private_key_hex"`
	BobPublicKeyHex    string `json:"bob_public_key_hex"`
	SharedSecretHex    string `json:"shared_secret_hex"`
	BlindingFactorHex  string `json:"blinding_factor_hex"`
	BlindedAlicePubHex string `json:"blinded_alice_public_key_hex"`
}

func nikeKeyPair(s nike.Scheme, label, vname string) (nike.PublicKey, nike.PrivateKey) {
	pk, sk, err := s.GenerateKeyPairFromEntropy(deterministicReader(label, vname))
	must(err)
	return pk, sk
}

func genNIKESchemes() vectorFile {
	var vs []nikeSchemeVector
	for _, name := range []string{"x25519", "x448", "ctidh1024", "CTIDH1024-X25519"} {
		scheme := nikeschemes.ByName(name)
		for i := 1; i <= 3; i++ {
			vname := name + "/case_" + string(rune('0'+i))
			alicePub, alice := nikeKeyPair(scheme, "nike_alice", vname)
			bobPub, bob := nikeKeyPair(scheme, "nike_bob", vname)
			_, factor := nikeKeyPair(scheme, "nike_blinding_factor", vname)
			ss := scheme.DeriveSecret(alice, bobPub)
			if hex.EncodeToString(ss) != hex.EncodeToString(scheme.DeriveSecret(bob, alicePub)) {
				panic("nike vector " + vname + ": secrets differ")
			}
			vs = append(vs, nikeSchemeVector{
				Name:               vname,
				Scheme:             name,
				AlicePrivateKeyHex: hex.EncodeToString(alice.Bytes()),
				AlicePublicKeyHex:  hex.EncodeToString(alicePub.Bytes()),
				BobPrivateKeyHex:   hex.EncodeToString(bob.Bytes()),
				BobPublicKeyHex:    hex.EncodeToString(bobPub.Bytes()),
				SharedSecretHex:    hex.EncodeToString(ss),
				BlindingFactorHex:  hex.EncodeToString(factor.Bytes()),
				BlindedAlicePubHex: hex.EncodeToString(scheme.Blind(alicePub, factor).Bytes()),
			})
		}
	}
	return vectorFile{
		FormatVersion: formatVersion,
		Generator:     generatorName,
		Primitive:     "nike_schemes",
		Description: "Key pairs, shared secrets and blinding for the registered elliptic-curve and CTIDH NIKEs. " +
			"Private keys are the raw scalars read from a deterministic HKDF stream, unclamped; " +
			"clamping happens at use. The blinded key is Scheme.Blind(alice public key, blinding " +
			"factor). Vectors are deterministic.",
		Vectors: vs,
	}
}

type mcelieceVector struct {
	Name             string `json:"name"`
	Scheme           string `json:"scheme"`
	SeedHex          string `json:"seed_hex"`
	PublicKeySHA256  string `json:"public_key_sha256_hex"`
	PrivateKeySHA256 string `json:"private_key_sha256_hex"`
	CiphertextHex    string `json:"ciphertext_hex"`
	SharedSecretHex  string `json:"shared_secret_hex"`
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func genMcEliece() vectorFile {
	names := []string{
		"mceliece348864", "mceliece348864f", "mceliece460896", "mceliece460896f",
		"mceliece6688128", "mceliece6688128f", "mceliece6960119", "mceliece6960119f",
		"mceliece8192128", "mceliece8192128f",
	}
	var vs []mcelieceVector
	for _, name := range names {
		scheme := kemschemes.ByName(name)
		seed := deterministicBytes("mceliece_seed", name, scheme.SeedSize())
		pk, sk := scheme.DeriveKeyPair(seed)
		pkb, err := pk.MarshalBinary()
		must(err)
		skb, err := sk.MarshalBinary()
		must(err)

		circl := circlschemes.ByName(name)
		cpk, err := circl.UnmarshalBinaryPublicKey(pkb)
		must(err)
		eseed := deterministicBytes("mceliece_encapsulation_seed", name, circl.EncapsulationSeedSize())
		ct, ss, err := circl.EncapsulateDeterministically(cpk, eseed)
		must(err)
		ss2, err := scheme.Decapsulate(sk, ct)
		must(err)
		if hex.EncodeToString(ss) != hex.EncodeToString(ss2) {
			panic("mceliece vector " + name + ": decapsulation mismatch")
		}
		vs = append(vs, mcelieceVector{
			Name:             name,
			Scheme:           name,
			SeedHex:          hex.EncodeToString(seed),
			PublicKeySHA256:  sha256Hex(pkb),
			PrivateKeySHA256: sha256Hex(skb),
			CiphertextHex:    hex.EncodeToString(ct),
			SharedSecretHex:  hex.EncodeToString(ss),
		})
	}
	return vectorFile{
		FormatVersion: formatVersion,
		Generator:     generatorName,
		Primitive:     "mceliece",
		Description: "Classic McEliece key derivation, encodings and decapsulation. The keys are " +
			"kem.Scheme.DeriveKeyPair(seed) of the named scheme, encoded with MarshalBinary; the " +
			"public and private keys are recorded as SHA-256 digests of those encodings because " +
			"they are large. The ciphertext and shared secret come from circl's " +
			"EncapsulateDeterministically with a fixed encapsulation seed. Vectors are deterministic.",
		Vectors: vs,
	}
}

// ===== Deterministic KEM encapsulation =====
//
// kem.DeterministicEncapsulator (kem/deterministic.go) drives a scheme's
// encapsulation from a seed instead of the system RNG, so that protocol
// transcripts built on hpqc KEMs (PQ Noise handshakes, for one) can be
// reproduced. Each vector derives a key pair with DeriveKeyPair, then
// encapsulates with EncapsulateDeterministically; the generator checks
// that Decapsulate agrees before recording. What the seed means per scheme:
//
//   - NIKE adapter (x25519, x448): the ephemeral key pair is
//     DeriveKeyPair(seed); the ciphertext is its public key.
//   - MLKEM512/768/1024: seed is m, pre-hashed with SHA3-256 before FIPS 203
//     Encaps_internal, as hpqc's Encapsulate does.
//   - HQC: seed is m || salt (16/24/32 + 16 bytes).
//   - combiner hybrids: the legs' seeds concatenated in registration order.

type kemDeterministicVector struct {
	Name                 string `json:"name"`
	Scheme               string `json:"scheme"`
	KeySeedHex           string `json:"key_seed_hex"`
	PublicKeyHex         string `json:"public_key_hex"`
	PrivateKeyHex        string `json:"private_key_hex"`
	EncapsulationSeedHex string `json:"encapsulation_seed_hex"`
	CiphertextHex        string `json:"ciphertext_hex"`
	SharedSecretHex      string `json:"shared_secret_hex"`
}

func genKEMDeterministicEncaps() vectorFile {
	names := []string{
		"x25519", "x448",
		"MLKEM512", "MLKEM768", "MLKEM1024",
		"HQC-128",
		"MLKEM768-X25519", "MLKEM1024-X448", "MLKEM768-X25519-HQC",
	}
	var vs []kemDeterministicVector
	for _, name := range names {
		scheme := kemschemes.ByName(name)
		if scheme == nil {
			panic("kem deterministic: unknown scheme " + name)
		}
		d, ok := scheme.(kem.DeterministicEncapsulator)
		if !ok {
			panic("kem deterministic: " + name + " lacks deterministic encapsulation")
		}
		for i := 1; i <= 3; i++ {
			vname := fmt.Sprintf("%s/case_%d", name, i)
			keySeed := deterministicBytes("kem_deterministic_key_seed", vname, scheme.SeedSize())
			encSeed := deterministicBytes("kem_deterministic_encaps_seed", vname, d.EncapsulationSeedSize())
			pk, sk := scheme.DeriveKeyPair(keySeed)
			ct, ss, err := d.EncapsulateDeterministically(pk, encSeed)
			must(err)
			ct2, ss2, err := d.EncapsulateDeterministically(pk, encSeed)
			must(err)
			if !bytes.Equal(ct, ct2) || !bytes.Equal(ss, ss2) {
				panic("kem deterministic: " + vname + " is not deterministic")
			}
			ssDec, err := scheme.Decapsulate(sk, ct)
			must(err)
			if !bytes.Equal(ss, ssDec) {
				panic("kem deterministic: " + vname + ": decapsulation mismatch")
			}
			pkb, err := pk.MarshalBinary()
			must(err)
			skb, err := sk.MarshalBinary()
			must(err)
			vs = append(vs, kemDeterministicVector{
				Name:                 vname,
				Scheme:               name,
				KeySeedHex:           hex.EncodeToString(keySeed),
				PublicKeyHex:         hex.EncodeToString(pkb),
				PrivateKeyHex:        hex.EncodeToString(skb),
				EncapsulationSeedHex: hex.EncodeToString(encSeed),
				CiphertextHex:        hex.EncodeToString(ct),
				SharedSecretHex:      hex.EncodeToString(ss),
			})
		}
	}
	return vectorFile{
		FormatVersion: formatVersion,
		Generator:     generatorName,
		Primitive:     "kem_deterministic_encaps",
		Description: "Deterministic (seeded) encapsulation of the registered KEM schemes that " +
			"implement kem.DeterministicEncapsulator. The key pair is kem.Scheme.DeriveKeyPair(key_seed) " +
			"of the named scheme, encoded with MarshalBinary; the ciphertext and shared secret are " +
			"EncapsulateDeterministically(public_key, encapsulation_seed), and Decapsulate(private_key, " +
			"ciphertext) returns the shared secret. The seed means: for a NIKE through the adapter " +
			"(x25519, x448) the ephemeral key pair is DeriveKeyPair(seed) and the ciphertext is its " +
			"public key; for MLKEM512/768/1024 the seed is the 32-byte m, pre-hashed with SHA3-256 " +
			"before FIPS 203 Encaps_internal as hpqc's Encapsulate does; for HQC it is m || salt; " +
			"for a combiner hybrid it is the legs' seeds concatenated in the hybrid's leg order. " +
			"Randomized Encapsulate produces the same bytes when its RNG draws the seed. " +
			"Vectors are deterministic: regenerating does not change the bytes.",
		Vectors: vs,
	}
}

type sntrup761Vector struct {
	Name                    string `json:"name"`
	Scheme                  string `json:"scheme"`
	SeedHex                 string `json:"seed_hex"`
	PublicKeyHex            string `json:"public_key_hex"`
	PrivateKeySHA256        string `json:"private_key_sha256_hex"`
	EncapsulationSeedHex    string `json:"encapsulation_seed_hex"`
	CiphertextHex           string `json:"ciphertext_hex"`
	SharedSecretHex         string `json:"shared_secret_hex"`
	RejectedCiphertextHex   string `json:"rejected_ciphertext_hex"`
	RejectedSharedSecretHex string `json:"rejected_shared_secret_hex"`
}

// genSntrup761 records hpqc's seeded sntrup761: DeriveKeyPair and
// EncapsulateDeterministically, which read the KEM's randomness from
// BLAKE2b-XOF(domain || seed), and the implicit-rejection key for a
// ciphertext with one bit flipped. The KEM itself is checked against the
// official NIST KATs and OpenSSH in github.com/katzenpost/sntrup761.
func genSntrup761() vectorFile {
	scheme := kemschemes.ByName("sntrup761")
	enc := scheme.(interface {
		EncapsulateDeterministically(kem.PublicKey, []byte) ([]byte, []byte, error)
	})
	var vs []sntrup761Vector
	for i := 0; i < 3; i++ {
		name := fmt.Sprintf("sntrup761 %d", i)
		seed := deterministicBytes("sntrup761_seed", name, scheme.SeedSize())
		pk, sk := scheme.DeriveKeyPair(seed)
		pkb, err := pk.MarshalBinary()
		must(err)
		skb, err := sk.MarshalBinary()
		must(err)
		eseed := deterministicBytes("sntrup761_encapsulation_seed", name, 32)
		ct, ss, err := enc.EncapsulateDeterministically(pk, eseed)
		must(err)
		ss2, err := scheme.Decapsulate(sk, ct)
		must(err)
		if hex.EncodeToString(ss) != hex.EncodeToString(ss2) {
			panic("sntrup761 vector: decapsulation mismatch")
		}
		bad := append([]byte(nil), ct...)
		bad[100*i] ^= 1
		rss, err := scheme.Decapsulate(sk, bad)
		must(err)
		vs = append(vs, sntrup761Vector{
			Name:                    name,
			Scheme:                  "sntrup761",
			SeedHex:                 hex.EncodeToString(seed),
			PublicKeyHex:            hex.EncodeToString(pkb),
			PrivateKeySHA256:        sha256Hex(skb),
			EncapsulationSeedHex:    hex.EncodeToString(eseed),
			CiphertextHex:           hex.EncodeToString(ct),
			SharedSecretHex:         hex.EncodeToString(ss),
			RejectedCiphertextHex:   hex.EncodeToString(bad),
			RejectedSharedSecretHex: hex.EncodeToString(rss),
		})
	}
	return vectorFile{
		FormatVersion: formatVersion,
		Generator:     generatorName,
		Primitive:     "sntrup761",
		Description: "sntrup761 as hpqc seeds it. DeriveKeyPair(seed) runs sntrup761 key generation on the " +
			"byte stream BLAKE2b-XOF(\"katzenpost-hpqc-sntrup761-keygen\" || seed) (unkeyed, unknown output " +
			"length), and EncapsulateDeterministically(pk, seed) runs encapsulation on " +
			"BLAKE2b-XOF(\"katzenpost-hpqc-sntrup761-encap\" || seed). The private key, 1763 bytes, is given " +
			"as its SHA-256. The rejected ciphertext has one bit flipped; its shared secret is the " +
			"implicit-rejection key. Vectors are deterministic.",
		Vectors: vs,
	}
}
