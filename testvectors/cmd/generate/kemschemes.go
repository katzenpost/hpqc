//go:build !thinclient

package main

import (
	"encoding/hex"
	"io"
	"strings"

	circl "github.com/katzenpost/circl/kem"
	"github.com/katzenpost/circl/kem/frodo/frodo640shake"
	"github.com/katzenpost/circl/kem/kyber/kyber768"
	"github.com/katzenpost/circl/kem/mceliece/mceliece348864"
	"github.com/katzenpost/circl/kem/mceliece/mceliece348864f"
	"github.com/katzenpost/circl/kem/mceliece/mceliece460896"
	"github.com/katzenpost/circl/kem/mceliece/mceliece460896f"
	"github.com/katzenpost/circl/kem/mceliece/mceliece6688128"
	"github.com/katzenpost/circl/kem/mceliece/mceliece6688128f"
	"github.com/katzenpost/circl/kem/mceliece/mceliece6960119"
	"github.com/katzenpost/circl/kem/mceliece/mceliece6960119f"
	"github.com/katzenpost/circl/kem/mceliece/mceliece8192128"
	"github.com/katzenpost/circl/kem/mceliece/mceliece8192128f"
	"github.com/katzenpost/circl/kem/mlkem/mlkem1024"
	"github.com/katzenpost/circl/kem/mlkem/mlkem512"
	circlmlkem768 "github.com/katzenpost/circl/kem/mlkem/mlkem768"
	circlxwing "github.com/katzenpost/circl/kem/xwing"
	frodokem "github.com/katzenpost/go-frodokem"
	gohqc "github.com/katzenpost/go-hqc"

	"github.com/katzenpost/hpqc/kem"
	"github.com/katzenpost/hpqc/kem/circlkem"
	"github.com/katzenpost/hpqc/kem/combiner"
	kemschemes "github.com/katzenpost/hpqc/kem/schemes"
	nikeschemes "github.com/katzenpost/hpqc/nike/schemes"
)

type kemRegistryEntry struct {
	Name             string `json:"name"`
	PublicKeySize    int    `json:"public_key_size"`
	PrivateKeySize   int    `json:"private_key_size"`
	CiphertextSize   int    `json:"ciphertext_size"`
	SharedSecretSize int    `json:"shared_secret_size"`
	SeedSize         int    `json:"seed_size"`
}

func genKEMRegistry() vectorFile {
	var es []kemRegistryEntry
	for _, s := range kemschemes.All() {
		es = append(es, kemRegistryEntry{
			Name:             s.Name(),
			PublicKeySize:    s.PublicKeySize(),
			PrivateKeySize:   s.PrivateKeySize(),
			CiphertextSize:   s.CiphertextSize(),
			SharedSecretSize: s.SharedKeySize(),
			SeedSize:         s.SeedSize(),
		})
	}
	return vectorFile{
		FormatVersion: formatVersion,
		Generator:     generatorName,
		Primitive:     "kem_registry",
		Description: "Every KEM in kem/schemes, in the order of schemes.All(), with its sizes in " +
			"bytes. Other implementations check that their registry has the same names and sizes.",
		Vectors: es,
	}
}

type nikeRegistryEntry struct {
	Name           string `json:"name"`
	PublicKeySize  int    `json:"public_key_size"`
	PrivateKeySize int    `json:"private_key_size"`
}

func genNIKERegistry() vectorFile {
	var es []nikeRegistryEntry
	for _, s := range nikeschemes.All() {
		es = append(es, nikeRegistryEntry{
			Name:           s.Name(),
			PublicKeySize:  s.PublicKeySize(),
			PrivateKeySize: s.PrivateKeySize(),
		})
	}
	return vectorFile{
		FormatVersion: formatVersion,
		Generator:     generatorName,
		Primitive:     "nike_registry",
		Description: "Every NIKE in nike/schemes, in the order of schemes.All(), with its key " +
			"sizes in bytes. Other implementations check that their registry has the same names " +
			"and sizes.",
		Vectors: es,
	}
}

// kemLegs lists the components of each combined KEM in kem/schemes, in
// order. The generator checks every hybrid vector against the registered
// scheme's Decapsulate, so a list that drifts from schemes.go fails loudly.
var kemLegs = map[string][]string{
	"Kyber768-X25519":                         {"x25519", "Kyber768"},
	"MLKEM512-X25519":                         {"x25519", "MLKEM512"},
	"MLKEM768-X25519":                         {"x25519", "MLKEM768"},
	"MLKEM1024-X25519":                        {"x25519", "MLKEM1024"},
	"MLKEM1024-X448":                          {"x448", "MLKEM1024"},
	"HQC-128-X25519":                          {"x25519", "HQC-128"},
	"HQC-192-X25519":                          {"x25519", "HQC-192"},
	"HQC-256-X25519":                          {"x25519", "HQC-256"},
	"HQC-256-X448":                            {"x448", "HQC-256"},
	"MLKEM768-X25519-HQC":                     {"MLKEM768", "x25519", "HQC-128"},
	"FrodoKEM-640-SHAKE-X448":                 {"x448", "FrodoKEM-640-SHAKE"},
	"sntrup4591761-X448":                      {"x448", "sntrup4591761"},
	"MLKEM768-mceliece348864-X25519":          {"x25519", "MLKEM768", "mceliece348864"},
	"CTIDH512-X25519":                         {"ctidh512", "x25519"},
	"CTIDH1024-X448":                          {"ctidh1024", "x448"},
	"MLKEM768-X448-HQC":                       {"MLKEM768", "x448", "HQC-192"},
	"MLKEM1024-X448-HQC":                      {"MLKEM1024", "x448", "HQC-256"},
	"MLKEM768-X448-mceliece348864":            {"MLKEM768", "x448", "mceliece348864"},
	"MLKEM1024-X448-mceliece348864":           {"MLKEM1024", "x448", "mceliece348864"},
	"MLKEM1024-X448-CTIDH1024-mceliece348864": {"MLKEM1024", "x448", "ctidh1024", "mceliece348864"},
	"sntrup761-X25519":                        {"x25519", "sntrup761"},
	"sntrup761-X448":                          {"x448", "sntrup761"},
	"X448-CTIDH1024-sntrup761-HQC128":         {"x448", "ctidh1024", "sntrup761", "HQC-128"},
	"X448-CTIDH1024-sntrup761-HQC192":         {"x448", "ctidh1024", "sntrup761", "HQC-192"},
	"X448-CTIDH1024-sntrup761-HQC256":         {"x448", "ctidh1024", "sntrup761", "HQC-256"},
	"FrodoKEM-976-SHAKE-X448":                 {"x448", "FrodoKEM-976-SHAKE"},
	"FrodoKEM-1344-SHAKE-X448":                {"x448", "FrodoKEM-1344-SHAKE"},
	"MLKEM1024-X448-FrodoKEM-1344-SHAKE":      {"MLKEM1024", "x448", "FrodoKEM-1344-SHAKE"},
}

func init() {
	for _, m := range mceliece {
		kemLegs[m.Name()+"-X25519"] = []string{"x25519", m.Name()}
	}
}

var mceliece = []circl.Scheme{
	mceliece348864.Scheme(), mceliece348864f.Scheme(), mceliece460896.Scheme(),
	mceliece460896f.Scheme(), mceliece6688128.Scheme(), mceliece6688128f.Scheme(),
	mceliece6960119.Scheme(), mceliece6960119f.Scheme(), mceliece8192128.Scheme(),
	mceliece8192128f.Scheme(),
}

// circlLegs are the components whose deterministic encapsulation is circl's,
// or go-frodokem's, which implements circl's interface.
// ML-KEM's is FIPS 203 Encaps_internal, which gives a valid ciphertext for
// hpqc's MLKEM schemes although they pre-hash the message.
var circlLegs = map[string]circl.Scheme{
	"Kyber768":            kyber768.Scheme(),
	"FrodoKEM-640-SHAKE":  frodo640shake.Scheme(),
	"FrodoKEM-976-SHAKE":  frodokem.Scheme976SHAKE(),
	"FrodoKEM-1344-SHAKE": frodokem.Scheme1344SHAKE(),
	"MLKEM512":            mlkem512.Scheme(),
	"MLKEM768":            circlmlkem768.Scheme(),
	"MLKEM1024":           mlkem1024.Scheme(),
	"XWING":               circlxwing.Scheme(),
}

func init() {
	for _, m := range mceliece {
		circlLegs[m.Name()] = m
	}
}

// kemLeg is a component KEM: a registered scheme, or Kyber768, which is
// only registered as part of Kyber768-X25519.
func kemLeg(name string) kem.Scheme {
	if name == "Kyber768" {
		return circlkem.FromCircl(kyber768.Scheme())
	}
	s := kemschemes.ByName(name)
	if s == nil {
		panic("no KEM " + name)
	}
	return s
}

// encapsulateLeg encapsulates to a single (non-combined) KEM with
// randomness from r, so that the vectors are deterministic.
func encapsulateLeg(name string, pk []byte, r io.Reader) []byte {
	if s, ok := circlLegs[name]; ok {
		cpk, err := s.UnmarshalBinaryPublicKey(pk)
		must(err)
		seed := make([]byte, s.EncapsulationSeedSize())
		_, err = io.ReadFull(r, seed)
		must(err)
		ct, _, err := s.EncapsulateDeterministically(cpk, seed)
		must(err)
		return ct
	}
	if n := nikeschemes.ByName(name); n != nil {
		eph, _, err := n.GenerateKeyPairFromEntropy(r)
		must(err)
		return eph.Bytes()
	}
	switch name {
	case "sntrup4591761", "sntrup761":
		s := kemschemes.ByName(name).(interface {
			kem.Scheme
			EncapsulateDeterministically(kem.PublicKey, []byte) ([]byte, []byte, error)
		})
		kpk, err := s.UnmarshalBinaryPublicKey(pk)
		must(err)
		seed := make([]byte, 32)
		_, err = io.ReadFull(r, seed)
		must(err)
		ct, _, err := s.EncapsulateDeterministically(kpk, seed)
		must(err)
		return ct
	case "HQC-128":
		ek, err := gohqc.ParseEncapsulationKey128(pk)
		must(err)
		_, ct := ek.EncapsulateWithEntropy(r)
		return ct
	case "HQC-192":
		ek, err := gohqc.ParseEncapsulationKey192(pk)
		must(err)
		_, ct := ek.EncapsulateWithEntropy(r)
		return ct
	case "HQC-256":
		ek, err := gohqc.ParseEncapsulationKey256(pk)
		must(err)
		_, ct := ek.EncapsulateWithEntropy(r)
		return ct
	}
	panic("no deterministic encapsulation for " + name)
}

// encapsulateDeterministically returns a ciphertext for pk and the shared
// secret the registered scheme decapsulates it to with sk. For a combined
// KEM it encapsulates to each component and checks the split PRF of their
// secrets against the scheme's.
func encapsulateDeterministically(s kem.Scheme, pk kem.PublicKey, sk kem.PrivateKey, r io.Reader) (ct, ss []byte) {
	pkb, err := pk.MarshalBinary()
	must(err)
	legs, combined := kemLegs[s.Name()]
	if !combined {
		ct = encapsulateLeg(s.Name(), pkb, r)
		ss, err = s.Decapsulate(sk, ct)
		must(err)
		return ct, ss
	}
	skb, err := sk.MarshalBinary()
	must(err)
	var cts, sss [][]byte
	for _, name := range legs {
		leg := kemLeg(name)
		legPK, err := leg.UnmarshalBinaryPublicKey(pkb[:leg.PublicKeySize()])
		must(err)
		legSK, err := leg.UnmarshalBinaryPrivateKey(skb[:leg.PrivateKeySize()])
		must(err)
		pkb, skb = pkb[leg.PublicKeySize():], skb[leg.PrivateKeySize():]
		legCT, legSS := encapsulateDeterministically(leg, legPK, legSK, r)
		cts = append(cts, legCT)
		sss = append(sss, legSS)
		ct = append(ct, legCT...)
	}
	if len(pkb) != 0 || len(skb) != 0 {
		panic(s.Name() + ": components do not add up to the keys")
	}
	ss, err = s.Decapsulate(sk, ct)
	must(err)
	want, err := combiner.SplitPRF(sss, cts)
	must(err)
	if hex.EncodeToString(ss) != hex.EncodeToString(want) {
		panic(s.Name() + ": components disagree with the combined scheme")
	}
	return ct, ss
}

// largeField is the size above which a key is recorded by its SHA-256.
const largeField = 8192

type kemSchemeVector struct {
	Name             string `json:"name"`
	Scheme           string `json:"scheme"`
	SeedHex          string `json:"seed_hex"`
	PublicKeyHex     string `json:"public_key_hex,omitempty"`
	PublicKeySHA256  string `json:"public_key_sha256_hex,omitempty"`
	PrivateKeyHex    string `json:"private_key_hex,omitempty"`
	PrivateKeySHA256 string `json:"private_key_sha256_hex,omitempty"`
	CiphertextHex    string `json:"ciphertext_hex"`
	SharedSecretHex  string `json:"shared_secret_hex"`
}

func genKEMSchemes() vectorFile {
	var vs []kemSchemeVector
	for _, s := range kemschemes.All() {
		name := s.Name()
		if _, combined := kemLegs[name]; !combined && strings.HasPrefix(name, "mceliece") {
			continue // in mceliece.json
		}
		seed := deterministicBytes("kem_scheme_seed", name, s.SeedSize())
		pk, sk := s.DeriveKeyPair(seed)
		pkb, err := pk.MarshalBinary()
		must(err)
		skb, err := sk.MarshalBinary()
		must(err)
		ct, ss := encapsulateDeterministically(s, pk, sk, deterministicReader("kem_scheme_encapsulation", name))

		ct2, ss2, err := s.Encapsulate(pk)
		must(err)
		ss3, err := s.Decapsulate(sk, ct2)
		must(err)
		if hex.EncodeToString(ss2) != hex.EncodeToString(ss3) {
			panic(name + ": encapsulation round trip failed")
		}

		v := kemSchemeVector{
			Name:            name,
			Scheme:          name,
			SeedHex:         hex.EncodeToString(seed),
			CiphertextHex:   hex.EncodeToString(ct),
			SharedSecretHex: hex.EncodeToString(ss),
		}
		if len(pkb) > largeField {
			v.PublicKeySHA256 = sha256Hex(pkb)
		} else {
			v.PublicKeyHex = hex.EncodeToString(pkb)
		}
		if len(skb) > largeField {
			v.PrivateKeySHA256 = sha256Hex(skb)
		} else {
			v.PrivateKeyHex = hex.EncodeToString(skb)
		}
		vs = append(vs, v)
	}
	return vectorFile{
		FormatVersion: formatVersion,
		Generator:     generatorName,
		Primitive:     "kem_schemes",
		Description: "Key derivation, encodings and decapsulation of every registered KEM but the " +
			"bare Classic McEliece parameter sets, which are in mceliece.json. The keys are " +
			"kem.Scheme.DeriveKeyPair(seed), encoded with MarshalBinary; a key longer than 8192 " +
			"bytes is recorded as the SHA-256 of its encoding. The ciphertext is a genuine " +
			"encapsulation to the public key with randomness from a fixed HKDF stream: for a " +
			"combined KEM the concatenation of one per component, each by the component's own " +
			"deterministic encapsulation (circl's, go-hqc's EncapsulateWithEntropy, an ephemeral " +
			"NIKE key, sntrup's), and for ML-KEM FIPS 203 Encaps_internal. The shared secret is " +
			"the registered scheme's Decapsulate of that ciphertext. Vectors are deterministic.",
		Vectors: vs,
	}
}
