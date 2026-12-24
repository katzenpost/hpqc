//go:build !thinclient

package schemes

import (
	"strings"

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
	frodokem "github.com/katzenpost/go-frodokem"

	"github.com/katzenpost/hpqc/kem"
	"github.com/katzenpost/hpqc/kem/adapter"
	"github.com/katzenpost/hpqc/kem/circlkem"
	"github.com/katzenpost/hpqc/kem/combiner"
	"github.com/katzenpost/hpqc/kem/hqc"
	"github.com/katzenpost/hpqc/kem/mlkem"
	"github.com/katzenpost/hpqc/kem/mlkem768"
	"github.com/katzenpost/hpqc/kem/sntrup"
	"github.com/katzenpost/hpqc/kem/sntrup761"
	"github.com/katzenpost/hpqc/kem/xwing"
	"github.com/katzenpost/hpqc/nike/ctidh/ctidh1024"
	"github.com/katzenpost/hpqc/nike/ctidh/ctidh2048"
	"github.com/katzenpost/hpqc/nike/ctidh/ctidh511"
	"github.com/katzenpost/hpqc/nike/ctidh/ctidh512"
	"github.com/katzenpost/hpqc/nike/x25519"
	"github.com/katzenpost/hpqc/nike/x448"
	"github.com/katzenpost/hpqc/rand"
)

// mustCombine wraps combiner.New for the registry's package-level
// slice initialisation. A nil sub-scheme is a programmer error here,
// so we turn the error into a panic at start-up.
func mustCombine(name string, schemes []kem.Scheme) kem.Scheme {
	s, err := combiner.New(name, schemes)
	if err != nil {
		panic(err)
	}
	return s
}

// potentialSchemes are the C-backed schemes, appended after the pure-Go ones
// so that All keeps a stable order. An entry is nil where its scheme is not
// built, as SPHINCS+ is not on Windows, and is skipped.
var potentialSchemes = [...]kem.Scheme{

	// PQ KEMs

	adapter.FromNIKE(ctidh511.Scheme()),
	adapter.FromNIKE(ctidh512.Scheme()),
	adapter.FromNIKE(ctidh1024.Scheme()),
	adapter.FromNIKE(ctidh2048.Scheme()),

	// hybrid KEMs

	mustCombine(
		"CTIDH512-X25519",
		[]kem.Scheme{
			adapter.FromNIKE(ctidh512.Scheme()),
			adapter.FromNIKE(x25519.Scheme(rand.Reader)),
		},
	),
	mustCombine(
		"CTIDH1024-X448",
		[]kem.Scheme{
			adapter.FromNIKE(ctidh1024.Scheme()),
			adapter.FromNIKE(x448.Scheme(rand.Reader)),
		},
	),
	// Four legs on four unrelated assumptions: module-LWE, curve discrete
	// log, CSIDH isogenies and binary Goppa code decoding.
	mustCombine(
		"MLKEM1024-X448-CTIDH1024-mceliece348864",
		[]kem.Scheme{
			mlkem.Scheme1024(),
			adapter.FromNIKE(x448.Scheme(rand.Reader)),
			adapter.FromNIKE(ctidh1024.Scheme()),
			circlkem.FromCircl(mceliece348864.Scheme()),
		},
	),
	// Four legs on four unrelated assumptions, none of them module-LWE:
	// curve discrete log, CSIDH isogenies, NTRU Prime lattices and
	// quasi-cyclic code decoding, one per HQC level (named in full).
	mustCombine(
		"X448-CTIDH1024-sntrup761-HQC128",
		[]kem.Scheme{
			adapter.FromNIKE(x448.Scheme(rand.Reader)),
			adapter.FromNIKE(ctidh1024.Scheme()),
			sntrup761.Scheme(),
			hqc.Scheme128(),
		},
	),
	mustCombine(
		"X448-CTIDH1024-sntrup761-HQC192",
		[]kem.Scheme{
			adapter.FromNIKE(x448.Scheme(rand.Reader)),
			adapter.FromNIKE(ctidh1024.Scheme()),
			sntrup761.Scheme(),
			hqc.Scheme192(),
		},
	),
	mustCombine(
		"X448-CTIDH1024-sntrup761-HQC256",
		[]kem.Scheme{
			adapter.FromNIKE(x448.Scheme(rand.Reader)),
			adapter.FromNIKE(ctidh1024.Scheme()),
			sntrup761.Scheme(),
			hqc.Scheme256(),
		},
	),
}

var allSchemes = []kem.Scheme{

	// classical KEM schemes (converted from NIKE via hashed elgamal construction)

	// Classical DiffieHellman imeplementation has a bug with this ticket:
	// https://github.com/katzenpost/hpqc/issues/39
	//adapter.FromNIKE(diffiehellman.Scheme()),

	adapter.FromNIKE(x25519.Scheme(rand.Reader)),
	adapter.FromNIKE(x448.Scheme(rand.Reader)),

	// post quantum KEM schemes

	mlkem.Scheme512(),
	mlkem768.Scheme(),
	mlkem.Scheme1024(),
	sntrup761.Scheme(),
	// Deprecated: round-1 sntrup4591761, kept for existing deployments;
	// use sntrup761.
	sntrup.Scheme(),
	hqc.Scheme128(),
	hqc.Scheme192(),
	hqc.Scheme256(),
	circlkem.FromCircl(frodo640shake.Scheme()),
	circlkem.FromCircl(mceliece348864.Scheme()),
	circlkem.FromCircl(mceliece348864f.Scheme()),
	circlkem.FromCircl(mceliece460896.Scheme()),
	circlkem.FromCircl(mceliece460896f.Scheme()),
	circlkem.FromCircl(mceliece6688128.Scheme()),
	circlkem.FromCircl(mceliece6688128f.Scheme()),
	circlkem.FromCircl(mceliece6960119.Scheme()),
	circlkem.FromCircl(mceliece6960119f.Scheme()),
	circlkem.FromCircl(mceliece8192128.Scheme()),
	circlkem.FromCircl(mceliece8192128f.Scheme()),

	// hybrid KEM schemes

	xwing.Scheme(),

	// We'd like to remove Kyber now that we have mlkem768.
	mustCombine(
		"Kyber768-X25519",
		[]kem.Scheme{
			adapter.FromNIKE(x25519.Scheme(rand.Reader)),
			circlkem.FromCircl(kyber768.Scheme()),
		},
	),

	// If Xwing is not the PQ Hybrid KEM you are looking for then we recommend
	// using our secure generic KEM combiner:
	mustCombine(
		"MLKEM512-X25519",
		[]kem.Scheme{
			adapter.FromNIKE(x25519.Scheme(rand.Reader)),
			mlkem.Scheme512(),
		},
	),
	mustCombine(
		"MLKEM768-X25519",
		[]kem.Scheme{
			adapter.FromNIKE(x25519.Scheme(rand.Reader)),
			mlkem768.Scheme(),
		},
	),
	mustCombine(
		"MLKEM1024-X25519",
		[]kem.Scheme{
			adapter.FromNIKE(x25519.Scheme(rand.Reader)),
			mlkem.Scheme1024(),
		},
	),
	mustCombine(
		"MLKEM1024-X448",
		[]kem.Scheme{
			adapter.FromNIKE(x448.Scheme(rand.Reader)),
			mlkem.Scheme1024(),
		},
	),

	// HQC hybrids
	mustCombine(
		"HQC-128-X25519",
		[]kem.Scheme{
			adapter.FromNIKE(x25519.Scheme(rand.Reader)),
			hqc.Scheme128(),
		},
	),

	// X448 variants of the three-leg hybrids. The HQC leg matches the ML-KEM
	// security category: HQC-192 with ML-KEM-768, HQC-256 with ML-KEM-1024.
	// The McEliece leg is the smallest parameter set, mceliece348864.
	mustCombine(
		"MLKEM768-X448-HQC",
		[]kem.Scheme{
			mlkem768.Scheme(),
			adapter.FromNIKE(x448.Scheme(rand.Reader)),
			hqc.Scheme192(),
		},
	),
	mustCombine(
		"MLKEM1024-X448-HQC",
		[]kem.Scheme{
			mlkem.Scheme1024(),
			adapter.FromNIKE(x448.Scheme(rand.Reader)),
			hqc.Scheme256(),
		},
	),
	mustCombine(
		"MLKEM768-X448-mceliece348864",
		[]kem.Scheme{
			mlkem768.Scheme(),
			adapter.FromNIKE(x448.Scheme(rand.Reader)),
			circlkem.FromCircl(mceliece348864.Scheme()),
		},
	),
	mustCombine(
		"MLKEM1024-X448-mceliece348864",
		[]kem.Scheme{
			mlkem.Scheme1024(),
			adapter.FromNIKE(x448.Scheme(rand.Reader)),
			circlkem.FromCircl(mceliece348864.Scheme()),
		},
	),
	mustCombine(
		"HQC-192-X25519",
		[]kem.Scheme{
			adapter.FromNIKE(x25519.Scheme(rand.Reader)),
			hqc.Scheme192(),
		},
	),
	mustCombine(
		"HQC-256-X25519",
		[]kem.Scheme{
			adapter.FromNIKE(x25519.Scheme(rand.Reader)),
			hqc.Scheme256(),
		},
	),
	mustCombine(
		"HQC-256-X448",
		[]kem.Scheme{
			adapter.FromNIKE(x448.Scheme(rand.Reader)),
			hqc.Scheme256(),
		},
	),

	// Three legs: module-LWE, curve discrete log and quasi-cyclic syndrome
	// decoding, so the hybrid holds if any one of those problems is hard.
	// The HQC leg is spec v5.1 (go-hqc); its wire format may change again with FIPS 207.
	mustCombine(
		"MLKEM768-X25519-HQC",
		[]kem.Scheme{
			mlkem768.Scheme(),
			adapter.FromNIKE(x25519.Scheme(rand.Reader)),
			hqc.Scheme128(),
		},
	),

	mustCombine(
		"FrodoKEM-640-SHAKE-X448",
		[]kem.Scheme{
			adapter.FromNIKE(x448.Scheme(rand.Reader)),
			circlkem.FromCircl(frodo640shake.Scheme()),
		},
	),
	// sntrup761 hybrids. These go through kem/combiner and are not
	// OpenSSH's sntrup761x25519-sha512, which hashes the two secrets
	// with SHA-512; they are not wire compatible with it.
	mustCombine(
		"sntrup761-X25519",
		[]kem.Scheme{
			adapter.FromNIKE(x25519.Scheme(rand.Reader)),
			sntrup761.Scheme(),
		},
	),
	mustCombine(
		"sntrup761-X448",
		[]kem.Scheme{
			adapter.FromNIKE(x448.Scheme(rand.Reader)),
			sntrup761.Scheme(),
		},
	),
	// Deprecated: round-1 sntrup4591761; use sntrup761-X448.
	mustCombine(
		"sntrup4591761-X448",
		[]kem.Scheme{
			adapter.FromNIKE(x448.Scheme(rand.Reader)),
			sntrup.Scheme(),
		},
	),

	// all the Classic McEliece's from our fork of circl
	mustCombine(
		"mceliece348864-X25519",
		[]kem.Scheme{
			adapter.FromNIKE(x25519.Scheme(rand.Reader)),
			circlkem.FromCircl(mceliece348864.Scheme()),
		},
	),
	mustCombine(
		"mceliece348864f-X25519",
		[]kem.Scheme{
			adapter.FromNIKE(x25519.Scheme(rand.Reader)),
			circlkem.FromCircl(mceliece348864f.Scheme()),
		},
	),
	mustCombine(
		"mceliece460896-X25519",
		[]kem.Scheme{
			adapter.FromNIKE(x25519.Scheme(rand.Reader)),
			circlkem.FromCircl(mceliece460896.Scheme()),
		},
	),
	mustCombine(
		"mceliece460896f-X25519",
		[]kem.Scheme{
			adapter.FromNIKE(x25519.Scheme(rand.Reader)),
			circlkem.FromCircl(mceliece460896f.Scheme()),
		},
	),
	mustCombine(
		"mceliece6688128-X25519",
		[]kem.Scheme{
			adapter.FromNIKE(x25519.Scheme(rand.Reader)),
			circlkem.FromCircl(mceliece6688128.Scheme()),
		},
	),
	mustCombine(
		"mceliece6688128f-X25519",
		[]kem.Scheme{
			adapter.FromNIKE(x25519.Scheme(rand.Reader)),
			circlkem.FromCircl(mceliece6688128f.Scheme()),
		},
	),
	mustCombine(
		"mceliece6960119-X25519",
		[]kem.Scheme{
			adapter.FromNIKE(x25519.Scheme(rand.Reader)),
			circlkem.FromCircl(mceliece6960119.Scheme()),
		},
	),
	mustCombine(
		"mceliece6960119f-X25519",
		[]kem.Scheme{
			adapter.FromNIKE(x25519.Scheme(rand.Reader)),
			circlkem.FromCircl(mceliece6960119f.Scheme()),
		},
	),
	mustCombine(
		"mceliece8192128-X25519",
		[]kem.Scheme{
			adapter.FromNIKE(x25519.Scheme(rand.Reader)),
			circlkem.FromCircl(mceliece8192128.Scheme()),
		},
	),
	mustCombine(
		"mceliece8192128f-X25519",
		[]kem.Scheme{
			adapter.FromNIKE(x25519.Scheme(rand.Reader)),
			circlkem.FromCircl(mceliece8192128f.Scheme()),
		},
	),
	mustCombine(
		"MLKEM768-mceliece348864-X25519",
		[]kem.Scheme{
			adapter.FromNIKE(x25519.Scheme(rand.Reader)),
			mlkem768.Scheme(),
			circlkem.FromCircl(mceliece348864.Scheme()),
		},
	),
}

// laterSchemes are appended after potentialSchemes, so that the schemes registered
// before them keep their positions in All.
var laterSchemes = []kem.Scheme{

	// FrodoKEM-976-SHAKE and FrodoKEM-1344-SHAKE, round 3 (eFrodoKEM), as
	// FrodoKEM-640-SHAKE above; from go-frodokem, as circl has only the
	// 640 parameter set.
	circlkem.FromCircl(frodokem.Scheme976SHAKE()),
	circlkem.FromCircl(frodokem.Scheme1344SHAKE()),
	mustCombine(
		"FrodoKEM-976-SHAKE-X448",
		[]kem.Scheme{
			adapter.FromNIKE(x448.Scheme(rand.Reader)),
			circlkem.FromCircl(frodokem.Scheme976SHAKE()),
		},
	),
	mustCombine(
		"FrodoKEM-1344-SHAKE-X448",
		[]kem.Scheme{
			adapter.FromNIKE(x448.Scheme(rand.Reader)),
			circlkem.FromCircl(frodokem.Scheme1344SHAKE()),
		},
	),
	// Three legs at category 5: module-LWE, curve discrete log and plain
	// (unstructured) LWE, named like MLKEM1024-X448-HQC.
	mustCombine(
		"MLKEM1024-X448-FrodoKEM-1344-SHAKE",
		[]kem.Scheme{
			mlkem.Scheme1024(),
			adapter.FromNIKE(x448.Scheme(rand.Reader)),
			circlkem.FromCircl(frodokem.Scheme1344SHAKE()),
		},
	),
}

var allSchemeNames map[string]kem.Scheme

func init() {
	allSchemeNames = make(map[string]kem.Scheme)
	for _, scheme := range potentialSchemes {
		if scheme != nil {
			allSchemes = append(allSchemes, scheme)
		}
	}
	for _, scheme := range laterSchemes {
		if scheme != nil {
			allSchemes = append(allSchemes, scheme)
		}
	}
	for _, scheme := range allSchemes {
		allSchemeNames[strings.ToLower(scheme.Name())] = scheme
	}
}

// ByName returns the NIKE scheme by string name.
func ByName(name string) kem.Scheme {
	ret := allSchemeNames[strings.ToLower(name)]
	return ret
}

// All returns all NIKE schemes supported.
func All() []kem.Scheme {
	a := allSchemes
	return a[:]
}
