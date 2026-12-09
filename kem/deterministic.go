// SPDX-FileCopyrightText: © 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

package kem

import (
	"errors"
	"fmt"
)

// EncapsulationSeedSizer reports the seed length a scheme's deterministic
// encapsulation takes. Every DeterministicEncapsulator implements it; it is
// named separately so a consumer can probe for the size alone.
type EncapsulationSeedSizer interface {
	// EncapsulationSeedSize is the length in bytes of the seed
	// EncapsulateDeterministically takes. It is 0 if, and only if, the
	// scheme cannot encapsulate deterministically after all: 0 is the
	// unsupported sentinel everywhere, never a valid seed size.
	EncapsulationSeedSize() int
}

// DeterministicEncapsulator is implemented by schemes whose encapsulation can
// be driven from a caller-supplied seed instead of the system RNG. It is an
// optional extension of Scheme: check for it with a type assertion, or use
// the EncapsulateDeterministically function below.
//
// Implementing the interface is not by itself a promise of support. A KEM
// combiner (kem/combiner) implements it for every combination, but its
// EncapsulationSeedSize returns 0 when any leg lacks deterministic
// encapsulation, and its EncapsulateDeterministically then fails with
// ErrNoDeterministicEncapsulation naming that leg. Callers should test
// for a seed size of 0, or use the EncapsulationSeedSize function, which
// turns it into that error.
//
// For a given public key and seed the output is fixed, which is what test
// vectors and reproducible protocol transcripts need. Everything else about
// the output is identical to Encapsulate: the ciphertext decapsulates to the
// same shared key.
//
// Security: the seed replaces the encapsulation's randomness. It must be
// drawn uniformly at random, kept secret, and never reused. A reused seed
// under the same public key repeats the ciphertext and shared key, and a
// predictable or reused seed lets anyone who knows it recompute the shared
// key, which breaks the KEM's IND-CCA security. Use Encapsulate unless the
// output has to be reproducible.
type DeterministicEncapsulator interface {
	EncapsulationSeedSizer

	// EncapsulateDeterministically generates a shared key ss for the
	// public key from the given seed and encapsulates it into a ciphertext
	// ct. It returns ErrSeedSize (possibly wrapped) if len(seed) is not
	// EncapsulationSeedSize, and ErrNoDeterministicEncapsulation (wrapped)
	// if EncapsulationSeedSize is 0.
	EncapsulateDeterministically(pk PublicKey, seed []byte) (ct, ss []byte, err error)
}

// ErrNoDeterministicEncapsulation is returned (wrapped, naming the scheme)
// when a scheme does not implement DeterministicEncapsulator, or implements
// it but reports the unsupported seed size 0.
var ErrNoDeterministicEncapsulation = errors.New("scheme does not support deterministic encapsulation")

// EncapsulationSeedSize returns the seed size of s's deterministic
// encapsulation. If s does not support it, either because s does not
// implement DeterministicEncapsulator or because it reports the
// unsupported sentinel 0 (a combiner with a leg that lacks deterministic
// encapsulation), it returns 0 and an error wrapping
// ErrNoDeterministicEncapsulation. A nil error therefore always comes with
// a positive size.
func EncapsulationSeedSize(s Scheme) (int, error) {
	d, ok := s.(DeterministicEncapsulator)
	if !ok || d.EncapsulationSeedSize() == 0 {
		return 0, fmt.Errorf("%s: %w", s.Name(), ErrNoDeterministicEncapsulation)
	}
	return d.EncapsulationSeedSize(), nil
}

// EncapsulateDeterministically runs s's deterministic encapsulation, or
// returns an error wrapping ErrNoDeterministicEncapsulation if s does not
// support it: if s does not implement DeterministicEncapsulator, or, for a
// combiner whose seed size is 0, from the combiner itself, naming the leg
// that lacks it. The seed must be uniformly random and never reused; see
// DeterministicEncapsulator.
func EncapsulateDeterministically(s Scheme, pk PublicKey, seed []byte) (ct, ss []byte, err error) {
	d, ok := s.(DeterministicEncapsulator)
	if !ok {
		return nil, nil, fmt.Errorf("%s: %w", s.Name(), ErrNoDeterministicEncapsulation)
	}
	return d.EncapsulateDeterministically(pk, seed)
}
