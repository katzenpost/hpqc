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
	// EncapsulateDeterministically takes.
	EncapsulationSeedSize() int
}

// DeterministicEncapsulator is implemented by schemes whose encapsulation can
// be driven from a caller-supplied seed instead of the system RNG. It is an
// optional extension of Scheme: check for it with a type assertion, or use
// the EncapsulateDeterministically function below.
//
// For a given public key and seed the output is fixed, which is what test
// vectors and reproducible protocol transcripts need. Everything else about
// the output is identical to Encapsulate: the ciphertext decapsulates to the
// same shared key. A seed must be uniformly random and never reused if the
// result is to be as secure as Encapsulate.
type DeterministicEncapsulator interface {
	EncapsulationSeedSizer

	// EncapsulateDeterministically generates a shared key ss for the
	// public key from the given seed and encapsulates it into a ciphertext
	// ct. It returns ErrSeedSize (possibly wrapped) if len(seed) is not
	// EncapsulationSeedSize.
	EncapsulateDeterministically(pk PublicKey, seed []byte) (ct, ss []byte, err error)
}

// ErrNoDeterministicEncapsulation is returned (wrapped, naming the scheme)
// when a scheme does not implement DeterministicEncapsulator.
var ErrNoDeterministicEncapsulation = errors.New("scheme does not support deterministic encapsulation")

// EncapsulationSeedSize returns the seed size of s's deterministic
// encapsulation, or an error wrapping ErrNoDeterministicEncapsulation if s
// does not support it.
func EncapsulationSeedSize(s Scheme) (int, error) {
	d, ok := s.(DeterministicEncapsulator)
	if !ok {
		return 0, fmt.Errorf("%s: %w", s.Name(), ErrNoDeterministicEncapsulation)
	}
	return d.EncapsulationSeedSize(), nil
}

// EncapsulateDeterministically runs s's deterministic encapsulation, or
// returns an error wrapping ErrNoDeterministicEncapsulation if s does not
// support it.
func EncapsulateDeterministically(s Scheme, pk PublicKey, seed []byte) (ct, ss []byte, err error) {
	d, ok := s.(DeterministicEncapsulator)
	if !ok {
		return nil, nil, fmt.Errorf("%s: %w", s.Name(), ErrNoDeterministicEncapsulation)
	}
	return d.EncapsulateDeterministically(pk, seed)
}
