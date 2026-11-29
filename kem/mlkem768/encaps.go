// SPDX-FileCopyrightText: © 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

package mlkem768

import (
	"crypto/rand"
	"crypto/sha3"

	"filippo.io/mlkem768"
)

// encapsulate restores round-3 Kyber's m ← H(m) pre-hash, which FIPS 203
// dropped: the sampled message is hashed with SHA3-256 before it derives the
// coins or becomes the encrypted plaintext, hedging against a weak or
// structured RNG. Key generation, decapsulation and every wire format are
// FIPS 203; for a given m the encapsulation output differs.
//
// This matches Cryptlib's formally verified encaps768Hedged
// (Cryptlib/Primitives/KEM/MLKEMHedged/MLKEMHedged768.lean).
func encapsulate(ek []byte) (ct, ss []byte, err error) {
	var m [32]byte
	if _, err := rand.Read(m[:]); err != nil {
		return nil, nil, err
	}
	return encapsulateDerand(ek, m[:])
}

func encapsulateDerand(ek, m []byte) (ct, ss []byte, err error) {
	mh := sha3.Sum256(m)
	return encapsInternal(ek, mh[:])
}

// encapsInternal is FIPS 203 ML-KEM.Encaps_internal (Algorithm 17).
func encapsInternal(ek, m []byte) (ct, ss []byte, err error) {
	return mlkem768.EncapsulateDerand(ek, m)
}
