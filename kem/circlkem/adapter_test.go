// SPDX-FileCopyrightText: © 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

package circlkem_test

import (
	"testing"

	"github.com/katzenpost/circl/kem/frodo/frodo640shake"
	"github.com/stretchr/testify/require"

	"github.com/katzenpost/hpqc/kem/circlkem"
)

// FromCircl keeps circl's name; FromCirclNamed reports the given one, and
// the keys it makes belong to the renamed scheme.
func TestFromCirclNamed(t *testing.T) {
	require.Equal(t, "FrodoKEM-640-SHAKE", circlkem.FromCircl(frodo640shake.Scheme()).Name())

	s := circlkem.FromCirclNamed("FrodoKEM640", frodo640shake.Scheme())
	require.Equal(t, "FrodoKEM640", s.Name())
	pk, sk, err := s.GenerateKeyPair()
	require.NoError(t, err)
	require.Equal(t, "FrodoKEM640", pk.Scheme().Name())
	require.Equal(t, "FrodoKEM640", sk.Scheme().Name())
}
