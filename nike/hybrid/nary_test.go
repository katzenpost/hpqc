// SPDX-FileCopyrightText: © 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

package hybrid

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/blake2b"

	"github.com/katzenpost/hpqc/nike"
	"github.com/katzenpost/hpqc/nike/ctidh/ctidh512"
	"github.com/katzenpost/hpqc/nike/x25519"
	"github.com/katzenpost/hpqc/nike/x448"
	"github.com/katzenpost/hpqc/rand"
	"github.com/katzenpost/hpqc/util"
)

// Three-leg instances used only by tests; nothing here is registered.
//
// threeLegClassical is cgo-free so the slicing logic is exercised quickly;
// threeLegCTIDH adds the smallest registered CTIDH leg in the middle so a
// cgo component with a different key layout sits between two classical legs.
func threeLegClassical(t *testing.T) *Scheme {
	s, err := New("X25519-X448-X25519",
		x25519.Scheme(rand.Reader), x448.Scheme(rand.Reader), x25519.Scheme(rand.Reader))
	require.NoError(t, err)
	return s
}

func threeLegCTIDH(t *testing.T) *Scheme {
	s, err := New("X25519-CTIDH512-X448",
		x25519.Scheme(rand.Reader), ctidh512.Scheme(), x448.Scheme(rand.Reader))
	require.NoError(t, err)
	return s
}

func xof(label string) blake2b.XOF {
	x, err := blake2b.NewXOF(blake2b.OutputLengthUnknown, nil)
	if err != nil {
		panic(err)
	}
	x.Write([]byte(label))
	return x
}

func TestNewRejectsBadArguments(t *testing.T) {
	x := x25519.Scheme(rand.Reader)

	_, err := New("", x, x448.Scheme(rand.Reader))
	require.ErrorIs(t, err, ErrEmptyName)

	_, err = New("none")
	require.ErrorIs(t, err, ErrTooFewSchemes)

	_, err = New("one", x)
	require.ErrorIs(t, err, ErrTooFewSchemes)

	_, err = New("nil-leg", x, nil)
	require.ErrorIs(t, err, ErrNilScheme)

	_, err = New("nil-leg", nil, x, x)
	require.ErrorIs(t, err, ErrNilScheme)

	s, err := New("ok", x, x448.Scheme(rand.Reader))
	require.NoError(t, err)
	require.Equal(t, "ok", s.Name())
}

func TestAccessors(t *testing.T) {
	legs := []nike.Scheme{x25519.Scheme(rand.Reader), x448.Scheme(rand.Reader), x25519.Scheme(rand.Reader)}
	s, err := New("three", legs...)
	require.NoError(t, err)

	require.Same(t, legs[0], s.First())
	require.Same(t, legs[1], s.Second())
	got := s.Schemes()
	require.Len(t, got, 3)
	for i := range legs {
		require.Same(t, legs[i], got[i])
	}
	// Schemes returns a copy; mutating it must not touch the scheme.
	got[0] = nil
	require.Same(t, legs[0], s.First())

	require.Equal(t, x25519.PublicKeySize+x448.PublicKeySize+x25519.PublicKeySize, s.PublicKeySize())
	require.Equal(t, x25519.PrivateKeySize+x448.PrivateKeySize+x25519.PrivateKeySize, s.PrivateKeySize())
}

// The hybrid key must be exactly the concatenation of the component keys
// drawn from the same entropy stream in order, and the shared secret must
// be the concatenation of the component secrets in the same order.
func testLayoutIsConcatenation(t *testing.T, s *Scheme) {
	legs := s.Schemes()

	alicePub, alicePriv, err := s.GenerateKeyPairFromEntropy(xof("alice"))
	require.NoError(t, err)
	bobPub, bobPriv, err := s.GenerateKeyPairFromEntropy(xof("bob"))
	require.NoError(t, err)

	require.Len(t, alicePub.Bytes(), s.PublicKeySize())
	require.Len(t, alicePriv.Bytes(), s.PrivateKeySize())

	// Rebuild the legs independently from the same stream.
	ar, br := xof("alice"), xof("bob")
	var wantAlicePub, wantAlicePriv, wantSecret []byte
	legPubsA := make([]nike.PublicKey, len(legs))
	legPrivsA := make([]nike.PrivateKey, len(legs))
	for i, leg := range legs {
		ap, as, err := leg.GenerateKeyPairFromEntropy(ar)
		require.NoError(t, err)
		bp, _, err := leg.GenerateKeyPairFromEntropy(br)
		require.NoError(t, err)
		legPubsA[i], legPrivsA[i] = ap, as
		wantAlicePub = append(wantAlicePub, ap.Bytes()...)
		wantAlicePriv = append(wantAlicePriv, as.Bytes()...)
		wantSecret = append(wantSecret, leg.DeriveSecret(as, bp)...)
	}
	require.Equal(t, wantAlicePub, alicePub.Bytes())
	require.Equal(t, wantAlicePriv, alicePriv.Bytes())

	ss := s.DeriveSecret(alicePriv, bobPub)
	require.Equal(t, wantSecret, ss)
	require.Equal(t, ss, s.DeriveSecret(bobPriv, alicePub), "DeriveSecret must be symmetric")
	require.False(t, util.CtIsZero(ss))

	// Assembling from component keys gives the same bytes.
	require.Equal(t, alicePub.Bytes(), s.PublicKeyFromKeys(legPubsA...).Bytes())
	require.Equal(t, alicePriv.Bytes(), s.PrivateKeyFromKeys(legPrivsA...).Bytes())
	require.Equal(t, alicePub.Bytes(), alicePriv.Public().Bytes())
	require.Equal(t, alicePub.Bytes(), s.DerivePublicKey(alicePriv).Bytes())
}

func testFromBytesRoundTrip(t *testing.T, s *Scheme) {
	pub, priv, err := s.GenerateKeyPair()
	require.NoError(t, err)

	pub2, err := s.UnmarshalBinaryPublicKey(pub.Bytes())
	require.NoError(t, err)
	require.Equal(t, pub.Bytes(), pub2.Bytes())

	priv2, err := s.UnmarshalBinaryPrivateKey(priv.Bytes())
	require.NoError(t, err)
	require.Equal(t, priv.Bytes(), priv2.Bytes())
	require.Equal(t, pub.Bytes(), priv2.Public().Bytes())

	pub3 := s.NewEmptyPublicKey()
	require.NoError(t, pub3.UnmarshalBinary(pub.Bytes()))
	require.Equal(t, pub.Bytes(), pub3.Bytes())
	txt, err := pub.MarshalText()
	require.NoError(t, err)
	pub4 := s.NewEmptyPublicKey()
	require.NoError(t, pub4.UnmarshalText(txt))
	require.Equal(t, pub.Bytes(), pub4.Bytes())

	// Off-by-one sizes are rejected without panicking.
	for _, n := range []int{0, 1, s.PublicKeySize() - 1, s.PublicKeySize() + 1} {
		require.ErrorIs(t, s.NewEmptyPublicKey().FromBytes(make([]byte, n)), errPublicKeySize)
	}
	for _, n := range []int{0, 1, s.PrivateKeySize() - 1, s.PrivateKeySize() + 1} {
		require.ErrorIs(t, s.NewEmptyPrivateKey().FromBytes(make([]byte, n)), errPrivateKeySize)
	}
}

// A degenerate component at any position must zero the whole secret. Legs
// are made degenerate by handing the peer an all-zero public key, which
// X25519 and X448 map to an all-zero shared secret. CTIDH legs are skipped
// because an all-zero CTIDH public key is a valid curve.
func testDegenerateLegZeroesSecret(t *testing.T, s *Scheme) {
	legs := s.Schemes()
	_, priv, err := s.GenerateKeyPair()
	require.NoError(t, err)
	peerLegs := make([]nike.PublicKey, len(legs))
	for i, leg := range legs {
		peerLegs[i], _, err = leg.GenerateKeyPair()
		require.NoError(t, err)
	}
	require.False(t, util.CtIsZero(s.DeriveSecret(priv, s.PublicKeyFromKeys(peerLegs...))))

	tested := 0
	for i, leg := range legs {
		if leg.Name() != "x25519" && leg.Name() != "x448" {
			continue
		}
		bad := make([]nike.PublicKey, len(legs))
		copy(bad, peerLegs)
		bad[i] = leg.NewEmptyPublicKey()
		require.NoError(t, bad[i].FromBytes(make([]byte, leg.PublicKeySize())))
		ss := s.DeriveSecret(priv, s.PublicKeyFromKeys(bad...))
		require.Len(t, ss, len(s.DeriveSecret(priv, s.PublicKeyFromKeys(peerLegs...))))
		require.True(t, util.CtIsZero(ss), "degenerate leg %d (%s) must zero the whole secret", i, leg.Name())
		tested++
	}
	require.GreaterOrEqual(t, tested, 2, "expected at least two classical legs to test")
}

func testBlind(t *testing.T, s *Scheme) {
	legs := s.Schemes()
	pub, _, err := s.GenerateKeyPairFromEntropy(xof("member"))
	require.NoError(t, err)
	_, factor, err := s.GenerateKeyPairFromEntropy(xof("factor"))
	require.NoError(t, err)

	blinded := s.Blind(pub, factor)
	require.NotNil(t, blinded)
	require.Len(t, blinded.Bytes(), s.PublicKeySize())
	require.NotEqual(t, pub.Bytes(), blinded.Bytes())

	// Per-leg blinding concatenated in order gives the same bytes.
	mr, fr := xof("member"), xof("factor")
	var want []byte
	for _, leg := range legs {
		p, _, err := leg.GenerateKeyPairFromEntropy(mr)
		require.NoError(t, err)
		_, f, err := leg.GenerateKeyPairFromEntropy(fr)
		require.NoError(t, err)
		b := leg.Blind(p, f)
		require.NotNil(t, b)
		want = append(want, b.Bytes()...)
	}
	require.Equal(t, want, blinded.Bytes())

	// In-place PublicKey.Blind agrees with Scheme.Blind.
	inPlace, err := s.UnmarshalBinaryPublicKey(pub.Bytes())
	require.NoError(t, err)
	require.NoError(t, inPlace.Blind(factor))
	require.Equal(t, blinded.Bytes(), inPlace.Bytes())

	// A blinded key still agrees on the secret with the blinded counterpart.
	_, peerPriv, err := s.GenerateKeyPair()
	require.NoError(t, err)
	ssBlinded := s.DeriveSecret(peerPriv, blinded)
	require.False(t, util.CtIsZero(ssBlinded))
}

func TestThreeLegClassical(t *testing.T) {
	s := threeLegClassical(t)
	t.Run("layout", func(t *testing.T) { testLayoutIsConcatenation(t, s) })
	t.Run("roundtrip", func(t *testing.T) { testFromBytesRoundTrip(t, s) })
	t.Run("degenerate", func(t *testing.T) { testDegenerateLegZeroesSecret(t, s) })
	t.Run("blind", func(t *testing.T) { testBlind(t, s) })
}

func TestThreeLegCTIDH(t *testing.T) {
	s := threeLegCTIDH(t)
	t.Run("layout", func(t *testing.T) { testLayoutIsConcatenation(t, s) })
	t.Run("roundtrip", func(t *testing.T) { testFromBytesRoundTrip(t, s) })
	t.Run("degenerate", func(t *testing.T) { testDegenerateLegZeroesSecret(t, s) })
	t.Run("blind", func(t *testing.T) { testBlind(t, s) })
}

// Keys of a hybrid with a different number of legs are refused rather than
// indexed out of range, and so are component-key counts that do not match.
func TestMismatchedArityIsRefused(t *testing.T) {
	two := testScheme()
	three := threeLegClassical(t)

	pub2, priv2, err := two.GenerateKeyPair()
	require.NoError(t, err)
	pub3, priv3, err := three.GenerateKeyPair()
	require.NoError(t, err)

	require.Nil(t, three.DeriveSecret(priv2, pub3))
	require.Nil(t, three.DeriveSecret(priv3, pub2))
	require.Nil(t, three.Blind(pub2, priv3))
	require.Nil(t, three.Blind(pub3, priv2))
	require.Nil(t, three.DerivePublicKey(priv2))
	require.ErrorIs(t, pub3.Blind(priv2), errBlindingFactor)

	x, _, err := x25519.Scheme(rand.Reader).GenerateKeyPair()
	require.NoError(t, err)
	require.Nil(t, three.PublicKeyFromKeys(x, x))
	require.Nil(t, three.PublicKeyFromKeys(x, x, x, x))
	y, _, err := x448.Scheme(rand.Reader).GenerateKeyPair()
	require.NoError(t, err)
	require.NotNil(t, two.PublicKeyFromKeys(x, y))

	// Two-leg keys are byte-compatible with their own scheme as before.
	require.True(t, bytes.Equal(pub2.Bytes(), two.DerivePublicKey(priv2).Bytes()))
}
