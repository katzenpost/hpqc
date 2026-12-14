// SPDX-FileCopyrightText: © 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

package hybrid

import (
	"errors"
	"io"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/katzenpost/hpqc/nike"
	"github.com/katzenpost/hpqc/nike/x25519"
	"github.com/katzenpost/hpqc/nike/x448"
	"github.com/katzenpost/hpqc/rand"
	"github.com/katzenpost/hpqc/util"
)

var errTestBlind = errors.New("test: component blind failed")

// failingBlindScheme is a NIKE leg whose blinding always fails. Its public
// keys are failPub so that the in-place PublicKey.Blind fails too.
type failingBlindScheme struct{ nike.Scheme }

type failPub struct{ nike.PublicKey }

func (failPub) Blind(nike.PrivateKey) error { return errTestBlind }

func (f failingBlindScheme) wrap(p nike.PublicKey) nike.PublicKey {
	if p == nil {
		return nil
	}
	return &failPub{p}
}

func (f failingBlindScheme) Blind(nike.PublicKey, nike.PrivateKey) nike.PublicKey { return nil }

func (f failingBlindScheme) NewEmptyPublicKey() nike.PublicKey {
	return f.wrap(f.Scheme.NewEmptyPublicKey())
}

func (f failingBlindScheme) GenerateKeyPair() (nike.PublicKey, nike.PrivateKey, error) {
	pub, priv, err := f.Scheme.GenerateKeyPair()
	return f.wrap(pub), priv, err
}

func (f failingBlindScheme) GenerateKeyPairFromEntropy(r io.Reader) (nike.PublicKey, nike.PrivateKey, error) {
	pub, priv, err := f.Scheme.GenerateKeyPairFromEntropy(r)
	return f.wrap(pub), priv, err
}

// spyBlindScheme records the last key its Blind returned so a test can
// check that the hybrid wiped it after a later leg failed.
type spyBlindScheme struct {
	nike.Scheme
	last nike.PublicKey
}

func (s *spyBlindScheme) Blind(pub nike.PublicKey, bf nike.PrivateKey) nike.PublicKey {
	s.last = s.Scheme.Blind(pub, bf)
	return s.last
}

// When a later component's in-place Blind fails, the whole hybrid public
// key is reset, including the legs that were already blinded.
func TestPublicKeyBlindFailureResetsWholeKey(t *testing.T) {
	s, err := New("X25519-failing", x25519.Scheme(rand.Reader),
		failingBlindScheme{x448.Scheme(rand.Reader)})
	require.NoError(t, err)
	pub, _, err := s.GenerateKeyPair()
	require.NoError(t, err)
	_, factor, err := s.GenerateKeyPair()
	require.NoError(t, err)
	require.False(t, util.CtIsZero(pub.Bytes()))

	require.ErrorIs(t, pub.Blind(factor), errTestBlind)
	require.True(t, util.CtIsZero(pub.Bytes()), "a failed blind must reset every leg")
}

// When a later component's Scheme.Blind fails, Scheme.Blind returns nil,
// leaves the input key untouched, and wipes the legs already blinded.
func TestSchemeBlindFailureReturnsNil(t *testing.T) {
	spy := &spyBlindScheme{Scheme: x25519.Scheme(rand.Reader)}
	s, err := New("spy-failing", spy, failingBlindScheme{x448.Scheme(rand.Reader)})
	require.NoError(t, err)
	pub, _, err := s.GenerateKeyPair()
	require.NoError(t, err)
	_, factor, err := s.GenerateKeyPair()
	require.NoError(t, err)
	before := pub.Bytes()

	require.Nil(t, s.Blind(pub, factor))
	require.Equal(t, before, pub.Bytes())
	require.NotNil(t, spy.last, "the first leg must have been blinded")
	require.True(t, util.CtIsZero(spy.last.Bytes()), "the partially blinded first leg must be wiped")
}
