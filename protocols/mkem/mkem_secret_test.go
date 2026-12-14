// SPDX-License-Identifier: AGPL-3.0-only

package mkem

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/katzenpost/hpqc/nike"
	"github.com/katzenpost/hpqc/nike/x25519"
	"github.com/katzenpost/hpqc/rand"
)

func TestWithSecretRoundTripAndWireCompat(t *testing.T) {
	s := NewScheme(x25519.Scheme(rand.Reader))
	pub1, priv1, err := s.GenerateKeyPair()
	require.NoError(t, err)
	pub2, priv2, err := s.GenerateKeyPair()
	require.NoError(t, err)

	payload := []byte("replica request payload")
	ephPriv, ct, secrets, err := s.EncapsulateWithSecrets([]nike.PublicKey{pub1, pub2}, payload)
	require.NoError(t, err)
	defer ephPriv.Reset()
	require.Len(t, secrets, 2)
	defer func() {
		for i := range secrets {
			secrets[i].Reset()
		}
	}()

	// Recipient 2 decapsulates and gets the same per-recipient secret.
	pt, recSecret, err := s.DecapsulateWithSecret(priv2, ct)
	require.NoError(t, err)
	defer recSecret.Reset()
	require.Equal(t, payload, pt)
	require.Equal(t, secrets[1], recSecret)

	// Reply sealed with cached secret opens via both DecryptEnvelopeWithSecret and DecryptEnvelope.
	replyPlain := []byte("replica reply via cached secret")
	replyCT, err := s.EnvelopeReplyWithSecret(ct.EphemeralPublicKey, &recSecret, replyPlain)
	require.NoError(t, err)

	openedFast, err := s.DecryptEnvelopeWithSecret(&secrets[1], replyCT.Envelope)
	require.NoError(t, err)
	require.Equal(t, replyPlain, openedFast)

	openedClassic, err := s.DecryptEnvelope(ephPriv, pub2, replyCT.Envelope)
	require.NoError(t, err)
	require.Equal(t, replyPlain, openedClassic)

	// Reply sealed via classic EnvelopeReply also opens via DecryptEnvelopeWithSecret.
	replyPlain2 := []byte("classic reply opened with cached secret")
	classicCT, err := s.EnvelopeReply(priv1, ct.EphemeralPublicKey, replyPlain2)
	require.NoError(t, err)

	openedFromClassic, err := s.DecryptEnvelopeWithSecret(&secrets[0], classicCT.Envelope)
	require.NoError(t, err)
	require.Equal(t, replyPlain2, openedFromClassic)
}

func TestWithSecretRejectsNilAndZero(t *testing.T) {
	s := NewScheme(x25519.Scheme(rand.Reader))
	pub, _, err := s.GenerateKeyPair()
	require.NoError(t, err)

	var zero RecipientSecret

	_, err = s.EnvelopeReplyWithSecret(pub, nil, []byte("x"))
	require.ErrorIs(t, err, ErrDegenerateSharedSecret)
	_, err = s.EnvelopeReplyWithSecret(pub, &zero, []byte("x"))
	require.ErrorIs(t, err, ErrDegenerateSharedSecret)

	_, err = s.DecryptEnvelopeWithSecret(nil, make([]byte, DEKSize))
	require.ErrorIs(t, err, ErrDegenerateSharedSecret)
	_, err = s.DecryptEnvelopeWithSecret(&zero, make([]byte, DEKSize))
	require.ErrorIs(t, err, ErrDegenerateSharedSecret)
}

func TestDecapsulateWithSecretZeroesOnFailure(t *testing.T) {
	s := NewScheme(x25519.Scheme(rand.Reader))
	pub1, _, err := s.GenerateKeyPair()
	require.NoError(t, err)
	_, wrongPriv, err := s.GenerateKeyPair()
	require.NoError(t, err)

	ephPriv, ct, err := s.Encapsulate([]nike.PublicKey{pub1}, []byte("secret"))
	require.NoError(t, err)
	defer ephPriv.Reset()

	pt, recSecret, err := s.DecapsulateWithSecret(wrongPriv, ct)
	require.Error(t, err)
	require.Nil(t, pt)
	require.Equal(t, RecipientSecret{}, recSecret)
}

func TestRecipientSecretReset(t *testing.T) {
	var r RecipientSecret
	for i := range r {
		r[i] = 0xAA
	}
	r.Reset()
	require.Equal(t, RecipientSecret{}, r)

	var nilSecret *RecipientSecret
	require.NotPanics(t, func() { nilSecret.Reset() })
}
