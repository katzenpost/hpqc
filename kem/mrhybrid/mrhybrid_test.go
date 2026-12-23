// SPDX-FileCopyrightText: © 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

package mrhybrid

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/katzenpost/hpqc/kem"
	"github.com/katzenpost/hpqc/kem/schemes"
)

var testKEMs = []string{"MLKEM768", "MLKEM768-X25519", "X25519"}

func keys(t testing.TB, s *Scheme, n int) ([]kem.PublicKey, []kem.PrivateKey) {
	pks := make([]kem.PublicKey, n)
	sks := make([]kem.PrivateKey, n)
	for i := range n {
		var err error
		pks[i], sks[i], err = s.GenerateKeyPair()
		require.NoError(t, err)
	}
	return pks, sks
}

func forEachKEM(t *testing.T, f func(t *testing.T, s *Scheme)) {
	for _, name := range testKEMs {
		k := schemes.ByName(name)
		require.NotNil(t, k, name)
		t.Run(name, func(t *testing.T) { f(t, NewScheme(k)) })
	}
}

func TestRoundTrip(t *testing.T) {
	forEachKEM(t, func(t *testing.T, s *Scheme) {
		payload := []byte("a payload for several recipients")
		for _, n := range []int{1, 3, 10} {
			pks, sks := keys(t, s, n)
			derived, ct, err := s.Encapsulate(pks, payload)
			require.NoError(t, err)

			require.Len(t, derived, n)
			require.Len(t, ct.KEMCiphertexts, n)
			require.Len(t, ct.DEKCiphertexts, n)
			for i := range n {
				require.Len(t, derived[i], KeySize)
				require.Len(t, ct.KEMCiphertexts[i], s.KEM().CiphertextSize())
				require.Len(t, ct.DEKCiphertexts[i], DEKSize)
			}
			require.Len(t, ct.Envelope, len(payload)+EnvelopeOverhead)

			for i, sk := range sks {
				opens := map[string]func() ([]byte, []byte, error){
					"Decapsulate":      func() ([]byte, []byte, error) { return s.Decapsulate(sk, ct.ForRecipient(i)) },
					"DecapsulateIndex": func() ([]byte, []byte, error) { return s.DecapsulateIndex(sk, ct, i) },
					"TrialDecapsulate": func() ([]byte, []byte, error) { return s.TrialDecapsulate(sk, ct, n) },
				}
				for name, open := range opens {
					k, got, err := open()
					require.NoError(t, err, name)
					require.Equal(t, payload, got, name)
					require.Equal(t, derived[i], k, name)
				}
			}
		}
	})
}

func TestReply(t *testing.T) {
	forEachKEM(t, func(t *testing.T, s *Scheme) {
		pks, sks := keys(t, s, 2)
		derived, ct, err := s.Encapsulate(pks, []byte("hello"))
		require.NoError(t, err)

		k, _, err := s.Decapsulate(sks[1], ct.ForRecipient(1))
		require.NoError(t, err)
		ad := []byte("reply 1")
		reply, err := s.SealReply(k, Recipient, []byte("reply from 1"), ad)
		require.NoError(t, err)
		require.Len(t, reply, len("reply from 1")+ReplyOverhead)
		got, err := s.OpenReply(derived[1], Recipient, reply, ad)
		require.NoError(t, err)
		require.Equal(t, []byte("reply from 1"), got)

		_, err = s.OpenReply(derived[0], Recipient, reply, ad)
		require.ErrorIs(t, err, ErrDecryptFailed)

		back, err := s.SealReply(derived[1], Sender, []byte("and back"), nil)
		require.NoError(t, err)
		got, err = s.OpenReply(k, Sender, back, nil)
		require.NoError(t, err)
		require.Equal(t, []byte("and back"), got)
	})
}

func TestRejects(t *testing.T) {
	forEachKEM(t, func(t *testing.T, s *Scheme) {
		pks, sks := keys(t, s, 3)
		_, ct, err := s.Encapsulate(pks, []byte("payload"))
		require.NoError(t, err)

		_, outsider := keys(t, s, 1)
		_, _, err = s.TrialDecapsulate(outsider[0], ct, 3)
		require.ErrorIs(t, err, ErrDecryptFailed)

		_, _, err = s.Decapsulate(sks[0], ct.ForRecipient(1))
		require.ErrorIs(t, err, ErrDecryptFailed)

		_, _, err = s.DecapsulateIndex(sks[0], ct, 1)
		require.ErrorIs(t, err, ErrDecryptFailed)

		_, _, err = s.Decapsulate(sks[0], ct.ForRecipient(7))
		require.ErrorIs(t, err, ErrMalformedCiphertext)

		for _, i := range []int{-1, 3} {
			_, _, err = s.DecapsulateIndex(sks[0], ct, i)
			require.ErrorIs(t, err, ErrInvalidIndex)
		}

		tamper := func(f func(c *Ciphertext)) *Ciphertext {
			c, err := CiphertextFromBytes(s, ct.Marshal())
			require.NoError(t, err)
			f(c)
			return c.ForRecipient(0)
		}
		for name, c := range map[string]*Ciphertext{
			"envelope":   tamper(func(c *Ciphertext) { c.Envelope[len(c.Envelope)-1] ^= 1 }),
			"commitment": tamper(func(c *Ciphertext) { c.Envelope[0] ^= 1 }),
			"dek":        tamper(func(c *Ciphertext) { c.DEKCiphertexts[0][0] ^= 1 }),
			"dek tag":    tamper(func(c *Ciphertext) { c.DEKCiphertexts[0][DEKSize-1] ^= 1 }),
			"kem":        tamper(func(c *Ciphertext) { c.KEMCiphertexts[0][len(c.KEMCiphertexts[0])-1] ^= 1 }),
		} {
			_, _, err = s.Decapsulate(sks[0], c)
			require.ErrorIs(t, err, ErrDecryptFailed, name)
		}

		_, _, err = s.Encapsulate(nil, []byte("payload"))
		require.ErrorIs(t, err, ErrNoRecipients)
	})
}

func TestCiphertextMarshal(t *testing.T) {
	forEachKEM(t, func(t *testing.T, s *Scheme) {
		pks, sks := keys(t, s, 2)
		_, ct, err := s.Encapsulate(pks, []byte("payload"))
		require.NoError(t, err)

		ct2, err := CiphertextFromBytes(s, ct.Marshal())
		require.NoError(t, err)
		require.Equal(t, ct, ct2)
		_, got, err := s.DecapsulateIndex(sks[1], ct2, 1)
		require.NoError(t, err)
		require.Equal(t, []byte("payload"), got)

		bad := *ct
		bad.DEKCiphertexts = bad.DEKCiphertexts[:1]
		_, err = CiphertextFromBytes(s, bad.Marshal())
		require.ErrorIs(t, err, ErrMalformedCiphertext)

		bad = *ct
		bad.KEMCiphertexts = [][]byte{ct.KEMCiphertexts[0][1:], ct.KEMCiphertexts[1]}
		_, err = CiphertextFromBytes(s, bad.Marshal())
		require.ErrorIs(t, err, ErrMalformedCiphertext)
	})
}

// The README specifies the encoding byte for byte: a three-entry map with
// its text keys in canonical order.
func TestCiphertextEncodingLayout(t *testing.T) {
	c := &Ciphertext{
		KEMCiphertexts: [][]byte{{0x01}},
		DEKCiphertexts: [][]byte{{0x02}},
		Envelope:       []byte{0x03},
	}
	want := []byte{0xa3}
	want = append(want, 0x68)
	want = append(want, "Envelope"...)
	want = append(want, 0x41, 0x03)
	want = append(want, 0x6e)
	want = append(want, "DEKCiphertexts"...)
	want = append(want, 0x81, 0x41, 0x02)
	want = append(want, 0x6e)
	want = append(want, "KEMCiphertexts"...)
	want = append(want, 0x81, 0x41, 0x01)
	require.Equal(t, want, c.Marshal())
}
