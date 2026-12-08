// SPDX-FileCopyrightText: (c) 2024 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !thinclient

package hybrid

import (
	"github.com/katzenpost/hpqc/nike"
	"github.com/katzenpost/hpqc/nike/ctidh/ctidh1024"
	"github.com/katzenpost/hpqc/nike/ctidh/ctidh2048"
	"github.com/katzenpost/hpqc/nike/ctidh/ctidh511"
	"github.com/katzenpost/hpqc/nike/ctidh/ctidh512"
	"github.com/katzenpost/hpqc/nike/x25519"
	"github.com/katzenpost/hpqc/nike/x448"
	"github.com/katzenpost/hpqc/rand"
)

// The component order given to mustNew is the wire order: keys and shared
// secrets are the concatenation of the components in this order. It is
// part of the persisted format and must not be reordered.

var CTIDH511X25519 nike.Scheme = mustNew("CTIDH511-X25519",
	ctidh511.Scheme(), x25519.Scheme(rand.Reader))

var CTIDH512X25519 nike.Scheme = mustNew("CTIDH512-X25519",
	ctidh512.Scheme(), x25519.Scheme(rand.Reader))

// CTIDH512X448 has X448 first on the wire, then CTIDH512, despite its name.
var CTIDH512X448 nike.Scheme = mustNew("CTIDH512-X448",
	x448.Scheme(rand.Reader), ctidh512.Scheme())

// CTIDH1024X25519 is the legacy hybrid scheme: its name disagrees with
// its wire layout (X25519 first, then CTIDH1024). It is preserved here
// for binary compatibility with deployed code and persisted state. New
// code should use X25519CTIDH1024 (below), which has the same wire
// layout but a name that matches.
var CTIDH1024X25519 nike.Scheme = mustNew("CTIDH1024-X25519",
	x25519.Scheme(rand.Reader), ctidh1024.Scheme())

// X25519CTIDH1024 is binary-compatible with CTIDH1024X25519 but its
// name truthfully reflects the wire layout (X25519 first, then
// CTIDH1024). New consumers should prefer this name.
var X25519CTIDH1024 nike.Scheme = mustNew("X25519-CTIDH1024",
	x25519.Scheme(rand.Reader), ctidh1024.Scheme())

var CTIDH1024X448 nike.Scheme = mustNew("CTIDH1024-X448",
	ctidh1024.Scheme(), x448.Scheme(rand.Reader))

var CTIDH2048X448 nike.Scheme = mustNew("CTIDH2048-X448",
	ctidh2048.Scheme(), x448.Scheme(rand.Reader))
