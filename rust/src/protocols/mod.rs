//! Protocols built on the [`nike`](crate::nike) schemes, and with the `kdr`
//! feature the KEM double ratchet.

#[cfg(feature = "kdr")]
pub mod kdr;
pub mod mkem;
pub mod sealedbox;
