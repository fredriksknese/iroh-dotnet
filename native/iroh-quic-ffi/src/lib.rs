//! The parts of an iroh endpoint that cannot be written in C#.
//!
//! `System.Net.Quic` has no way to express RFC 7250 raw public keys, and on Windows it runs on
//! Schannel, which will not touch an Ed25519 certificate. It also cannot speak the QUIC extensions
//! iroh negotiates. So the transport lives here, on n0's QUIC implementation and rustls, and the
//! managed side will drive it through a C ABI.

pub mod name;
pub mod tls;
