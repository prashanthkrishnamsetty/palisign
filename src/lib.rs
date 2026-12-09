//! Palisign: the decision layer for AI agent traffic.
//!
//! Request flow: [`httpsig`] parses RFC 9421 signatures, [`verifier`]
//! resolves keys through the [`registry`] or the agent's own key
//! [`directory`] and checks replay, [`classify`] decides bot / human /
//! unknown (with [`privacypass`] for attested humans), [`policy`] picks a
//! trust tier and runs the checks, and [`evidence`] records the verdict.

pub mod auth;
pub mod classify;
pub mod config;
pub mod demo;
pub mod directory;
pub mod evidence;
pub mod httpsig;
pub mod jwk;
pub mod net;
pub mod policy;
pub mod privacypass;
pub mod rdns;
pub mod registry;
pub mod server;
pub mod state;
pub mod verifier;
