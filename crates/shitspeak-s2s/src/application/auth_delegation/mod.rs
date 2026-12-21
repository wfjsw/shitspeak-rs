//! Opt-in sequential delegation of client authentication to same-tagged peers.
//!
//! The auth layer decides whether to use this service; only a network failure
//! or local attempt timeout is forwarded here. The S2S layer independently
//! decides whether this node accepts delegated requests. Accepted requests try
//! matching peers one at a time and wait for each attempt to finish before
//! selecting the next. A peer authenticates with its own local authenticator
//! and returns that result unchanged; it never delegates again.
//!
//! Participating nodes advertise their configured tag in the opaque
//! upper-layer capability envelope under [`AUTH_DELEGATION_SERVICE_TAG`].
//! Only a peer advertising the tag supplied by the auth layer is selected,
//! and an inbound request must carry the receiver's S2S accept tag. A node can
//! delegate outbound even when its S2S accept switch is off. The peer
//! authenticators do not need to be the same implementation or configuration.

pub mod runtime;

pub use runtime::{
    AUTH_DELEGATION_RESPONSE_GRACE, AuthDelegationOutcome, AuthDelegationRequest,
    AuthDelegationResponder, AuthDelegationResponse, AuthDelegationService,
};
