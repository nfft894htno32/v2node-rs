//! UDP routing module for per-destination routing.
//!
//! This module provides the `UdpRouter` which handles multi-destination UDP streams
//! (both `AsyncTargetedMessageStream` and `AsyncSessionMessageStream`) by creating
//! per-destination sessions that each route through the appropriate upstream chain
//! based on routing rules.

pub(crate) mod udp_relay;
mod udp_router;

pub use udp_router::{
    run_udp_routing, run_udp_routing_live_with_meter, run_udp_routing_live_with_uplink_meter,
    run_udp_routing_with_meter, run_udp_routing_with_uplink_meter, ServerStream,
};
pub(crate) mod ingress;
