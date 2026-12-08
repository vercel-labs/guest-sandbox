#![forbid(unsafe_code)]
#![warn(missing_docs)]

//! Pure-Rust in-process `smoltcp` network stack, egress policy enforcement,
//! and `ScbProxy` integration for `local-sandbox`.

pub mod egress;
pub mod error;
pub mod manager;
pub mod network;
pub mod policy;

pub use error::{NetError, NetResult};
pub use manager::{SmoltcpNetworkConfig, SmoltcpNetworkManager, SmoltcpNetworkSession};
pub use network::{NetBackend, NetOptions};
pub use policy::{
    PolicyMode, PolicySnapshot, PolicyStore, PolicySummary, ServiceRoute, ServiceSnapshot,
    ServiceSpec, ServiceStore, ServiceSummary, SubnetSet,
};
