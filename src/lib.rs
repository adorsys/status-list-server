#[cfg(not(any(
    feature = "memory",
    feature = "sqlite",
    feature = "postgres",
    feature = "mysql"
)))]
compile_error!("enable a storage backend feature: memory, sqlite, postgres or mysql");

#[cfg(test)]
mod test_fixtures;
#[cfg(test)]
mod test_utils;
mod utils;

pub mod config;
pub mod domain;
pub mod outbound;
pub mod server;
/// Composition root: the only place adapters are constructed and injected.
pub mod setup;
pub mod startup;

pub use utils::bits_validation;
#[cfg(feature = "acme")]
pub use utils::cert_manager;
pub use utils::{crypto, telemetry};
