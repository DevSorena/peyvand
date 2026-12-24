//! Linux Tunnel Manager — classic kernel tunnels + Peyvand Light.
//!
//! Integrated into the main Peyvand binary:
//!   peyvand tunnels              interactive menu
//!   peyvand tunnels-restore      boot-time restore
//!   peyvand tunnels-clean        remove temporary interfaces
//!   peyvand tunnels-bench        auto benchmark (iperf3 / TCP fallback)
//!   peyvand light                run Peyvand Light data plane
//!
//! Uses [`crate::sysrun`] for all kernel commands so dry-run / --plan works.

pub mod benchmark;
pub mod cleanup;
pub mod config;
pub mod drivers;
pub mod menu;
pub mod persistence;
pub mod peyvand_light;
pub mod qos;
pub mod registry;

pub use cleanup::auto_cleanup;
pub use menu::{run_control_center, run_menu};
pub use persistence::restore_all;
