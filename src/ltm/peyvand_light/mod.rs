//! Peyvand Light — stamped-UDP TUN data plane (integrated).

mod config;
mod frame;
mod link;
mod service;
mod tun;

pub use config::PeyvandLightConfig;
pub use link::Link;
pub use service::{
    gen_secret, install_service, save_config, service_restart, service_status, service_stop,
};
