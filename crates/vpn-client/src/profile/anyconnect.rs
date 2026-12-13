//! Nonsecret CSTP profiles. No generic profile writer or implicit authentication.

use std::{net::SocketAddr, path::Path};

use ipnet::{Ipv4Net, Ipv6Net};
use serde::Deserialize;
use zeroize::Zeroizing;

use super::{Profile, check_name, parse, read_profile_text};
use crate::{AnyConnectConfig, ConnectConfig, Error};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    protocol: String,
    anyconnect: Settings,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    endpoint: SocketAddr,
    server_name: String,
    allowed_routes: Vec<Ipv4Net>,
    allowed_ipv6_routes: Option<Vec<Ipv6Net>>,
}

impl Profile {
    /// Load the nonsecret endpoint and split policy from `<dir>/<name>.toml`
    /// for one authorized CSTP session, without connecting. This separate
    /// entry point deliberately cannot be used by generic profile autoconnect.
    ///
    /// Pass the independently authorized numeric endpoint (including port),
    /// exact TLS name, one DER CA certificate and fresh opaque cookie value.
    /// Do not derive the expected origin or trust root from the profile.
    /// The profile may neither redirect the caller's cookie nor supply a CA,
    /// credential, secret path or authentication command. The caller entrusts
    /// its local route policy to this file; use a trusted profile directory.
    ///
    /// ```toml
    /// protocol = "anyconnect"
    /// [anyconnect]
    /// endpoint = "192.0.2.10:443"
    /// server_name = "gateway.test"
    /// allowed_routes = ["198.51.100.0/24"]
    /// allowed_ipv6_routes = ["2001:db8:1::/64"] # omit for IPv4 only
    /// ```
    pub fn load_anyconnect(
        dir: &Path,
        name: &str,
        endpoint: SocketAddr,
        server_name: &str,
        ca_der: Vec<u8>,
        cookie: Vec<u8>,
    ) -> Result<ConnectConfig, Error> {
        // Cover every failure before AnyConnectConfig takes over zeroization.
        let mut cookie = Zeroizing::new(cookie);
        check_name(name).map_err(Error::Profile)?;
        let path = dir.join(format!("{name}.toml"));
        let text = Zeroizing::new(read_profile_text(dir, &path)?);
        let file: File = parse(name, &text)?;
        let settings = file.anyconnect;
        if file.protocol != "anyconnect"
            || settings.endpoint != endpoint
            || settings.server_name != server_name
        {
            return Err(Error::Profile(
                "CSTP profile does not match the authorized origin".into(),
            ));
        }
        let mut config = AnyConnectConfig::new(
            endpoint,
            server_name,
            ca_der,
            std::mem::take(&mut *cookie),
            settings.allowed_routes,
        )?;
        if let Some(routes) = settings.allowed_ipv6_routes {
            config = config.with_ipv6_routes(routes)?;
        }
        Ok(ConnectConfig::AnyConnect(config))
    }
}
