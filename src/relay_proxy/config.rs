
use std::sync::atomic::AtomicUsize;

use http::{Uri, uri::InvalidUri};
use iroh::{SecretKey, endpoint::BindError};
use log::*;
use serde::{Serialize, Deserialize};
use clap::Parser;
use thiserror::Error;
use tokio_websockets::Connector;
use std::sync::Arc;
use core::str::FromStr;
use core::convert::From;
use std::path::{PathBuf};

use crate::{BridgeSettings, relay_proxy::core::RelayProxy, utils::*};

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Config {
    pub max_connections: usize,
    pub max_streams: usize,
    pub relay_addr: String,
    pub endpoint: EndpointConfig,
    pub tls: TlsConfig,
    pub print_iroh_messages: bool,
    pub print_websocket_messages: bool
}

impl Config {
    pub fn dump(&self) {
        println!("max_connections: {}", self.max_connections);
        println!("max_streams: {}", self.max_streams);
        println!("relay_addr: {}", self.relay_addr);
        self.endpoint.dump();
        self.tls.dump();
        println!("print_iroh_messages: {:?}", self.print_iroh_messages);
        println!("print_websocket_messages: {:?}", self.print_websocket_messages);
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_connections: 1000,
            max_streams: 10,
            relay_addr: "ws://127.0.0.1:8080".into(),
            endpoint: EndpointConfig::default(),
            tls: TlsConfig::default(),
            print_iroh_messages: false,
            print_websocket_messages: false
        }
    }
}

#[derive(Parser, Debug, serde::Serialize, Clone)]
#[command(author, version, about = "Nostr-Iroh relay proxy")]
pub struct CliArgs {
    #[arg(long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_connections: Option<usize>,

    #[arg(long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_streams: Option<usize>,

    #[arg(short, long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay_addr: Option<String>,

    /*#[arg(short, long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_key_file: Option<String>,*/

    #[arg(long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub print_iroh_messages: Option<bool>,

    #[arg(long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub print_websocket_messages: Option<bool>,

    #[arg(short, long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config: Option<String>
}

impl RelayProxy {
    pub async fn from_config(config: &Config, dirs: &Directories, err_fatal: bool) -> Result<Self, CreationError> {
        let uri = Uri::from_str(&config.relay_addr)?;

        let connector = match uri.scheme_str() {
            Some(scheme) => {
                if scheme == "wss" {
                    Connector::Rustls(create_tls_connector_from_config(&config.tls, err_fatal)?)
                }
                else { Connector::Plain }
            }
            None => Connector::Plain
        };

        let bridge_settings = Arc::new(BridgeSettings {
            max_streams: AtomicUsize::new(config.max_streams),
            print_iroh_messages: config.print_iroh_messages.into(),
            print_websocket_messages: config.print_websocket_messages.into()
        });

        let ep = create_endpoint_from_config(&config.endpoint, dirs).await?;

        Ok(RelayProxy::new(ep, uri, Some(connector), bridge_settings, config.max_connections))
    }
}
