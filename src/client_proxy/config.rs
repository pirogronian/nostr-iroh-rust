
use std::sync::atomic::AtomicUsize;

use iroh::{EndpointAddr, KeyParsingError, PublicKey, SecretKey, endpoint::BindError};
use log::*;
use serde::{Serialize, Deserialize};
use clap::Parser;
use tokio::net::TcpListener;
use thiserror::Error;
use std::sync::Arc;
use core::str::FromStr;
use core::convert::From;
use std::path::{PathBuf};

use crate::{BridgeSettings, client_proxy::core::ClientProxy, utils::*};

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Config {
    pub bind_addr: String,
    pub max_connections: usize,
    pub max_streams: usize,
    pub remote_id: String,
    pub endpoint: EndpointConfig,
    pub tls: TlsAcceptorConfig,
    pub print_iroh_messages: bool,
    pub print_websocket_messages: bool
}

impl Config {
    pub fn dump(&self) {
        println!("bind_addr: {}", self.bind_addr);
        println!("max_connections: {}", self.max_connections);
        println!("max_streams: {}", self.max_streams);
        println!("remote_id: {}", self.remote_id);
        self.endpoint.dump();
        self.tls.dump();
        println!("print_iroh_messages: {:?}", self.print_iroh_messages);
        println!("print_websocket_messages: {:?}", self.print_websocket_messages);
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:8080".into(),
            max_connections: 1000,
            max_streams: 10,
            remote_id: "".into(),
            endpoint: EndpointConfig::default(),
            tls: TlsAcceptorConfig::default(),
            print_iroh_messages: false,
            print_websocket_messages: false
        }
    }
}

#[derive(Parser, Debug, serde::Serialize, Clone)]
#[command(author, version, about = "Nostr-Iroh client proxy")]
pub struct CliArgs {
    #[arg(short, long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bind_addr: Option<String>,

    #[arg(long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_connections: Option<usize>,

    #[arg(long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_streams: Option<usize>,

    #[arg(short, long)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_id: Option<String>,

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

impl ClientProxy {
    pub async fn from_config(config: &Config, dirs: &Directories) -> Result<Self, CreationError> {
        let listener = TcpListener::bind(&config.bind_addr).await.inspect_err(|e|{
            error!("Error while binding TCP listener to address {}: {}", &config.bind_addr, e);
        } )?;

        let bridge_settings = Arc::new(BridgeSettings {
            max_streams: AtomicUsize::new(config.max_streams),
            print_iroh_messages: config.print_iroh_messages.into(),
            print_websocket_messages: config.print_websocket_messages.into()
        });

        let ep = create_endpoint_from_config(&config.endpoint, dirs).await?;

        let addr = EndpointAddr::from(PublicKey::from_str(&config.remote_id)?);

        let acceptor = match config.tls.enabled {
            true => Some(Arc::new(create_tls_acceptor_from_config(&config.tls, true)?)),
            false => None
        };

        Ok(ClientProxy::new(ep, listener, acceptor, addr, bridge_settings, config.max_connections))
    }
}
