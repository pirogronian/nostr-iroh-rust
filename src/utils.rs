
use ahash::{HashSet, HashSetExt};
use log::*;
use sonic_rs;
use rustls::{client::{VerifierBuilderError, WebPkiServerVerifier}, pki_types::{TrustAnchor, pem::PemObject}, server::WebPkiClientVerifier};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use webpki::anchor_from_trusted_cert;
use core::fmt;
use std::{fs, path::{Component, Path, PathBuf}, str::FromStr};
use std::fs::{File};
use std::io::{Read, Write};
use std::clone::Clone;
use thiserror::Error;
use iroh::{EndpointId, KeyParsingError, PublicKey, RelayMap, RelayMode, RelayUrl, RelayUrlParseError, SecretKey, endpoint};
use iroh::endpoint::{Endpoint, BindError, presets};
use std::env;
use std::sync::Arc;
use directories::ProjectDirs;
use tokio_rustls::{client::TlsConnector, server::TlsAcceptor};
use tokio_rustls::rustls::
    {ClientConfig, ServerConfig, RootCertStore,
        pki_types::{CertificateDer, CertificateRevocationListDer, pem, PrivateKeyDer}};
use webpki_roots::TLS_SERVER_ROOTS;
use http::uri::InvalidUri;
use serde::{Serialize, Deserialize};

use crate::{ALPN, ALPN_S, BridgeSettings, ConnectionBridge, WebSocketPacketAnalyzer, WebSocketPacketsDatabase, WebsocketMPSC};

pub fn sec_to_string(sec: &SecretKey) -> String {
    return hex::encode(sec.to_bytes());
}

pub fn pub_to_string(id: &EndpointId) -> String {
    return hex::encode(id.as_bytes());
}

impl WebSocketPacketsDatabase {
    pub fn new_relay_default() -> Self {
        let mut db = Self::new();

        db.add("EVENT", &sonic_rs::pointer![1], false, false, false);
        db.add("OK", &sonic_rs::pointer![1], true, false, true);
        db.add("EOSE", &sonic_rs::pointer![1], false, false, false);
        db.add("CLOSED", &sonic_rs::pointer![1], true, false, false);
        db.add("NEG-ERR", &sonic_rs::pointer![1], true, true, false);
        db.add("NEG-MSG", &sonic_rs::pointer![1], false, false, false);

        return db;
    }

    pub fn new_client_default() -> Self {
        let mut db = Self::new();

        db.add("EVENT", &sonic_rs::pointer![1, "id"], false, false, true);
        db.add("REQ", &sonic_rs::pointer![1], false, false, false);
        db.add("CLOSE", &sonic_rs::pointer![1], true, false, false);
        db.add("NEG-OPEN", &sonic_rs::pointer![1], false, false, false);
        db.add("NEG-MSG", &sonic_rs::pointer![1], false, false, false);
        db.add("NEG-CLOSE", &sonic_rs::pointer![1], true, true, false);

        return db;
    }
}


#[derive(Error, Debug)]
pub enum LoadSecretKeyError {
    #[error("Parsing secret error: {0}")]
    KeyParsingError(#[from] iroh::KeyParsingError),
    #[error("IO error while reading secret's file: {0}")]
    IoError(#[from] std::io::Error)
}

pub fn load_or_create_sec(path: &Path, break_on_error: bool) -> Result<SecretKey, LoadSecretKeyError> {
    let mut sec = SecretKey::generate();
    if path.is_empty() { return Ok(sec) }
    if path.exists() {
        match File::open(&path) {
            Err(e) => {
                error!("Error while opening secret key file {}: {}", path.display(), e);
                if break_on_error { return Err(LoadSecretKeyError::IoError(e)) }
            }
            Ok(mut file) => {
                let mut s = String::new();
                match file.read_to_string(&mut s) {
                    Err(e) => {
                        error!("Error while reading secret key from {}: {}", path.display(), e);
                        if break_on_error { return Err(LoadSecretKeyError::IoError(e)) }
                    }
                    Ok (_) => {
                        match SecretKey::from_str(&s) {
                            Err(e) => {
                                error!("Error while parsing secret key: {}", e);
                                if break_on_error { return Err(LoadSecretKeyError::KeyParsingError(e)) }
                            }
                            Ok(v) => { sec = v }
                        }
                    }
                }
            }
        }
    } else {
        let dirs_o = path.parent();
        if let Some(dirs) = dirs_o && !dirs.is_empty() {
            if let Err(e) = std::fs::create_dir_all(dirs) {
                error!("Error while creating path to secret key file {}: {}", dirs.display(), e);
                if break_on_error { return Err(LoadSecretKeyError::IoError(e)) }
                return Ok(sec)
            }
        }
        match File::create(path) {
            Err(e) => {
                error!("Error while creating secret key file {}: {}", path.display(), e);
                if break_on_error { return Err(LoadSecretKeyError::IoError(e)) }
            }
            Ok(mut file) => {
                let s = sec_to_string(&sec);
                if let Err(e) = file.write_all(&s.as_bytes()) {
                    error!("Error while writing secret key to file {}: {}", path.display(), e);

                }
            }
        }
    }
    return Ok(sec)
}

pub async fn create_endpoint(sec: SecretKey) -> Result<Endpoint, BindError> {
    return iroh::endpoint::Endpoint::builder(iroh::endpoint::presets::N0)
        .alpns(ALPN_S.to_vec())
        .secret_key(sec).bind().await;
}

#[derive(Error, Debug)]
pub enum CreationError {
    #[error("Bad relay mode: {0}")]
    BadRelayMode(String),
    #[error("Bad preset: {0}")]
    BadPreset(String),
    #[error("IO error: {0}")]
    IoError(#[from] std::io::Error),
    #[error("Key parsing error: {0}")]
    KeyParsingError(#[from] KeyParsingError),
    #[error("Bind error: {0}")]
    BindError(#[from] BindError),
    #[error("Loading secret key error: {0}")]
    LoadSecretKeyError(#[from] LoadSecretKeyError),
    #[error("Invalid URI: {0}")]
    InvalidUri(#[from] InvalidUri),
    #[error("Error while creating TLS connector: {0}")]
    TlsConnectorCreationError(#[from] TlsConnectorCreationError),
    #[error("TlsAcceptor creation error: {0}")]
    TlsAcceptorCreationError(#[from] TlsAcceptorCreationError),
    #[error("Relay url parse error: {0}")]
    RelayUrlParseError(#[from] RelayUrlParseError)
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct EndpointConfig {
    pub preset: String,
    pub relay_mode: String,
    pub relays: Vec<String>,
    pub secret_key_file: Option<String>
}

impl Default for EndpointConfig {
    fn default() -> Self {
        Self {
            preset: "N0".to_string(),
            relay_mode: "Default".to_string(),
            relays: Vec::new(),
            secret_key_file: Some("secret.prv".to_string())
        }
    }
}

impl EndpointConfig {
    pub fn dump(&self) {
        println!("preset: {:?}", self.preset);
        println!("relay_mode: {:?}", self.relay_mode);
        println!("relays: {:?}", self.relays);
        println!("secret_key_file: {:?}", self.secret_key_file);
    }
}

fn relay_map_from_strs(vec: &Vec<String>) -> Result<RelayMap, RelayUrlParseError> {
    let mut ret = Vec::<RelayUrl>::new();
    for s in vec {
        match RelayUrl::from_str(s) {
            Err(e) => {
                error!("Error while parsing relay url {:?}: {}", s, e);
                return Err(e)
            },
            Ok(url) => ret.push(url)
        }
        
    }
    Ok(RelayMap::from_iter(ret))
}

pub async fn create_endpoint_from_config(config: &EndpointConfig, dirs: &Directories) -> Result<Endpoint, CreationError> {
    let mut epb = match config.preset.as_str() {
        "Empty" => Endpoint::builder(presets::Empty),
        "Minimal" => Endpoint::builder(presets::Minimal),
        "N0" => Endpoint::builder(presets::N0),
        "N0DisableRelay" => Endpoint::builder(presets::N0DisableRelay),
        _ => return Err(CreationError::BadPreset(config.preset.clone()))
    };

    let sec: SecretKey = if let Some(s) = &config.secret_key_file {
        let mut path = PathBuf::from(&s);
        if !starts_with_existing_dir(&path) {
            if !dirs.user_config.is_empty() {
                path = dirs.user_config.clone().join(path);
            }
        }
        load_or_create_sec(&path, true)?
    } else { SecretKey::generate() };

    let relay_mode = match config.relay_mode.as_str() {
        "Disabled" => RelayMode::Disabled,
        "Default" => RelayMode::Default,
        "Staging" => RelayMode::Staging,
        "Custom" => RelayMode::Custom(relay_map_from_strs(&config.relays)?),
        _ => { return Err(CreationError::BadRelayMode(config.relay_mode.clone())) }
    };

    epb = epb.relay_mode(relay_mode);

    Ok(epb.alpns(ALPN_S.to_vec())
        .secret_key(sec).bind().await?)
}

#[derive(Debug, PartialEq)]
pub enum EnvironmentType {
    Manual,
    SystemService,
    UserService,
}

pub fn detect_environment() -> EnvironmentType {
    if env::var("INVOCATION_ID").is_err() {
        return EnvironmentType::Manual;
    }

    if env::var("XDG_RUNTIME_DIR").is_ok() {
        EnvironmentType::UserService
    } else {
        EnvironmentType::SystemService
    }
}

#[derive(Debug)]
pub struct PathError {
    path: PathBuf,
    error: std::io::Error
}

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "Error on path \"{}\": {}", self.path.display(), self.error)
    }
}

impl std::error::Error for PathError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

pub fn create_dir_all(path: &Path) -> Result<(), PathError> {
    let ret = std::fs::create_dir_all(path);
    if let Err(err) = ret {
        return Err(PathError { path: path.to_path_buf(), error: err })
    }
    Ok(())
}

pub struct Directories {
    pub system_config: PathBuf,
    pub user_config: PathBuf,
    pub state: PathBuf,
    pub runtime: PathBuf
}

impl Directories {
    pub fn new(qualifier: &str, organization: &str, app: &str) -> Directories {
        let systemd_config_var = "CONFIGURATION_DIRECTORY";
        let systemd_state_var = "STATE_DIRECTORY";
        let systemd_runtime_var = "RUNTIME_DIRECTORY";
        let exec_env = detect_environment();

        let mut system_config = Path::new("/etc/").join(app);
        if exec_env == EnvironmentType::UserService ||
            exec_env == EnvironmentType::SystemService {
            if let Ok(dir) = env::var(systemd_config_var) {
                system_config = PathBuf::from(dir);
            }
        }

        let proj_dir_o = ProjectDirs::from(qualifier, organization, app);
        let user_config = match &proj_dir_o {
            Some(proj_dir) => {
                proj_dir.config_dir().to_path_buf()
            }
            None => PathBuf::new()
        };
        //println!("User config dir: {}", user_config.display());

        let state_dir: PathBuf = match exec_env {
            EnvironmentType::Manual | EnvironmentType::UserService => {
                if let Ok(dir) = env::var(systemd_state_var) {
                    PathBuf::from(dir)
                } else {
                    match &proj_dir_o {
                        Some(proj_dir) => {
                            match proj_dir.state_dir() {
                                Some(state_dir) => state_dir.to_path_buf(),
                                None => proj_dir.data_dir().to_path_buf()
                            }
                        }
                        None => PathBuf::new()
                    }
                }
            }
            EnvironmentType::SystemService => {
                if let Ok(dir) = env::var(systemd_state_var) {
                    PathBuf::from(dir)
                } else { Path::new("/var/lib/").join(app) }
            }
        };

        let fallback_runtime_dir = env::temp_dir().join(app);
        let runtime_dir: PathBuf = match exec_env {
            EnvironmentType::Manual | EnvironmentType::UserService => {
                if let Ok(dir) = env::var(systemd_runtime_var) {
                    PathBuf::from(dir)
                } else {
                    match &proj_dir_o {
                        Some(proj_dir) => {
                            match proj_dir.runtime_dir() {
                                Some(runtime_dir) => runtime_dir.to_path_buf(),
                                None => fallback_runtime_dir
                            }
                        }
                        None => fallback_runtime_dir
                    }
                }
            }
            EnvironmentType::SystemService => {
                if let Ok(dir) = env::var(systemd_runtime_var) {
                    PathBuf::from(dir)
                } else { fallback_runtime_dir }
            }
        };

        Self { system_config: system_config,
            user_config: user_config,
            state: state_dir,
            runtime: runtime_dir }
    }

    pub fn create_all(&self) -> Result<(), PathError> {
        create_dir_all(&self.user_config)?;
        create_dir_all(&self.state)?;
        create_dir_all(&self.runtime)?;
        Ok(())
    }
}

pub fn starts_with_existing_dir(path: &Path) -> bool {
    match path.components().next() {
        Some(Component::Normal(first)) => Path::new(first).is_dir(),
        Some(Component::RootDir) => Path::new("/").is_dir(),
        _ => false,
    }
}

pub fn publish(ep_id: &PublicKey, dirs: &Directories, name: &str) -> Result<(), std::io::Error> {
    let path = dirs.state.clone().join(name);
    let mut file = File::create(&path)?;
    file.write_all(pub_to_string(ep_id).as_bytes())?;
    Ok(())
}

pub fn load_cert_from_der(path: &Path) -> Result<CertificateDer<'static>, std::io::Error> {
    let bytes = fs::read(path)?;
    Ok(CertificateDer::from(bytes))
}

pub fn load_cert_from_pem(path: &Path) -> Result<CertificateDer<'static>, pem::Error> {
    return CertificateDer::from_pem_file(path)
}

pub fn load_certs_from_pem(path: &Path, br_on_err: bool) -> Result<Vec<CertificateDer<'static>>, pem::Error> {
    let mut res = Vec::new();
    let mut it = CertificateDer::pem_file_iter(path)?;
    loop {
        match it.next() {
            Some(cert_res) => {
                match cert_res {
                    Ok(cert) => { res.push(cert); },
                    Err(e) => {
                        error!("PEM error while loading cert: {}", e);
                        if br_on_err { return Err(e) }
                    }
                }
            },
            None => { break }
        }
    }

    Ok(res)
}

pub fn load_cert(path: &Path) -> Result<CertificateDer<'static>, CertLoadingError> {
    match load_cert_from_pem(path) {
        Ok(cert) => Ok(cert),
        Err(e1) => match &e1 {
            pem::Error::Io(_e2) => Err(e1.into()),
            _ => {
                load_cert_from_der(path).map_err(CertLoadingError::from)
            }
        }
    }
}

pub fn load_certs(path: &Path, br_on_err: bool) -> Result<Vec<CertificateDer<'static>>, CertLoadingError> {
    match load_certs_from_pem(path, br_on_err) {
        Ok(certs) => Ok(certs),
        Err(e1) => match &e1 {
            pem::Error::Io(_e2) => Err(e1.into()),
            _ => {
                match load_cert_from_der(path) {
                    Ok(cert) => Ok(Vec::from([cert])),
                    Err(e) => Err(e.into())
                }
            }
        }
    }
}

#[derive(Debug, Error)]
pub enum PrivateKeyError {
    #[error("IO error: {0}")]
    IoError(#[from] std::io::Error),
    #[error("Convert from DER error: {0}")]
    ConvertDerError(&'static str),
    #[error("Convert from PEM error: {0}")]
    PemError(#[from] pem::Error)
}

pub fn load_key_der(path: &Path) -> Result<PrivateKeyDer<'static>, PrivateKeyError> {
    let bytes = fs::read(path)?;
    let key = PrivateKeyDer::try_from(bytes.as_slice()).map_err(PrivateKeyError::ConvertDerError)?;
    Ok(key.clone_key())
}

pub fn load_key_pem(path: &Path) -> Result<PrivateKeyDer<'static>, PrivateKeyError> {
    PrivateKeyDer::from_pem_file(path).map_err(PrivateKeyError::PemError)
}

pub fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>, PrivateKeyError> {
    match load_key_pem(path) {
        Ok(key) => Ok(key),
        Err(e1) => match &e1 {
            PrivateKeyError::PemError(_io) => Err(e1.into()),
            _ => { load_key_der(path) }
        }
    }
}

pub struct Certificates {
    pub break_on_error: bool,
    pub certs: Vec<CertificateDer<'static>>,
    pub forbidden_der: Vec<CertificateDer<'static>>,
    pub forbidden_anchor: HashSet<TrustAnchor<'static>>,
    pub crls: Vec<CertificateRevocationListDer<'static>>
}

#[derive(Error, Debug)]
pub enum CertLoadingError {
    #[error("IO error while loading certs: {0}")]
    IoError(#[from] std::io::Error),
    #[error("PEM loading error: {0}")]
    PemError(#[from] pem::Error),
    #[error("Error while converting cert to TrustAnchor: {0}")]
    WebpkiError(#[from] webpki::Error)
}

impl Certificates {
    pub fn new() -> Self {
        Self {
            break_on_error: true,
            certs: Vec::new(),
            forbidden_der: Vec::new(),
            forbidden_anchor: HashSet::new(),
            crls: Vec::new()
        }
    }

    pub fn load_der(&mut self, path: &Path, forbidden: bool) -> Result<(), CertLoadingError> {
        let bytes = fs::read(path)?;
        let cer = CertificateDer::from(bytes);
        if forbidden {
            self.forbidden_der.push(cer);
            if let Some(cer) = self.forbidden_der.last() {
                match anchor_from_trusted_cert(cer) {
                    Ok(a) => {
                        self.forbidden_anchor.insert(a.to_owned());
                    }
                    Err(e) => {
                        error!("Error while creating Trustanchor from DER file {:?}: {}", path, e);
                        if self.break_on_error { return Err(e.into()) }
                    }
                }
            }
        }
        else { self.certs.push(cer); }
        Ok(())
    }

    pub fn load_pem(&mut self, path: &Path, forbidden: bool) -> Result<(), CertLoadingError> {
        let mut iter = CertificateDer::pem_file_iter(path)?;
        loop {
            match iter.next() {
                Some(cert_res) => {
                    match cert_res {
                        Err(e) => {
                            error!("Error while parsing certificate from PEM file {:?}: {}", path, e);
                            if self.break_on_error { return Err(e.into()) }
                        }
                        Ok(cert) => {
                            if forbidden {
                                self.forbidden_der.push(cert.clone());
                                match anchor_from_trusted_cert(&cert) {
                                    Ok(a) => {
                                        self.forbidden_anchor.insert(a.to_owned());
                                    }
                                    Err(e) => {
                                        error!("Error while creating Trustanchor from PEM file {:?}: {}", path, e);
                                        if self.break_on_error { return Err(e.into()) }
                                    }
                                }
                            }
                            else { self.certs.push(cert) }
                        }
                    }
                }
                None => { break; }
            }
        }
        Ok(())
    }

    pub fn load_der_crl(&mut self, path: &Path) -> Result<(), CertLoadingError> {
        let bytes = fs::read(path)?;
        let crl = CertificateRevocationListDer::from(bytes);
        self.crls.push(crl);
        Ok(())
    }

    pub fn load_pem_crl(&mut self, path: &Path) -> Result<(), CertLoadingError> {
        let crl = CertificateRevocationListDer::from_pem_file(path)?;
        self.crls.push(crl);
        Ok(())
    }

    pub fn apply_roots(&self, roots: &mut RootCertStore) -> Result<(), rustls::Error> {
        for i in &self.certs {
            if !(self.forbidden_der.contains(&i)) {
                if let Err(e) = roots.add(i.clone()) {
                    error!("Error while adding certificate: {}", e);
                    if self.break_on_error { return Err(e) }
                }
            }
        }
        Ok(())
    }

    pub fn apply_mozilla(&self, roots: &mut RootCertStore) -> (usize, usize) {
        let mut total: usize = 0;
        let mut allowed: usize = 0;
        for iter in TLS_SERVER_ROOTS.iter() {
            total += 1;
            if !self.forbidden_anchor.contains(&iter) {
                allowed += 1;
                roots.extend(std::iter::once(iter.clone()));
            }
        }
        return (total, allowed)
    }
}

pub fn create_tls_connector() -> tokio_rustls::client::TlsConnector {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let mut root_store = RootCertStore::empty();
    root_store.extend(TLS_SERVER_ROOTS.iter().cloned());

    let config = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();

    TlsConnector::from(Arc::new(config))
}

#[derive(Error, Debug)]
pub enum TlsConnectorCreationError {
    #[error("Tls verifier build error: {0}")]
    VerifierError(#[from] VerifierBuilderError),
    #[error("Rustls error: {0}")]
    RustlsError(#[from] rustls::Error),
    #[error("Error while loading cert: {0}")]
    CertLoadingError(#[from] CertLoadingError)
}

pub fn create_tls_connector_with_certs(certs: &Certificates, mozilla: bool)
    -> Result<tokio_rustls::client::TlsConnector, TlsConnectorCreationError> {
    let mut root_store = RootCertStore::empty();
    certs.apply_roots(&mut root_store)?;
    if mozilla { certs.apply_mozilla(&mut root_store); }

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(root_store), provider.clone())
        .with_crls(certs.crls.clone()).build()?;

    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_webpki_verifier(verifier)
        .with_no_client_auth();

    Ok(TlsConnector::from(Arc::new(config)))
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct TlsConfigCertFiles {
    der_files: Vec<PathBuf>,
    pem_files: Vec<PathBuf>
}

impl TlsConfigCertFiles {
    pub fn dump(&self) {
        println!("der_files: {:?}", self.der_files);
        println!("pem_files: {:?}", self.pem_files);
    }
}

impl Default for TlsConfigCertFiles {
    fn default() -> Self {
        return Self {
            der_files: Vec::new(),
            pem_files: Vec::new()
        }
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct TlsConfig {
    mozilla_roots: bool,
    allowed: TlsConfigCertFiles,
    forbidden: TlsConfigCertFiles,
    crls: TlsConfigCertFiles
}

impl TlsConfig {
    pub fn dump(&self) {
        println!("mozilla_roots: {:?}", self.mozilla_roots);
        println!("allowed:");
        self.allowed.dump();
        println!("forbidden:");
        self.forbidden.dump();
        println!("crls:");
        self.crls.dump();
    }
}

impl Default for TlsConfig {
    fn default() -> Self {
        return Self {
            mozilla_roots: true,
            allowed: TlsConfigCertFiles::default(),
            forbidden: TlsConfigCertFiles::default(),
            crls: TlsConfigCertFiles::default()
        }
    }
}

pub fn create_certs_from_config(config: &TlsConfig, err_fatal: bool) -> Result<Certificates, CertLoadingError> {
    let mut certs = Certificates::new();
    certs.break_on_error = err_fatal;
    for it in &config.allowed.der_files {
        if let Err(e) = certs.load_der(&it, false) {
            error!("Error while loading allowed cert from DER file {:?}: {}", &it, e);
            if err_fatal { return Err(e.into()) }
        }
    }
    for it in &config.allowed.pem_files {
        if let Err(e) = certs.load_pem(&it, false) {
            error!("Error while loading allowed certs from PEM file {:?}: {}", &it, e);
            if err_fatal { return Err(e.into()) }
        }
    }
    for it in &config.forbidden.der_files {
        if let Err(e) = certs.load_der(&it, true) {
            error!("Error while loading forbidden cert from DER file {:?}: {}", &it, e);
            if err_fatal { return Err(e.into()) }
        }
    }
    for it in &config.forbidden.pem_files {
        if let Err(e) = certs.load_pem(&it, true) {
            error!("Error while loading forbidden certs from PEM file {:?}: {}", &it, e);
            if err_fatal { return Err(e.into()) }
        }
    }
    for it in &config.crls.der_files {
        if let Err(e) = certs.load_der_crl(&it) {
            error!("Error while loading CRL from DER file {:?}: {}", &it, e);
            if err_fatal { return Err(e.into()) }
        }
    }
    for it in &config.crls.pem_files {
        if let Err(e) = certs.load_pem_crl(&it) {
            error!("Error while loading CRLs from PEM file {:?}: {}", &it, e);
            if err_fatal { return Err(e.into()) }
        }
    }
    Ok(certs)
}

pub fn create_tls_connector_from_config(config: &TlsConfig, err_fatal: bool)
    -> Result<TlsConnector, TlsConnectorCreationError> {
    let certs = create_certs_from_config(config, err_fatal)?;
    create_tls_connector_with_certs(&certs, config.mozilla_roots)
}

pub fn create_tls_acceptor(
    cert_chain: Vec<CertificateDer<'static>>,
    key_der: PrivateKeyDer<'static>)
    -> Result<TlsAcceptor, rustls::Error> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = WebPkiClientVerifier::no_client_auth();

    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(verifier)
        .with_single_cert(cert_chain, key_der)?;

    Ok(TlsAcceptor::from(Arc::new(config)))
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct TlsAcceptorConfig {
    pub enabled: bool,
    pub chain_files: Vec<PathBuf>,
    pub secret_key_file: PathBuf
}

impl Default for TlsAcceptorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            chain_files: Vec::new(),
            secret_key_file: PathBuf::new()
        }
    }
}

impl TlsAcceptorConfig {
    pub fn dump(&self) {
        println!("enabled: {}", self.enabled);
        println!("chain_files: {:?}", self.chain_files);
        println!("secret_key_file: {}", self.secret_key_file.display());
    }
}

#[derive(Error, Debug)]
pub enum TlsAcceptorCreationError {
    #[error("Error while parsing PEM file: {0}")]
    PemError(#[from] pem::Error),
    #[error("IO error: {0}")]
    IoError(#[from] std::io::Error),
    #[error("Rustls error: {0}")]
    RustlsError(#[from] rustls::Error),
    #[error("Cert loading error: {0}")]
    CertLoadingError(#[from] CertLoadingError),
    #[error("Error while loading private key: {0}")]
    PrivateKeyError(#[from] PrivateKeyError)
}

pub fn create_tls_acceptor_from_config(config: &TlsAcceptorConfig, br_on_err: bool)
    -> Result<TlsAcceptor, TlsAcceptorCreationError> {
    let mut chain = Vec::new();
    
    for it in &config.chain_files {
        match load_certs(it, br_on_err) {
            Ok(mut vec) => chain.append(&mut vec),
            Err(e) => {
                error!("Error while loading certs chain from {}: {}", it.display(), e);
                if br_on_err { return Err(e.into()) }
            }
        }
    }

    let pk = load_key(&config.secret_key_file)?;

    create_tls_acceptor(chain, pk).map_err(TlsAcceptorCreationError::from)
}

pub struct RelaySocket {
    pub endpoint: Endpoint,
    bridge: Option<Arc<ConnectionBridge>>,
    socket: Option<WebsocketMPSC>
}

#[derive(Debug, Error)]
pub enum RelaySocketError {
    #[error("Iroh endpoint bind error: {0}")]
    BindError(#[from] BindError),
    #[error("Iroh endpoint connect error: {0}")]
    ConnectError(#[from] endpoint::ConnectError),
    #[error("Iroh endpoint connection error: {0}")]
    ConnectionError(#[from] endpoint::ConnectionError),
    #[error("Socket not connected")]
    NotConnectedError,
    #[error("Socket already connected")]
    AlreadyConnectedError,
    #[error("Send error: {0}")]
    SendError(#[from] mpsc::error::SendError<tokio_websockets::Message>),
    #[error("Socket stopped")]
    StoppedError
}

impl RelaySocket {
    pub fn from_endpoint(ep: Endpoint) -> Self {
        Self { endpoint: ep, bridge: None, socket: None }
    }

    pub async fn new() -> Result<Self, BindError> {
        let sec = SecretKey::generate();
        let ep = create_endpoint(sec).await?;
        Ok(Self::from_endpoint(ep))
    }

    pub fn is_active(&self) -> bool {
        match &self.bridge {
            None => false,
            Some(br) => {
                !br.token.is_cancelled()
            }
        }
    }

    pub fn can_send(&self) -> Result<(), RelaySocketError> {
        match &self.bridge {
            None => Err(RelaySocketError::NotConnectedError),
            Some(br) => {
                if let Some(e) = br.connection.close_reason() {
                    return Err(RelaySocketError::ConnectionError(e))
                }
                if br.token.is_cancelled() {
                    return Err(RelaySocketError::StoppedError)
                }
                Ok(())
            }
        }
    }

    pub fn can_recv(&self) -> Result<(), RelaySocketError> {
        match &self.bridge {
            None => Err(RelaySocketError::NotConnectedError),
            Some(_) => Ok(())
        }
    }

    pub async fn connect_params(&mut self, addr: EndpointId, buffer: usize,
        settings: Arc<BridgeSettings>, analyzer: Arc<WebSocketPacketAnalyzer>)
        -> Result<(), RelaySocketError> {
        if self.is_active() { return Err(RelaySocketError::AlreadyConnectedError) }
        let con = self.endpoint.connect(addr, ALPN).await?;
        let (b_ws, ws) = WebsocketMPSC::channel(buffer);
        let br = ConnectionBridge::new(con,
            crate::WebSocketWrapper::MPSC(b_ws), analyzer, false, settings, &CancellationToken::new());
        
        self.bridge = Some(Arc::new(br));
        self.socket = Some(ws);

        Ok(())
    }

    pub async fn connect(&mut self, addr: EndpointId) -> Result<(), RelaySocketError> {
        let r_db = Arc::new(WebSocketPacketsDatabase::new_relay_default());
        let c_db = Arc::new(WebSocketPacketsDatabase::new_client_default());
        let analyzer = WebSocketPacketAnalyzer::new(r_db, c_db);

        let settings = BridgeSettings::new_default();

        self.connect_params(addr, 1024, Arc::new(settings), Arc::new(analyzer)).await
    }

    pub async fn new_connected(addr: EndpointId) -> Result<Self, RelaySocketError> {
        let mut s = Self::new().await?;
        s.connect(addr).await?;
        Ok(s)
    }

    pub async fn send(&mut self, msg: tokio_websockets::Message) -> Result<(), RelaySocketError> {
        self.can_send()?;
        match &self.socket {
            None => Err(RelaySocketError::NotConnectedError),
            Some(s) => {
                s.sender.send(msg).await?;
                Ok(())
            }
        }
    }

    pub async fn recv(&mut self) -> Result<Option<tokio_websockets::Message>, RelaySocketError> {
        self.can_recv()?;
        let close = !self.is_active();
        match &mut self.socket {
            None => Err(RelaySocketError::NotConnectedError),
            Some(s) => {
                if close {
                    s.receiver.close();
                }
                let msg = s.receiver.recv().await;
                if let None = &msg {
                    let _ = self.close();
                }
                Ok(msg)
            }
        }
    }

    pub fn close(&mut self) -> Result<(), RelaySocketError> {
        match &self.bridge {
            None => { return Err(RelaySocketError::NotConnectedError) },
            Some(br) => {
                br.shutdown();
                self.bridge = None;
                self.socket = None;
            }
        }
        Ok(())
    }
}
