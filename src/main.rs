//! safedav — a small, hardened WebDAV server.

mod auth;
mod config;
mod fs;
mod sandbox;
mod server;

use std::io::{BufRead, IsTerminal};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use argon2::password_hash::PasswordHasher;
use argon2::{Algorithm, Argon2, Params, Version};
use clap::{Parser, Subcommand};
use dav_server::DavHandler;
use dav_server::memls::MemLs;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use socket2::{Domain, Protocol, Socket, Type};

use crate::config::{Config, expand_credentials_path};

const DEFAULT_CONFIG: &str = "/etc/safedav/config.toml";

#[derive(Parser)]
#[command(version, about = "Hardened WebDAV server")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the server.
    Serve {
        #[arg(short, long, default_value = DEFAULT_CONFIG)]
        config: PathBuf,
    },
    /// Validate the configuration file and exit.
    CheckConfig {
        #[arg(short, long, default_value = DEFAULT_CONFIG)]
        config: PathBuf,
    },
    /// Hash a password for a [[user]] entry. Reads it from the terminal
    /// (twice, without echo) or from the first line of stdin.
    HashPassword,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let res = match cli.cmd {
        Cmd::HashPassword => hash_password(),
        Cmd::CheckConfig { config } => {
            init_logging();
            check_config(&config)
        }
        Cmd::Serve { config } => {
            init_logging();
            serve(&config)
        }
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn init_logging() {
    let filter = tracing_subscriber::EnvFilter::try_from_env("SAFEDAV_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,dav_server=warn"));
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_ansi(std::io::stderr().is_terminal())
        .with_writer(std::io::stderr);
    // journald adds its own timestamps.
    if std::env::var_os("JOURNAL_STREAM").is_some() {
        builder.without_time().init();
    } else {
        builder.init();
    }
}

fn check_config(path: &Path) -> Result<(), String> {
    let (cfg, warnings) = Config::load(path)?;
    for w in warnings {
        eprintln!("warning: {w}");
    }
    if rustix::process::geteuid().is_root() {
        eprintln!(
            "note: running as root, so the write test of the share was skipped; \
             run it as the service user: sudo -u safedav safedav check-config"
        );
    } else {
        let fs = fs::ConfinedFs::new(&cfg.server.root, None)
            .map_err(|e| format!("cannot open {}: {e}", cfg.server.root.display()))?;
        match fs.check_writable() {
            Ok(()) => println!("share {}: writable", cfg.server.root.display()),
            // The systemd sandbox (ReadWritePaths=) only applies to the service,
            // so the running server repeats this test at startup.
            Err(e) => eprintln!("warning: {e}"),
        }
    }
    println!("{}: OK", path.display());
    Ok(())
}

fn hash_password() -> Result<(), String> {
    let pw = if std::io::stdin().is_terminal() {
        let a = rpassword::prompt_password("Password: ").map_err(|e| e.to_string())?;
        let b = rpassword::prompt_password("Repeat:   ").map_err(|e| e.to_string())?;
        if a != b {
            return Err("passwords do not match".into());
        }
        a
    } else {
        let mut line = String::new();
        std::io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| e.to_string())?;
        line.trim_end_matches(['\r', '\n']).to_string()
    };
    if pw.is_empty() {
        return Err("empty password".into());
    }
    if pw.chars().count() < 12 {
        eprintln!("warning: passwords shorter than 12 characters are easy to brute-force");
    }
    // OWASP recommendation for Argon2id: 46 MiB, 1 iteration, 1 lane.
    let params = Params::new(47104, 1, 1, None).map_err(|e| e.to_string())?;
    let hash = Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password(pw.as_bytes())
        .map_err(|e| e.to_string())?;
    println!("password_hash = \"{hash}\"");
    Ok(())
}

fn bind(addr: SocketAddr) -> Result<std::net::TcpListener, String> {
    let err = |e: std::io::Error| format!("cannot listen on {addr}: {e}");
    let sock =
        Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP)).map_err(err)?;
    if addr.is_ipv6() {
        // Allow separate IPv4 and IPv6 listeners on the same port.
        sock.set_only_v6(true).map_err(err)?;
    }
    sock.set_reuse_address(true).map_err(err)?;
    sock.set_nonblocking(true).map_err(err)?;
    sock.bind(&addr.into()).map_err(err)?;
    sock.listen(1024).map_err(err)?;
    Ok(sock.into())
}

/// Extra explanation when a file passed in by systemd is missing.
fn credential_hint(configured: &Path) -> &'static str {
    if configured.starts_with("$CREDENTIALS_DIRECTORY") {
        " (the systemd unit passes every regular file in /etc/safedav/tls/ as \
         tls_<file name>; symlinks are skipped, so copy the files there; \
         or set enabled = false in [tls] to serve plain HTTP)"
    } else {
        ""
    }
}

fn load_tls(cert_cfg: &Path, key_cfg: &Path) -> Result<tokio_rustls::TlsAcceptor, String> {
    let cert = expand_credentials_path(cert_cfg)?;
    let key = expand_credentials_path(key_cfg)?;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&cert)
        .and_then(|it| it.collect::<Result<_, _>>())
        .map_err(|e| {
            format!(
                "TLS certificate {}: {e}{}",
                cert.display(),
                credential_hint(cert_cfg)
            )
        })?;
    if certs.is_empty() {
        return Err(format!(
            "TLS certificate {}: no certificates found",
            cert.display()
        ));
    }
    let key = PrivateKeyDer::from_pem_file(&key)
        .map_err(|e| format!("TLS key {}: {e}{}", key.display(), credential_hint(key_cfg)))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut sc = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("TLS: {e}"))?;
    sc.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(sc)))
}

fn serve(config_path: &Path) -> Result<(), String> {
    if rustix::process::geteuid().is_root() {
        return Err(
            "refusing to run as root; run as an unprivileged user (see the systemd unit)".into(),
        );
    }
    let (cfg, warnings) = Config::load(config_path)?;
    for w in warnings {
        tracing::warn!("{w}");
    }

    // Everything that needs files or new sockets happens before the sandbox.
    let tls = match cfg.tls_files() {
        Some((cert, key)) => Some(load_tls(cert, key)?),
        None => None,
    };
    let listeners = cfg
        .server
        .listen
        .iter()
        .map(|a| bind(*a))
        .collect::<Result<Vec<_>, _>>()?;
    let root = cfg
        .server
        .root
        .canonicalize()
        .map_err(|e| format!("server.root: {e}"))?;
    let max_upload = (cfg.limits.max_upload_bytes > 0).then_some(cfg.limits.max_upload_bytes);
    let fs = fs::ConfinedFs::new(&root, max_upload)
        .map_err(|e| format!("cannot open {}: {e}", root.display()))?;
    let auth = Arc::new(auth::Authenticator::new(
        &cfg.users,
        &cfg.brute_force,
        cfg.limits.max_concurrent_hash_checks,
    )?);

    if cfg.server.landlock {
        sandbox::restrict_to(&root, cfg.server.require_landlock)?;
    } else {
        tracing::warn!("landlock disabled in config");
    }
    // Tested inside all sandboxes (systemd, Landlock), exactly as requests will run.
    match fs.check_writable() {
        Ok(()) => tracing::info!("share {} is writable", root.display()),
        Err(e) => tracing::error!("{e}"),
    }

    let dav = DavHandler::builder()
        .filesystem(fs)
        .locksystem(MemLs::new())
        .hide_symlinks(cfg.server.hide_symlinks)
        .autoindex(true)
        .build_handler();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("tokio: {e}"))?;
    runtime.block_on(async move {
        let listeners = listeners
            .into_iter()
            .map(tokio::net::TcpListener::from_std)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        let state = Arc::new(server::State::new(&cfg, dav, auth));
        for a in &cfg.server.listen {
            tracing::info!(
                "listening on {}://{a}, serving {}, {} user(s)",
                if tls.is_some() { "https" } else { "http" },
                root.display(),
                cfg.users.len()
            );
        }
        server::run(listeners, state, tls, shutdown_signal()).await;
        Ok(())
    })
}

async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
    let mut int = signal(SignalKind::interrupt()).expect("SIGINT handler");
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
}
