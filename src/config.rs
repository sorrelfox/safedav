//! Configuration file loading and validation.
//!
//! Everything (settings and accounts) lives in one TOML file. Unknown keys are
//! rejected so that a typo in a security-relevant option is never silently ignored.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use argon2::password_hash::phc::PasswordHash;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub brute_force: BruteForce,
    #[serde(default, rename = "user")]
    pub users: Vec<UserConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Addresses to listen on, e.g. ["0.0.0.0:8443", "[::]:8443"].
    pub listen: Vec<SocketAddr>,
    /// The only directory that is served. Nothing outside it is reachable.
    pub root: PathBuf,
    #[serde(default = "default_realm")]
    pub realm: String,
    /// Removed in favour of `[tls] enabled = false`; only kept to explain that.
    #[serde(default)]
    allow_plain_http: Option<bool>,
    /// Reverse proxies whose X-Forwarded-For header is trusted.
    #[serde(default)]
    pub trusted_proxies: Vec<IpAddr>,
    /// Confine the process with Landlock to the root directory (Linux >= 5.13).
    #[serde(default = "yes")]
    pub landlock: bool,
    /// Refuse to start if Landlock cannot be fully enforced.
    #[serde(default)]
    pub require_landlock: bool,
    /// Hide symbolic links (they can never point outside the root anyway).
    #[serde(default = "yes")]
    pub hide_symlinks: bool,
    #[serde(default = "yes")]
    pub access_log: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// `false` serves plain HTTP: for trusted networks or behind a TLS proxy.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// PEM certificate chain. A leading "$CREDENTIALS_DIRECTORY/" is expanded
    /// (systemd LoadCredential=). Required when enabled.
    pub cert: Option<PathBuf>,
    /// PEM private key. Required when enabled.
    pub key: Option<PathBuf>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    pub max_connections: usize,
    pub max_connections_per_ip: usize,
    pub tls_handshake_timeout_secs: u64,
    pub header_read_timeout_secs: u64,
    /// A connection on which no byte moves in either direction for this long is closed.
    pub idle_timeout_secs: u64,
    /// Maximum size of a single file written via PUT. 0 = unlimited.
    pub max_upload_bytes: u64,
    /// Maximum size of a non-PUT request body (XML for PROPFIND, LOCK, ...).
    pub max_xml_body_bytes: u64,
    /// Maximum number of concurrent password hash verifications.
    pub max_concurrent_hash_checks: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_connections: 512,
            max_connections_per_ip: 64,
            tls_handshake_timeout_secs: 10,
            header_read_timeout_secs: 20,
            idle_timeout_secs: 300,
            max_upload_bytes: 0,
            max_xml_body_bytes: 1024 * 1024,
            max_concurrent_hash_checks: 4,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct BruteForce {
    /// Failed logins from one IP (IPv6: one /64) before it is banned.
    pub max_failures_per_ip: u32,
    pub ip_window_secs: u64,
    pub ip_ban_secs: u64,
    /// Failed logins for one account (from any IP) before password checks for
    /// it are suspended. Clients that already authenticated recently keep working.
    /// 0 disables the per-account lock.
    pub max_failures_per_user: u32,
    pub user_window_secs: u64,
    pub user_lock_secs: u64,
    /// Every failed attempt is answered only after this delay.
    pub failure_delay_ms: u64,
    /// How long a successful login is remembered (keyed hash, in memory) so that
    /// the expensive Argon2 check doesn't run on every request. 0 disables it.
    pub auth_cache_secs: u64,
}

impl Default for BruteForce {
    fn default() -> Self {
        BruteForce {
            max_failures_per_ip: 5,
            ip_window_secs: 900,
            ip_ban_secs: 3600,
            max_failures_per_user: 20,
            user_window_secs: 900,
            user_lock_secs: 900,
            failure_delay_ms: 1000,
            auth_cache_secs: 300,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserConfig {
    pub name: String,
    /// Argon2 PHC string, produced by `safedav hash-password`.
    pub password_hash: String,
}

fn default_realm() -> String {
    "WebDAV".to_string()
}

fn yes() -> bool {
    true
}

pub fn valid_username(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'))
}

/// Expand a leading `$CREDENTIALS_DIRECTORY/` (set by systemd for LoadCredential=).
pub fn expand_credentials_path(p: &Path) -> Result<PathBuf, String> {
    const PREFIX: &str = "$CREDENTIALS_DIRECTORY/";
    match p.to_str().and_then(|s| s.strip_prefix(PREFIX)) {
        Some(rest) => {
            let dir = std::env::var_os("CREDENTIALS_DIRECTORY").ok_or_else(|| {
                format!(
                    "{} refers to $CREDENTIALS_DIRECTORY, but it is not set (use LoadCredential= in the systemd unit)",
                    p.display()
                )
            })?;
            Ok(PathBuf::from(dir).join(rest))
        }
        None => Ok(p.to_path_buf()),
    }
}

impl Config {
    /// Certificate and key paths if TLS is enabled (validated: both present).
    pub fn tls_files(&self) -> Option<(&Path, &Path)> {
        match &self.tls {
            Some(TlsConfig {
                enabled: true,
                cert: Some(c),
                key: Some(k),
            }) => Some((c, k)),
            _ => None,
        }
    }

    pub fn tls_enabled(&self) -> bool {
        self.tls_files().is_some()
    }

    pub fn load(path: &Path) -> Result<(Config, Vec<String>), String> {
        let mut warnings = Vec::new();
        let meta = std::fs::metadata(path)
            .map_err(|e| format!("cannot read config {}: {e}", path.display()))?;
        if !meta.is_file() {
            return Err(format!("{} is not a regular file", path.display()));
        }
        let mode = meta.mode();
        if mode & 0o022 != 0 {
            return Err(format!(
                "config {} is writable by group or others (mode {:o}); fix with: chmod 640",
                path.display(),
                mode & 0o7777
            ));
        }
        if mode & 0o004 != 0 {
            warnings.push(format!(
                "config {} is world-readable (mode {:o}); it contains password hashes, consider chmod 640",
                path.display(),
                mode & 0o7777
            ));
        }
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read config {}: {e}", path.display()))?;
        let cfg = Config::parse(&text).map_err(|e| format!("config {}: {e}", path.display()))?;
        cfg.validate(&mut warnings)?;
        Ok((cfg, warnings))
    }

    fn parse(text: &str) -> Result<Config, String> {
        toml::from_str(text).map_err(|e| format!("invalid: {e}"))
    }

    fn validate(&self, warnings: &mut Vec<String>) -> Result<(), String> {
        let s = &self.server;
        if s.listen.is_empty() {
            return Err("server.listen must contain at least one address".into());
        }
        if !s.root.is_absolute() {
            return Err("server.root must be an absolute path".into());
        }
        let rmeta = std::fs::metadata(&s.root)
            .map_err(|e| format!("server.root {}: {e}", s.root.display()))?;
        if !rmeta.is_dir() {
            return Err(format!(
                "server.root {} is not a directory",
                s.root.display()
            ));
        }
        if rmeta.mode() & 0o002 != 0 {
            warnings.push(format!(
                "server.root {} is world-writable; local users could plant files",
                s.root.display()
            ));
        }
        if s.realm.is_empty()
            || s.realm.len() > 64
            || !s
                .realm
                .bytes()
                .all(|b| (0x20..0x7f).contains(&b) && b != b'"' && b != b'\\')
        {
            return Err("server.realm must be 1-64 printable ASCII characters without quotes or backslashes".into());
        }
        if s.allow_plain_http.is_some() {
            return Err(
                "server.allow_plain_http was replaced: to serve plain HTTP, \
                 set `enabled = false` in the [tls] section"
                    .into(),
            );
        }
        match &self.tls {
            None => {
                return Err(
                    "missing [tls] section: set cert and key, or `enabled = false` \
                     to serve plain HTTP"
                        .into(),
                );
            }
            Some(t) if t.enabled => {
                if t.cert.is_none() || t.key.is_none() {
                    return Err("[tls] enabled = true needs both cert and key \
                         (or set enabled = false to serve plain HTTP)"
                        .into());
                }
            }
            Some(_) => {
                if s.listen.iter().any(|a| !a.ip().is_loopback()) {
                    warnings.push(
                        "TLS is disabled: passwords and files cross the network unencrypted; \
                         use this only in a trusted network or behind a TLS reverse proxy"
                            .into(),
                    );
                }
            }
        }
        if !s.trusted_proxies.is_empty() && self.tls_enabled() {
            warnings.push("server.trusted_proxies is set while TLS is terminated here".into());
        }

        let l = &self.limits;
        if l.max_connections == 0 || l.max_connections_per_ip == 0 {
            return Err("limits.max_connections and max_connections_per_ip must be > 0".into());
        }
        if l.tls_handshake_timeout_secs == 0
            || l.header_read_timeout_secs == 0
            || l.idle_timeout_secs == 0
        {
            return Err("limits: timeouts must be > 0".into());
        }
        if l.max_concurrent_hash_checks == 0 {
            return Err("limits.max_concurrent_hash_checks must be > 0".into());
        }
        if l.max_xml_body_bytes < 4096 {
            return Err("limits.max_xml_body_bytes must be at least 4096".into());
        }

        let b = &self.brute_force;
        if b.max_failures_per_ip == 0 {
            return Err("brute_force.max_failures_per_ip must be > 0".into());
        }
        if b.ip_window_secs == 0 || b.ip_ban_secs == 0 {
            return Err("brute_force.ip_window_secs and ip_ban_secs must be > 0".into());
        }
        if b.max_failures_per_user > 0 && (b.user_window_secs == 0 || b.user_lock_secs == 0) {
            return Err("brute_force.user_window_secs and user_lock_secs must be > 0".into());
        }
        if b.failure_delay_ms > 10_000 {
            return Err("brute_force.failure_delay_ms must be <= 10000".into());
        }

        if self.users.is_empty() {
            return Err("no [[user]] entries: add at least one account".into());
        }
        let mut seen = HashSet::new();
        for u in &self.users {
            if !valid_username(&u.name) {
                return Err(format!(
                    "invalid user name {:?}: use 1-64 characters from A-Z a-z 0-9 . _ - @",
                    u.name
                ));
            }
            if !seen.insert(u.name.as_str()) {
                return Err(format!("duplicate user {:?}", u.name));
            }
            let h = PasswordHash::new(&u.password_hash).map_err(|e| {
                format!(
                    "user {:?}: password_hash is not a valid PHC string ({e}); generate one with `safedav hash-password`",
                    u.name
                )
            })?;
            if h.algorithm.as_str() != "argon2id" {
                return Err(format!(
                    "user {:?}: only argon2id hashes are accepted (got {})",
                    u.name,
                    h.algorithm.as_str()
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "$argon2id$v=19$m=1024,t=1,p=1$c2FsdHNhbHQ$8VSi4zyhJ+QqAaQf+PJRVQ";

    fn check(tls_section: &str, listen: &str) -> Result<Vec<String>, String> {
        let root = std::env::temp_dir().join(format!("safedav-cfg-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
        let text = format!(
            "[server]\nlisten = [\"{listen}\"]\nroot = {root:?}\n{tls_section}\n\
             [[user]]\nname = \"alice\"\npassword_hash = \"{HASH}\"\n"
        );
        let cfg = Config::parse(&text)?;
        let mut w = Vec::new();
        cfg.validate(&mut w)?;
        Ok(w)
    }

    #[test]
    fn tls_enabled_needs_cert_and_key() {
        assert!(
            check("[tls]\ncert = \"/c\"\nkey = \"/k\"", "0.0.0.0:1")
                .unwrap()
                .is_empty()
        );
        assert!(check("[tls]\ncert = \"/c\"", "0.0.0.0:1").is_err());
        assert!(check("[tls]\nenabled = true", "0.0.0.0:1").is_err());
        assert!(
            check("", "0.0.0.0:1").is_err(),
            "missing [tls] must not mean plain HTTP"
        );
    }

    #[test]
    fn tls_can_be_disabled() {
        let w = check("[tls]\nenabled = false", "0.0.0.0:1").unwrap();
        assert!(w.iter().any(|m| m.contains("unencrypted")));
        // cert/key may stay in place while disabled
        assert!(
            check(
                "[tls]\nenabled = false\ncert = \"/c\"\nkey = \"/k\"",
                "0.0.0.0:1"
            )
            .is_ok()
        );
        // loopback only: no warning
        assert!(
            check("[tls]\nenabled = false", "127.0.0.1:1")
                .unwrap()
                .is_empty()
        );
        let text = format!(
            "[server]\nlisten = [\"127.0.0.1:1\"]\nroot = \"/\"\n[tls]\nenabled = false\n\
             [[user]]\nname = \"a\"\npassword_hash = \"{HASH}\"\n"
        );
        let cfg = Config::parse(&text).unwrap();
        assert!(!cfg.tls_enabled());
        assert!(cfg.tls_files().is_none());
    }

    #[test]
    fn old_plain_http_switch_explains_itself() {
        let text = format!(
            "[server]\nlisten = [\"127.0.0.1:1\"]\nroot = \"/\"\nallow_plain_http = true\n\
             [tls]\nenabled = false\n[[user]]\nname = \"a\"\npassword_hash = \"{HASH}\"\n"
        );
        let err = Config::parse(&text)
            .unwrap()
            .validate(&mut Vec::new())
            .unwrap_err();
        assert!(err.contains("enabled = false"), "{err}");
    }
}
