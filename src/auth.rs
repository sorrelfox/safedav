//! HTTP Basic authentication with brute-force protection.
//!
//! * Passwords are stored only as Argon2id hashes and checked in constant time.
//! * Unknown user names cost exactly as much as known ones (dummy hash), so
//!   accounts cannot be enumerated by timing.
//! * Failed attempts are counted per client IP (IPv6 per /64) and per account.
//!   Banned IPs are refused before any password check runs.
//! * Every failure is answered only after a fixed delay.
//! * Argon2 checks run on a bounded number of blocking threads so a flood of
//!   login attempts cannot exhaust CPU or memory.
//! * A successful login is remembered for a short time as a keyed BLAKE3 hash
//!   (random per-process key) so the expensive check doesn't run on every request.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use tokio::sync::Semaphore;

use crate::config::{BruteForce, UserConfig, valid_username};

const MAX_TRACKED: usize = 200_000;
const MAX_CREDENTIAL_LEN: usize = 4096;

pub enum AuthOutcome {
    /// Authenticated as this user.
    Ok(String),
    /// No credentials were sent: answer with a 401 challenge, not counted as failure.
    Missing,
    /// Wrong credentials (already delayed and counted).
    Failed,
    /// The client address is banned; no credential check was performed.
    Banned(Duration),
}

#[derive(Default)]
struct Counter {
    window_start: Option<Instant>,
    failures: u32,
    blocked_until: Option<Instant>,
}

impl Counter {
    fn blocked(&self, now: Instant) -> Option<Duration> {
        self.blocked_until
            .filter(|&t| t > now)
            .map(|t| t.saturating_duration_since(now))
    }

    /// Records a failure, returns true if this failure triggered a block.
    fn fail(&mut self, now: Instant, window: Duration, max: u32, block: Duration) -> bool {
        match self.window_start {
            Some(start) if now.duration_since(start) < window => self.failures += 1,
            _ => {
                self.window_start = Some(now);
                self.failures = 1;
            }
        }
        if self.failures >= max {
            self.blocked_until = Some(now + block);
            self.window_start = None;
            self.failures = 0;
            return true;
        }
        false
    }

    fn expired(&self, now: Instant, window: Duration) -> bool {
        self.blocked(now).is_none()
            && self
                .window_start
                .is_none_or(|s| now.duration_since(s) >= window)
    }
}

struct Tracker {
    ips: HashMap<IpAddr, Counter>,
    users: HashMap<String, Counter>,
}

pub struct Authenticator {
    users: HashMap<String, PasswordHash>,
    dummy: PasswordHash,
    cache_key: [u8; 32],
    /// (user, client key) -> keyed hash of the password that worked, last use.
    cache: Mutex<HashMap<(String, IpAddr), (blake3::Hash, Instant)>>,
    tracker: Mutex<Tracker>,
    hash_slots: Arc<Semaphore>,
    bf: BruteForceSettings,
}

struct BruteForceSettings {
    ip_max: u32,
    ip_window: Duration,
    ip_ban: Duration,
    user_max: u32,
    user_window: Duration,
    user_lock: Duration,
    delay: Duration,
    cache_ttl: Duration,
}

/// Collapse an address to the unit that is tracked: IPv4 address or IPv6 /64.
pub fn client_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let bits = u128::from(v6) & !((1u128 << 64) - 1);
            IpAddr::V6(bits.into())
        }
    }
}

/// Parse an `Authorization: Basic ...` header. Returns None if it is malformed.
fn parse_basic(value: &[u8]) -> Option<(String, Vec<u8>)> {
    if value.len() > MAX_CREDENTIAL_LEN {
        return None;
    }
    let s = std::str::from_utf8(value).ok()?.trim();
    let (scheme, b64) = s.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .ok()?;
    let colon = raw.iter().position(|&b| b == b':')?;
    let user = String::from_utf8(raw[..colon].to_vec()).ok()?;
    let pass = raw[colon + 1..].to_vec();
    Some((user, pass))
}

/// Make a user-supplied string safe for one log line.
pub fn log_safe(s: &str, max: usize) -> String {
    let mut out: String = s.chars().take(max).flat_map(char::escape_default).collect();
    if s.chars().count() > max {
        out.push('…');
    }
    out
}

impl Authenticator {
    pub fn new(users: &[UserConfig], bf: &BruteForce, hash_checks: usize) -> Result<Self, String> {
        let mut map = HashMap::new();
        for u in users {
            let h = PasswordHash::new(&u.password_hash)
                .map_err(|e| format!("user {:?}: {e}", u.name))?;
            map.insert(u.name.clone(), h);
        }

        // A hash of a random password, with the same cost parameters as a real
        // account, verified when an unknown user name is presented.
        let params = map
            .values()
            .next()
            .and_then(|h| Params::try_from(h).ok())
            .unwrap_or_default();
        let mut random = [0u8; 32];
        getrandom::fill(&mut random).map_err(|e| format!("getrandom: {e}"))?;
        let dummy: PasswordHash = Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password(&random)
            .map_err(|e| format!("cannot create dummy hash: {e}"))?;

        let mut cache_key = [0u8; 32];
        getrandom::fill(&mut cache_key).map_err(|e| format!("getrandom: {e}"))?;

        Ok(Authenticator {
            users: map,
            dummy,
            cache_key,
            cache: Mutex::new(HashMap::new()),
            tracker: Mutex::new(Tracker {
                ips: HashMap::new(),
                users: HashMap::new(),
            }),
            hash_slots: Arc::new(Semaphore::new(hash_checks)),
            bf: BruteForceSettings {
                ip_max: bf.max_failures_per_ip,
                ip_window: Duration::from_secs(bf.ip_window_secs),
                ip_ban: Duration::from_secs(bf.ip_ban_secs),
                user_max: bf.max_failures_per_user,
                user_window: Duration::from_secs(bf.user_window_secs),
                user_lock: Duration::from_secs(bf.user_lock_secs),
                delay: Duration::from_millis(bf.failure_delay_ms),
                cache_ttl: Duration::from_secs(bf.auth_cache_secs),
            },
        })
    }

    fn cache_tag(&self, user: &str, pass: &[u8]) -> blake3::Hash {
        let mut h = blake3::Hasher::new_keyed(&self.cache_key);
        h.update(&(user.len() as u64).to_le_bytes());
        h.update(user.as_bytes());
        h.update(pass);
        h.finalize()
    }

    /// Returns the remaining ban time if the client is banned.
    pub fn ip_banned(&self, ip: IpAddr) -> Option<Duration> {
        let now = Instant::now();
        let t = self.tracker.lock().unwrap();
        t.ips.get(&client_key(ip)).and_then(|c| c.blocked(now))
    }

    pub async fn authenticate(&self, ip: IpAddr, header: Option<&[u8]>) -> AuthOutcome {
        if let Some(left) = self.ip_banned(ip) {
            return AuthOutcome::Banned(left);
        }
        let Some(header) = header else {
            return AuthOutcome::Missing;
        };
        let Some((user, pass)) = parse_basic(header) else {
            tracing::warn!(client = %ip, "auth failure: malformed Authorization header");
            return self.fail(ip, None).await;
        };

        let tag = self.cache_tag(&user, &pass);
        if !self.bf.cache_ttl.is_zero() {
            let mut cache = self.cache.lock().unwrap();
            // Entries are bound to the client address, so the cache can never be
            // used by anyone else to test guesses cheaply or to bypass a lock.
            if let Some((cached, at)) = cache.get_mut(&(user.clone(), client_key(ip))) {
                // blake3::Hash equality is constant-time. Active clients keep
                // their entry alive (sliding expiry), so they keep working even
                // while the account is locked against new password checks.
                if at.elapsed() < self.bf.cache_ttl && *cached == tag {
                    *at = Instant::now();
                    return AuthOutcome::Ok(user);
                }
            }
        }

        let known = valid_username(&user) && self.users.contains_key(&user);
        if known && self.bf.user_max > 0 {
            let now = Instant::now();
            let locked = {
                let t = self.tracker.lock().unwrap();
                t.users.get(&user).and_then(|c| c.blocked(now)).is_some()
            };
            if locked {
                tracing::warn!(client = %ip, user = %log_safe(&user, 64), "auth refused: account temporarily locked");
                // Same cost as any other attempt, so a lock doesn't reveal that the account exists.
                self.check(self.dummy.clone(), pass).await;
                return self.fail(ip, None).await;
            }
        }

        let ok = self.verify(&user, pass).await;
        if ok {
            if !self.bf.cache_ttl.is_zero() {
                let mut cache = self.cache.lock().unwrap();
                if cache.len() < MAX_TRACKED {
                    cache.insert((user.clone(), client_key(ip)), (tag, Instant::now()));
                }
            }
            AuthOutcome::Ok(user)
        } else {
            tracing::warn!(client = %ip, user = %log_safe(&user, 64), "auth failure: bad credentials");
            self.fail(ip, known.then_some(user)).await
        }
    }

    async fn verify(&self, user: &str, pass: Vec<u8>) -> bool {
        match self.users.get(user) {
            Some(h) => self.check(h.clone(), pass).await,
            None => {
                self.check(self.dummy.clone(), pass).await;
                false
            }
        }
    }

    /// Argon2 verification on a bounded number of blocking threads.
    async fn check(&self, hash: PasswordHash, pass: Vec<u8>) -> bool {
        let Ok(_permit) = self.hash_slots.clone().acquire_owned().await else {
            return false;
        };
        tokio::task::spawn_blocking(move || Argon2::default().verify_password(&pass, &hash).is_ok())
            .await
            .unwrap_or(false)
    }

    async fn fail(&self, ip: IpAddr, user: Option<String>) -> AuthOutcome {
        let now = Instant::now();
        {
            let mut t = self.tracker.lock().unwrap();
            let key = client_key(ip);
            if t.ips.len() < MAX_TRACKED || t.ips.contains_key(&key) {
                let c = t.ips.entry(key).or_default();
                if c.fail(now, self.bf.ip_window, self.bf.ip_max, self.bf.ip_ban) {
                    tracing::warn!(client = %ip, ban_secs = self.bf.ip_ban.as_secs(), "client banned after repeated auth failures");
                }
            }
            if let (Some(user), true) = (user, self.bf.user_max > 0) {
                let c = t.users.entry(user.clone()).or_default();
                if c.fail(
                    now,
                    self.bf.user_window,
                    self.bf.user_max,
                    self.bf.user_lock,
                ) {
                    tracing::warn!(user = %log_safe(&user, 64), lock_secs = self.bf.user_lock.as_secs(), "account locked after repeated auth failures");
                }
            }
        }
        tokio::time::sleep(self.bf.delay).await;
        AuthOutcome::Failed
    }

    /// Drop expired tracking entries; called periodically.
    pub fn cleanup(&self) {
        let now = Instant::now();
        {
            let mut t = self.tracker.lock().unwrap();
            let (iw, uw) = (self.bf.ip_window, self.bf.user_window);
            t.ips.retain(|_, c| !c.expired(now, iw));
            t.users.retain(|_, c| !c.expired(now, uw));
        }
        let ttl = self.bf.cache_ttl;
        self.cache
            .lock()
            .unwrap()
            .retain(|_, (_, at)| at.elapsed() < ttl);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auth(bf: BruteForce) -> Authenticator {
        let hash = Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            Params::new(1024, 1, 1, None).unwrap(),
        )
        .hash_password(b"correct horse")
        .unwrap()
        .to_string();
        let users = vec![UserConfig {
            name: "alice".into(),
            password_hash: hash,
        }];
        Authenticator::new(&users, &bf, 2).unwrap()
    }

    fn basic(u: &str, p: &str) -> Vec<u8> {
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"))
        )
        .into_bytes()
    }

    fn fast() -> BruteForce {
        BruteForce {
            failure_delay_ms: 0,
            max_failures_per_ip: 3,
            max_failures_per_user: 5,
            ..Default::default()
        }
    }

    #[test]
    fn ipv6_is_grouped_per_64() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:bbbb::9".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(client_key(a), client_key(b));
        assert_ne!(client_key(a), client_key(c));
        let mapped: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
        assert_eq!(client_key(mapped), "192.0.2.1".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn parses_basic() {
        assert_eq!(
            parse_basic(&basic("bob", "a:b")),
            Some(("bob".into(), b"a:b".to_vec()))
        );
        assert_eq!(parse_basic(b"Bearer xyz"), None);
        assert_eq!(parse_basic(b"Basic !!!"), None);
        assert_eq!(parse_basic(b"Basic Ym9i"), None); // no colon
    }

    #[tokio::test]
    async fn good_and_bad_passwords() {
        let a = auth(fast());
        let ip: IpAddr = "192.0.2.10".parse().unwrap();
        assert!(matches!(
            a.authenticate(ip, None).await,
            AuthOutcome::Missing
        ));
        assert!(matches!(
            a.authenticate(ip, Some(&basic("alice", "correct horse"))).await,
            AuthOutcome::Ok(u) if u == "alice"
        ));
        // cached path
        assert!(matches!(
            a.authenticate(ip, Some(&basic("alice", "correct horse")))
                .await,
            AuthOutcome::Ok(_)
        ));
        assert!(matches!(
            a.authenticate(ip, Some(&basic("alice", "wrong"))).await,
            AuthOutcome::Failed
        ));
        assert!(matches!(
            a.authenticate(ip, Some(&basic("mallory", "correct horse")))
                .await,
            AuthOutcome::Failed
        ));
    }

    #[tokio::test]
    async fn ip_gets_banned() {
        let a = auth(fast());
        let ip: IpAddr = "192.0.2.20".parse().unwrap();
        for _ in 0..3 {
            assert!(matches!(
                a.authenticate(ip, Some(&basic("alice", "nope"))).await,
                AuthOutcome::Failed
            ));
        }
        // Even the right password is refused now, without being checked.
        assert!(matches!(
            a.authenticate(ip, Some(&basic("alice", "correct horse")))
                .await,
            AuthOutcome::Banned(_)
        ));
        let other: IpAddr = "192.0.2.21".parse().unwrap();
        assert!(matches!(
            a.authenticate(other, Some(&basic("alice", "correct horse")))
                .await,
            AuthOutcome::Ok(_)
        ));
    }

    #[tokio::test]
    async fn account_lock_spares_cached_sessions() {
        let a = auth(fast());
        let good: IpAddr = "198.51.100.1".parse().unwrap();
        assert!(matches!(
            a.authenticate(good, Some(&basic("alice", "correct horse")))
                .await,
            AuthOutcome::Ok(_)
        ));
        // Distributed attack: 5 IPs, one failure each, locks the account.
        for i in 0..5 {
            let ip: IpAddr = format!("203.0.113.{i}").parse().unwrap();
            a.authenticate(ip, Some(&basic("alice", "guess"))).await;
        }
        // The already-authenticated client keeps working ...
        assert!(matches!(
            a.authenticate(good, Some(&basic("alice", "correct horse")))
                .await,
            AuthOutcome::Ok(_)
        ));
        // ... but new password checks for the account are suspended.
        let fresh: IpAddr = "198.51.100.2".parse().unwrap();
        assert!(matches!(
            a.authenticate(fresh, Some(&basic("alice", "correct horse")))
                .await,
            AuthOutcome::Failed
        ));
    }
}
