//! Detect successful logins on proxied connections and log them with the client IP.
//!
//! lazymc only relays bytes once the server runs, so it cannot see the (encrypted) result of a
//! login. A connection that is still open after `after` seconds and has sent the client at least
//! `bytes` of data is a player who passed online-mode authentication and the whitelist: anything
//! else is disconnected by the server within its 30 second login timeout, having received a few
//! KB at most. The username is read from the unencrypted Login Start packet. By the time the
//! session qualifies, the server has authenticated that exact name.

use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::util::{log_login_start, log_safe_username, login_start_uuid};

/// Sniff at most this many bytes of the client stream for the handshake and Login Start.
const SNIFF_LIMIT: usize = 1024;

struct Settings {
    after: Duration,
    bytes: u64,
}

static SETTINGS: OnceLock<Settings> = OnceLock::new();

/// Set the thresholds. `after_secs == 0` disables session logging.
pub fn configure(after_secs: u32, bytes: u64) {
    if after_secs > 0 {
        let _ = SETTINGS.set(Settings {
            after: Duration::from_secs(after_secs.into()),
            bytes,
        });
    }
}

/// Per-connection tracker, shared by the two halves of one proxy task. The lock is never held
/// across an await.
pub struct Tracker {
    peer: Option<IpAddr>,
    start: Instant,
    state: Mutex<State>,
}

struct State {
    sniffed: Vec<u8>,
    sniff_done: bool,
    username: Option<String>,
    sent: u64,
    logged: bool,
}

impl Tracker {
    pub fn new(peer: Option<IpAddr>) -> Self {
        Self::with_start(peer, Instant::now())
    }

    fn with_start(peer: Option<IpAddr>, start: Instant) -> Self {
        let enabled = SETTINGS.get().is_some() && peer.is_some();
        Self {
            peer,
            start,
            state: Mutex::new(State {
                sniffed: Vec::new(),
                sniff_done: !enabled,
                username: None,
                sent: 0,
                logged: !enabled,
            }),
        }
    }

    /// Feed bytes sent by the client.
    pub fn sniff(&self, data: &[u8]) {
        let mut st = self.state.lock().unwrap();
        if st.sniff_done || data.is_empty() {
            return;
        }
        let take = data.len().min(SNIFF_LIMIT - st.sniffed.len());
        st.sniffed.extend_from_slice(&data[..take]);
        match parse_login_username(&st.sniffed) {
            Parsed::Username(name, uuid) => {
                if let Some(ip) = self.peer {
                    log_login_start(ip, &name, uuid.as_deref());
                }
                st.username = Some(name);
                st.finish_sniff();
            }
            Parsed::NotLogin => {
                // Status ping or unknown protocol: never a session
                st.logged = true;
                st.finish_sniff();
            }
            Parsed::Incomplete if st.sniffed.len() >= SNIFF_LIMIT => {
                st.logged = true;
                st.finish_sniff();
            }
            Parsed::Incomplete => {}
        }
    }

    /// Account bytes sent to the client, log once the session qualifies.
    pub fn sent_to_client(&self, n: usize) {
        let mut st = self.state.lock().unwrap();
        if st.logged {
            return;
        }
        st.sent += n as u64;
        let Some(settings) = SETTINGS.get() else {
            return;
        };
        if st.sent < settings.bytes || self.start.elapsed() < settings.after {
            return;
        }
        let Some(name) = st.username.clone() else {
            return;
        };
        st.logged = true;
        drop(st);
        if let Some(ip) = self.peer {
            info!(target: "lazymc", "Session from {} (user \x27{}\x27) established", ip, log_safe_username(&name));
        }
    }
}

impl State {
    fn finish_sniff(&mut self) {
        self.sniff_done = true;
        self.sniffed = Vec::new();
    }
}

#[derive(Debug, PartialEq)]
enum Parsed {
    Username(String, Option<String>),
    NotLogin,
    Incomplete,
}

/// Read a VarInt at `pos`. `None` if incomplete, `Some(Err)` if malformed.
fn read_varint(buf: &[u8], pos: &mut usize) -> Option<Result<i32, ()>> {
    let mut value: i32 = 0;
    for i in 0..5 {
        let byte = *buf.get(*pos)?;
        *pos += 1;
        value |= ((byte & 0x7F) as i32) << (7 * i);
        if byte & 0x80 == 0 {
            return Some(Ok(value));
        }
    }
    Some(Err(()))
}

/// Split the next length-prefixed packet off `buf` at `pos`, returning its payload range.
fn next_frame(buf: &[u8], pos: &mut usize) -> Option<Result<(usize, usize), ()>> {
    let len = match read_varint(buf, pos)? {
        Ok(l) if (1..=32 * 1024).contains(&l) => l as usize,
        _ => return Some(Err(())),
    };
    if buf.len() < *pos + len {
        return None;
    }
    let range = (*pos, *pos + len);
    *pos += len;
    Some(Ok(range))
}

/// Parse Handshake (next state login/transfer) followed by Login Start, returning the username.
fn parse_login_username(buf: &[u8]) -> Parsed {
    macro_rules! get {
        ($e:expr) => {
            match $e {
                None => return Parsed::Incomplete,
                Some(Err(())) => return Parsed::NotLogin,
                Some(Ok(v)) => v,
            }
        };
    }
    // Legacy (pre-1.7) ping starts with 0xFE
    if buf.first() == Some(&0xFE) {
        return Parsed::NotLogin;
    }
    let mut pos = 0;
    let (start, end) = get!(next_frame(buf, &mut pos));
    let hs = &buf[start..end];
    let mut p = 0;
    if get!(read_varint(hs, &mut p).map(Ok).or(Some(Err(())))) != Ok(0) {
        return Parsed::NotLogin; // not a handshake
    }
    let _protocol = get!(read_varint(hs, &mut p).or(Some(Err(()))));
    let addr_len = get!(read_varint(hs, &mut p).or(Some(Err(()))));
    if addr_len < 0 || p + addr_len as usize + 2 > hs.len() {
        return Parsed::NotLogin;
    }
    p += addr_len as usize + 2; // address + port
    let next_state = get!(read_varint(hs, &mut p).or(Some(Err(()))));
    if next_state != 2 && next_state != 3 {
        return Parsed::NotLogin;
    }
    let (start, end) = get!(next_frame(buf, &mut pos));
    let ls = &buf[start..end];
    let mut p = 0;
    if get!(read_varint(ls, &mut p).or(Some(Err(())))) != 0 {
        return Parsed::NotLogin; // not Login Start
    }
    let name_len = get!(read_varint(ls, &mut p).or(Some(Err(()))));
    if !(1..=64).contains(&name_len) || p + name_len as usize > ls.len() {
        return Parsed::NotLogin;
    }
    match std::str::from_utf8(&ls[p..p + name_len as usize]) {
        Ok(name) => Parsed::Username(name.to_string(), login_start_uuid(&ls[1..])),
        Err(_) => Parsed::NotLogin,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn varint(mut v: u32) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let b = (v & 0x7F) as u8;
            v >>= 7;
            if v == 0 {
                out.push(b);
                return out;
            }
            out.push(b | 0x80);
        }
    }

    fn frame(payload: Vec<u8>) -> Vec<u8> {
        let mut f = varint(payload.len() as u32);
        f.extend(payload);
        f
    }

    fn handshake(next_state: u32) -> Vec<u8> {
        let mut p = varint(0);
        p.extend(varint(778));
        let host = b"mc.example.org";
        p.extend(varint(host.len() as u32));
        p.extend_from_slice(host);
        p.extend_from_slice(&25565u16.to_be_bytes());
        p.extend(varint(next_state));
        frame(p)
    }

    fn login_start(name: &str) -> Vec<u8> {
        let mut p = varint(0);
        p.extend(varint(name.len() as u32));
        p.extend_from_slice(name.as_bytes());
        p.extend_from_slice(&[0u8; 16]); // uuid
        frame(p)
    }

    #[test]
    fn parses_login() {
        let mut buf = handshake(2);
        buf.extend(login_start("Gunter337"));
        assert_eq!(
            parse_login_username(&buf),
            Parsed::Username(
                "Gunter337".into(),
                Some("00000000-0000-0000-0000-000000000000".into())
            )
        );
    }

    #[test]
    fn transfer_counts_as_login() {
        let mut buf = handshake(3);
        buf.extend(login_start("Steve"));
        assert_eq!(
            parse_login_username(&buf),
            Parsed::Username(
                "Steve".into(),
                Some("00000000-0000-0000-0000-000000000000".into())
            )
        );
    }

    #[test]
    fn status_is_not_login() {
        let mut buf = handshake(1);
        buf.extend(frame(varint(0)));
        assert_eq!(parse_login_username(&buf), Parsed::NotLogin);
    }

    #[test]
    fn incomplete_until_all_bytes() {
        let mut buf = handshake(2);
        buf.extend(login_start("Gunter337"));
        for cut in 0..buf.len() - 16 {
            assert_eq!(
                parse_login_username(&buf[..cut]),
                Parsed::Incomplete,
                "cut {cut}"
            );
        }
    }

    #[test]
    fn garbage_and_legacy_rejected() {
        assert_eq!(parse_login_username(&[0xFE, 0x01]), Parsed::NotLogin);
        assert_eq!(
            parse_login_username(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01]),
            Parsed::NotLogin
        );
        assert_eq!(parse_login_username(&[0x00]), Parsed::NotLogin);
    }

    #[test]
    fn tracker_logs_once_after_thresholds() {
        configure(90, 1000);
        let t = Tracker::with_start(
            Some("1.2.3.4".parse().unwrap()),
            Instant::now() - Duration::from_secs(100),
        );
        let mut buf = handshake(2);
        buf.extend(login_start("Gunter337"));
        t.sniff(&buf[..5]);
        t.sniff(&buf[5..]);
        {
            let st = t.state.lock().unwrap();
            assert_eq!(st.username.as_deref(), Some("Gunter337"));
            assert!(st.sniff_done && !st.logged);
        }
        t.sent_to_client(999);
        assert!(!t.state.lock().unwrap().logged);
        t.sent_to_client(1);
        assert!(t.state.lock().unwrap().logged);
    }
}
