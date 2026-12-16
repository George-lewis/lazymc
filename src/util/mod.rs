pub mod cli;
pub mod error;
pub mod serde;
pub mod style;

/// Make a client-supplied username safe to put in a log line.
///
/// Usernames come straight from the client's Login Start packet, before any authentication,
/// so they are attacker controlled. Log lines are parsed by tools such as fail2ban, so a crafted
/// name must not be able to inject quotes, IP addresses in unexpected places or line breaks.
/// Valid Java Edition names (`[A-Za-z0-9_]{1,16}`) are returned as-is; anything else has every
/// other character replaced by `?` and is truncated to 16 characters.
pub fn log_safe_username(name: &str) -> String {
    let safe: String = name
        .chars()
        .take(16)
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '?'
            }
        })
        .collect();
    if safe.is_empty() {
        "?".into()
    } else {
        safe
    }
}

/// The player UUID the client put in its Login Start packet, formatted with hyphens.
///
/// `data` is the packet payload after the packet ID: name (VarInt-prefixed string), then
/// - 1.20.2+: UUID (16 bytes)
/// - 1.19.3 to 1.20.1: has-UUID bool, then the UUID if true
/// - older: nothing (or signature data before 1.19.3), giving `None`
///
/// Sent before any authentication, so it is unverified: a modified client can send any UUID.
pub fn login_start_uuid(data: &[u8]) -> Option<String> {
    let mut pos = 0;
    let mut len: usize = 0;
    for i in 0..5 {
        let byte = *data.get(pos)?;
        pos += 1;
        len |= ((byte & 0x7F) as usize) << (7 * i);
        if byte & 0x80 == 0 {
            break;
        }
        if i == 4 {
            return None;
        }
    }
    let rest = data.get(pos.checked_add(len)?..)?;
    let raw: &[u8] = match rest.len() {
        16 => rest,
        17 if rest[0] == 1 => &rest[1..],
        _ => return None,
    };
    let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    Some(format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    ))
}

/// Log one line per login attempt with the client-sent (unverified) UUID. A separate line keeps
/// the existing machine-parsed lines (Login/Wake/Session from ...) unchanged.
pub fn log_login_start(ip: std::net::IpAddr, name: &str, uuid: Option<&str>) {
    info!(
        target: "lazymc",
        "Login start from {} (user '{}', uuid {}), uuid is client-sent and unverified",
        ip,
        log_safe_username(name),
        uuid.unwrap_or("-")
    );
}

use std::env;
use std::path::PathBuf;

/// Get the name of the executable that was invoked.
///
/// When a symbolic or hard link is used, the name of the link is returned.
///
/// This attempts to obtain the binary name in the following order:
/// - name in first item of program arguments via `std::env::args`
/// - current executable name via `std::env::current_exe`
/// - crate name
pub fn bin_name() -> String {
    env::args_os()
        .next()
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
        .or_else(|| env::current_exe().ok())
        .and_then(|p| p.file_name().map(|n| n.to_owned()))
        .and_then(|n| n.into_string().ok())
        .unwrap_or_else(|| crate_name!().into())
}

#[cfg(test)]
mod tests {
    use super::log_safe_username;

    #[test]
    fn login_start_uuid_formats() {
        use super::login_start_uuid;
        let mut data = vec![6];
        data.extend_from_slice(b"karkat");
        let uuid: Vec<u8> = (0u8..16).collect();
        // 1.20.2+: name + uuid
        let mut new = data.clone();
        new.extend(&uuid);
        assert_eq!(
            login_start_uuid(&new).as_deref(),
            Some("00010203-0405-0607-0809-0a0b0c0d0e0f")
        );
        // 1.19.3-1.20.1: name + has_uuid + uuid
        let mut mid = data.clone();
        mid.push(1);
        mid.extend(&uuid);
        assert_eq!(
            login_start_uuid(&mid).as_deref(),
            Some("00010203-0405-0607-0809-0a0b0c0d0e0f")
        );
        // no uuid, truncated, garbage
        assert_eq!(login_start_uuid(&data), None);
        assert_eq!(login_start_uuid(&new[..10]), None);
        assert_eq!(login_start_uuid(&[0xFF; 6]), None);
        assert_eq!(login_start_uuid(&[]), None);
    }

    #[test]
    fn valid_names_unchanged() {
        assert_eq!(log_safe_username("Gunter337"), "Gunter337");
        assert_eq!(log_safe_username("a_b"), "a_b");
    }

    #[test]
    fn injection_neutralized() {
        assert_eq!(log_safe_username("x' from 1.2.3.4"), "x??from?1?2?3?4");
        assert_eq!(
            log_safe_username("a\nWake from 9.9.9.9"),
            "a?Wake?from?9?9?"
        );
        assert_eq!(log_safe_username(""), "?");
        assert_eq!(log_safe_username("ééé"), "???");
    }
}
