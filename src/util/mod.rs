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
