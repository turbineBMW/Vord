//! Which logins belong to a web page: Bitwarden's URI match rules.
//!
//! The page's address comes from the browser (never from the page itself);
//! deciding is done here, so the extension can't be talked into asking for
//! another site's login.

use crate::vault::{Item, Kind, Uri};
use url::{Host, Url};

/// How a login's URI is compared with a page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rule {
    /// The same registrable domain ("example.co.uk"), or an equivalent one.
    Domain,
    /// The same host and port.
    Host,
    StartsWith,
    Exact,
    Regex,
    Never,
}

impl Rule {
    fn from_number(n: Option<u64>) -> Self {
        match n {
            None | Some(0) => Self::Domain,
            Some(1) => Self::Host,
            Some(2) => Self::StartsWith,
            Some(3) => Self::Exact,
            Some(4) => Self::Regex,
            // 5, and any rule newer than Vord: offer nothing.
            Some(_) => Self::Never,
        }
    }
}

/// A page a login can be for: only the web's own schemes.
pub fn page(address: &str) -> Option<Url> {
    Url::parse(address)
        .ok()
        .filter(|u| matches!(u.scheme(), "http" | "https") && u.host().is_some())
}

/// A login's URI as an address; "example.com" means https.
fn address(uri: &str) -> Option<Url> {
    let uri = uri.trim();
    if uri.contains("://") {
        page(uri)
    } else {
        page(&format!("https://{uri}"))
    }
}

/// What makes two hosts the same site: the registrable domain, by the
/// public suffix list, or the whole host for an IP address or "localhost".
pub fn site(url: &Url) -> Option<String> {
    match url.host()? {
        Host::Domain(host) => {
            let host = host.trim_end_matches('.');
            Some(psl::domain_str(host).unwrap_or(host).to_string())
        }
        ip => Some(ip.to_string()),
    }
}

/// "https://example.com:8443", without the path.
pub fn origin(url: &Url) -> String {
    url.origin().ascii_serialization()
}

/// Whether `uri` is for `page`.
fn uri_matches(uri: &Uri, page: &Url, equivalent: &[Vec<String>]) -> bool {
    match Rule::from_number(uri.rule) {
        Rule::Never => false,
        Rule::Domain => {
            let (Some(a), Some(b)) = (address(&uri.uri).as_ref().and_then(site), site(page)) else {
                return false;
            };
            a == b
                || equivalent
                    .iter()
                    .any(|group| group.contains(&a) && group.contains(&b))
        }
        Rule::Host => address(&uri.uri).is_some_and(|u| {
            u.host() == page.host()
                && (u.port() == page.port()
                    || u.port_or_known_default() == page.port_or_known_default())
        }),
        Rule::StartsWith => !uri.uri.trim().is_empty() && page.as_str().starts_with(uri.uri.trim()),
        Rule::Exact => {
            let wanted = uri.uri.trim();
            // The browser writes "https://example.com/" for what a person
            // saves as "https://example.com".
            page.as_str() == wanted || Url::parse(wanted).is_ok_and(|u| u.as_str() == page.as_str())
        }
        Rule::Regex => regex::RegexBuilder::new(uri.uri.trim())
            .case_insensitive(true)
            .size_limit(1 << 20)
            .build()
            .is_ok_and(|r| !uri.uri.trim().is_empty() && r.is_match(page.as_str())),
    }
}

/// How a login fits a page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fit {
    No,
    /// It's this site's login, but it was saved for https and the page came
    /// over plain http, where anyone on the way could read what's filled.
    Insecure,
    /// The same site, another host.
    Site,
    /// The very host the login names.
    Host,
}

pub fn fit(item: &Item, page: &Url, equivalent: &[Vec<String>]) -> Fit {
    let Some(login) = item
        .login
        .as_ref()
        .filter(|_| item.kind == Kind::Login && !item.deleted)
    else {
        return Fit::No;
    };
    let matching: Vec<&Uri> = login
        .uris
        .iter()
        .filter(|u| uri_matches(u, page, equivalent))
        .collect();
    if matching.is_empty() {
        return Fit::No;
    }
    let https_only = matching
        .iter()
        .all(|u| u.uri.trim().to_lowercase().starts_with("https:"));
    if page.scheme() == "http" && https_only && !is_loopback(page) {
        return Fit::Insecure;
    }
    if matching
        .iter()
        .any(|u| address(&u.uri).is_some_and(|a| a.host() == page.host()))
    {
        Fit::Host
    } else {
        Fit::Site
    }
}

fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(host)) => host == "localhost" || host.ends_with(".localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn matches(uri: &str, rule: Option<u64>, address: &str) -> bool {
        let uri = Uri {
            uri: uri.into(),
            rule,
        };
        let groups = [vec!["google.com".to_string(), "youtube.com".to_string()]];
        page(address).is_some_and(|p| uri_matches(&uri, &p, &groups))
    }

    #[test]
    fn domains() {
        for (uri, address, yes) in [
            (
                "https://github.com/login",
                "https://github.com/session",
                true,
            ),
            ("https://github.com", "https://gist.github.com/x", true),
            ("netflix.com", "https://www.netflix.com/login", true),
            ("https://github.com", "https://github.com.evil.com/", false),
            ("https://github.com", "https://evilgithub.com/", false),
            (
                "https://github.com",
                "https://evil.com/https://github.com",
                false,
            ),
            ("https://github.com", "https://github.com@evil.com/", false),
            // Public suffixes aren't sites, private ones neither.
            ("https://a.co.uk", "https://b.co.uk", false),
            ("https://me.github.io", "https://you.github.io", false),
            (
                "https://accounts.google.com",
                "https://www.youtube.com",
                true,
            ),
            ("http://192.168.1.1", "http://192.168.1.1/admin", true),
            ("http://192.168.1.1", "http://192.168.1.2/", false),
            ("http://10.0.1.1", "http://192.0.1.1/", false),
            ("localhost:8080", "http://localhost:3000/", true),
            ("androidapp://com.github", "https://com.github/", false),
            ("https://github.com", "file:///github.com", false),
            ("https://github.com", "chrome://settings", false),
            ("", "https://github.com", false),
        ] {
            assert_eq!(matches(uri, None, address), yes, "{uri} on {address}");
        }
    }

    #[test]
    fn the_other_rules() {
        for (uri, rule, address, yes) in [
            ("https://a.example.com", 1, "https://a.example.com/x", true),
            ("https://a.example.com", 1, "https://b.example.com/x", false),
            (
                "https://example.com:8443",
                1,
                "https://example.com:8443/",
                true,
            ),
            ("https://example.com:8443", 1, "https://example.com/", false),
            ("https://example.com/a/", 2, "https://example.com/a/b", true),
            ("https://example.com/a/", 2, "https://example.com/b", false),
            ("", 2, "https://example.com/b", false),
            ("https://example.com", 3, "https://example.com/", true),
            ("https://example.com", 3, "https://example.com/x", false),
            (
                r"^https://.*\.EXAMPLE\.com/$",
                4,
                "https://x.example.com/",
                true,
            ),
            (
                r"^https://.*\.example\.com/$",
                4,
                "https://example.com/",
                false,
            ),
            ("(", 4, "https://example.com/", false),
            ("https://example.com", 5, "https://example.com/", false),
            ("https://example.com", 9, "https://example.com/", false),
        ] {
            assert_eq!(
                matches(uri, Some(rule), address),
                yes,
                "{rule}: {uri} on {address}"
            );
        }
    }
}
