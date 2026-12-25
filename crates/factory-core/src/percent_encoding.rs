//! RFC 3986 percent-encoding and decoding shared by every crate (issue #223).
//!
//! The same hand-rolled routines lived in six places (`SigV4` signing,
//! git secret scrubbing, STS form encoding, proxy query filtering, OAuth
//! token parsing, and web login redirects); this module is the one definition.

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, percent_encode};

/// Encode set: everything except the RFC 3986 unreserved set
/// (`A-Z a-z 0-9 - . _ ~`), which passes through untouched.
const RFC3986_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// Percent-encodes raw bytes with uppercase hex for every non-unreserved byte.
#[must_use]
pub fn encode_rfc3986(input: &[u8]) -> String {
    percent_encode(input, RFC3986_ENCODE_SET).to_string()
}

/// Lowercase-hex twin, for callers that scrub an encoded secret from logs
/// (git/libcurl echoes either case). Only the `A-F` letters inside
/// `%XX` escapes change case; unreserved letters pass through unchanged.
#[must_use]
pub fn encode_rfc3986_lower(input: &[u8]) -> String {
    let upper = encode_rfc3986(input);
    let mut out = String::with_capacity(upper.len());
    // Hex digits left to lowercase in the current escape (0 = outside one).
    let mut esc = 0;
    for ch in upper.chars() {
        if ch == '%' {
            esc = 2;
            out.push(ch);
            continue;
        }
        if esc > 0 {
            esc -= 1;
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

/// Percent-decodes without turning `+` into space (`SigV4` semantics).
/// Malformed `%` escapes pass through as literal `%` bytes, so an
/// already-encoded sequence round-trips through one encode as `%25`.
#[must_use]
pub fn decode_rfc3986(input: &str) -> Vec<u8> {
    percent_decode_str(input).collect()
}

/// Form value decoding: `+` becomes space, then percent-decodes
/// (lossy UTF-8, mirroring the token-response parser it replaces).
/// For whole bodies use `url::form_urlencoded::parse` instead.
#[must_use]
pub fn decode_form(input: &str) -> String {
    input
        .split('+')
        .map(|part| percent_decode_str(part).decode_utf8_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}
