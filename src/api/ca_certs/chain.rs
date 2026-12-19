use ring::signature;
use sha2::{Digest, Sha256};

use super::{block_bytes, der_prefix, element, pem_blocks};

pub(super) struct Parsed<'a> {
    pub der: &'a [u8],
    tbs: &'a [u8],
    signature_algorithm: &'a [u8],
    signature: &'a [u8],
    pub serial: &'a [u8],
    pub issuer: &'a [u8],
    pub subject: &'a [u8],
    pub spki: &'a [u8],
    pub key_info: &'a [u8],
    pub not_before: Option<i64>,
    pub not_after: Option<i64>,
    pub ca: bool,
    pub key_id: Option<&'a [u8]>,
    pub authority_key_id: Option<&'a [u8]>,
    pub authority_issuer: Option<&'a [u8]>,
    pub authority_serial: Option<&'a [u8]>,
    pub cert_sign: Option<bool>,
    /// The key usage BIT STRING's content (unused-bits byte first).
    pub key_usage: Option<&'a [u8]>,
    /// The extended key usage SEQUENCE's content (its OIDs).
    pub extended_key_usage: Option<&'a [u8]>,
    /// The subject alternative name GeneralNames' content.
    pub alt_names: Option<&'a [u8]>,
    pub path_len: Option<u64>,
    pub name_constraints: bool,
    /// A critical extension outside those BoringSSL's verifier handles.
    pub unknown_critical: bool,
}

const OID_BASIC_CONSTRAINTS: [u8; 3] = [0x55, 0x1d, 0x13];
const OID_ALT_NAME: [u8; 3] = [0x55, 0x1d, 0x11];
const OID_EXTENDED_KEY_USAGE: [u8; 3] = [0x55, 0x1d, 0x25];
const OID_NAME_CONSTRAINTS: [u8; 3] = [0x55, 0x1d, 0x1e];
/// The extensions BoringSSL's `X509_supported_extension` handles: Netscape cert
/// type, key usage, subject alt name, basic constraints, certificate policies,
/// extended key usage, policy constraints, proxy cert info, name constraints,
/// policy mappings and inhibit any-policy. Any other critical one fails the chain.
const HANDLED: [&[u8]; 11] = [
    &[0x60, 0x86, 0x48, 0x01, 0x86, 0xf8, 0x42, 0x01, 0x01],
    &OID_KEY_USAGE,
    &OID_ALT_NAME,
    &OID_BASIC_CONSTRAINTS,
    &[0x55, 0x1d, 0x20],
    &OID_EXTENDED_KEY_USAGE,
    &[0x55, 0x1d, 0x24],
    &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x0e],
    &OID_NAME_CONSTRAINTS,
    &[0x55, 0x1d, 0x21],
    &[0x55, 0x1d, 0x36],
];
const OID_KEY_ID: [u8; 3] = [0x55, 0x1d, 0x0e];
const OID_AUTHORITY_KEY_ID: [u8; 3] = [0x55, 0x1d, 0x23];
const OID_KEY_USAGE: [u8; 3] = [0x55, 0x1d, 0x0f];

fn time_ms(tag: u8, value: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(value).ok()?.strip_suffix('Z')?;
    let digits = |range: std::ops::Range<usize>| text.get(range).filter(|part| part.bytes().all(|b| b.is_ascii_digit())).and_then(|part| part.parse::<i64>().ok());
    let (year, rest) = match tag {
        0x17 if text.len() == 12 => (digits(0..2).map(|year| if year >= 50 { 1900 + year } else { 2000 + year })?, 2),
        0x18 if text.len() == 14 => (digits(0..4)?, 4),
        _ => return None,
    };
    let field = |at: usize| digits(rest + at..rest + at + 2);
    let (month, day, hour, minute, second) = (field(0)?, field(2)?, field(4)?, field(6)?, field(8)?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    // Days from the civil date (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(((days * 24 + hour) * 60 + minute) * 60_000 + second * 1000)
}

fn read_extensions<'a>(explicit: &'a [u8], parsed: &mut Parsed<'a>) {
    let Some((0x30, mut extensions, _)) = element(explicit) else { return };
    while let Some((tag, extension, used)) = element(extensions) {
        extensions = &extensions[used..];
        if tag != 0x30 {
            continue;
        }
        let Some((0x06, oid, oid_used)) = element(extension) else { continue };
        let mut value = &extension[oid_used..];
        if let Some((0x01, critical, critical_used)) = element(value) {
            value = &value[critical_used..];
            if critical != [0] && !HANDLED.contains(&oid) {
                parsed.unknown_critical = true;
            }
        }
        let Some((0x04, octets, _)) = element(value) else { continue };
        match oid {
            _ if oid == OID_KEY_ID => {
                if let Some((0x04, id, _)) = element(octets) {
                    parsed.key_id = Some(id);
                }
            }
            _ if oid == OID_AUTHORITY_KEY_ID => {
                let Some((0x30, mut fields, _)) = element(octets) else { continue };
                while let Some((field, content, field_used)) = element(fields) {
                    fields = &fields[field_used..];
                    match field {
                        0x80 => parsed.authority_key_id = Some(content),
                        0xa1 => {
                            // The first directoryName among the GeneralNames.
                            let mut names = content;
                            while let Some((name_tag, name, name_used)) = element(names) {
                                names = &names[name_used..];
                                if let (0xa4, Some((0x30, rdns, _))) = (name_tag, element(name)) {
                                    parsed.authority_issuer = Some(rdns);
                                    break;
                                }
                            }
                        }
                        0x82 => parsed.authority_serial = Some(content),
                        _ => {}
                    }
                }
            }
            _ if oid == OID_KEY_USAGE => {
                if let Some((0x03, bits, _)) = element(octets) {
                    parsed.cert_sign = Some(bits.get(1).is_some_and(|byte| byte & 0x04 != 0));
                    parsed.key_usage = Some(bits);
                }
            }
            _ if oid == OID_BASIC_CONSTRAINTS => {
                if let Some((0x30, mut constraints, _)) = element(octets) {
                    if let Some((0x01, flag, used)) = element(constraints) {
                        parsed.ca = flag == [0xff];
                        constraints = &constraints[used..];
                    }
                    if let Some((0x02, length, _)) = element(constraints) {
                        parsed.path_len = (length.len() <= 8).then(|| length.iter().fold(0u64, |acc, byte| (acc << 8) | u64::from(*byte)));
                    }
                }
            }
            _ if oid == OID_EXTENDED_KEY_USAGE => {
                if let Some((0x30, purposes, _)) = element(octets) {
                    parsed.extended_key_usage = Some(purposes);
                }
            }
            _ if oid == OID_ALT_NAME => {
                if let Some((0x30, names, _)) = element(octets) {
                    parsed.alt_names = Some(names);
                }
            }
            _ if oid == OID_NAME_CONSTRAINTS => parsed.name_constraints = true,
            _ => {}
        }
    }
}

pub(super) fn parse(der: &[u8]) -> Option<Parsed<'_>> {
    let (tag, body, total) = element(der)?;
    if tag != 0x30 || total != der.len() {
        return None;
    }
    let (tbs_tag, tbs_content, tbs_used) = element(body)?;
    let (algorithm_tag, algorithm, algorithm_used) = element(&body[tbs_used..])?;
    let (signature_tag, signature_bits, _) = element(&body[tbs_used + algorithm_used..])?;
    if tbs_tag != 0x30 || algorithm_tag != 0x30 || signature_tag != 0x03 || signature_bits.first() != Some(&0) {
        return None;
    }
    let mut rest = tbs_content;
    let (first, _, used) = element(rest)?;
    if first == 0xa0 {
        rest = &rest[used..];
    }
    let mut fields = Vec::with_capacity(6);
    let mut spki = rest;
    for expected in [0x02, 0x30, 0x30, 0x30, 0x30, 0x30] {
        let (tag, content, used) = element(rest)?;
        if tag != expected {
            return None;
        }
        if fields.len() == 5 {
            spki = &rest[..used];
        }
        fields.push(content);
        rest = &rest[used..];
    }
    let validity = fields[3];
    let (not_before, not_after) = match element(validity) {
        Some((from_tag, from, from_used)) => (time_ms(from_tag, from), element(&validity[from_used..]).and_then(|(to_tag, to, _)| time_ms(to_tag, to))),
        None => (None, None),
    };
    let mut parsed = Parsed {
        der,
        tbs: &body[..tbs_used],
        signature_algorithm: algorithm,
        signature: &signature_bits[1..],
        serial: fields[0],
        issuer: fields[2],
        subject: fields[4],
        spki,
        key_info: fields[5],
        not_before,
        not_after,
        ca: false,
        key_id: None,
        authority_key_id: None,
        authority_issuer: None,
        authority_serial: None,
        cert_sign: None,
        key_usage: None,
        extended_key_usage: None,
        alt_names: None,
        path_len: None,
        name_constraints: false,
        unknown_critical: false,
    };
    // Optional issuer and subject unique ids, then the extensions.
    while let Some((tag, content, used)) = element(rest) {
        if tag == 0xa3 {
            read_extensions(content, &mut parsed);
        }
        rest = &rest[used..];
    }
    Some(parsed)
}

pub(super) fn name_key(rdns: &[u8]) -> String {
    let mut key = String::new();
    let mut rest = rdns;
    while let Some((0x31, set, used)) = element(rest) {
        rest = &rest[used..];
        let mut attributes = Vec::new();
        let mut members = set;
        while let Some((0x30, attribute, member_used)) = element(members) {
            members = &members[member_used..];
            let Some((0x06, oid, oid_used)) = element(attribute) else { continue };
            let Some((value_tag, value, _)) = element(&attribute[oid_used..]) else { continue };
            let text = match value_tag {
                0x0c | 0x13 | 0x16 | 0x14 | 0x1a => String::from_utf8_lossy(value).into_owned(),
                0x1e => char::decode_utf16(value.chunks_exact(2).map(|pair| u16::from_be_bytes([pair[0], pair[1]])))
                    .map(|c| c.unwrap_or('\u{fffd}'))
                    .collect(),
                _ => value.iter().map(|byte| format!("{byte:02x}")).collect(),
            };
            let text: String = text.chars().filter(|c| !c.is_whitespace() && *c != '\\').flat_map(char::to_lowercase).collect();
            attributes.push(format!("{}={text}", hex(oid)));
        }
        attributes.sort();
        key.push_str(&attributes.join("+"));
        key.push('|');
    }
    key
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(super) fn name_text(rdns: &[u8]) -> String {
    const NAMES: [(&[u8], &str); 10] = [
        (&[0x55, 0x04, 0x03], "CN"),
        (&[0x55, 0x04, 0x06], "C"),
        (&[0x55, 0x04, 0x07], "L"),
        (&[0x55, 0x04, 0x08], "ST"),
        (&[0x55, 0x04, 0x0a], "O"),
        (&[0x55, 0x04, 0x0b], "OU"),
        (&[0x55, 0x04, 0x05], "serialNumber"),
        (&[0x55, 0x04, 0x09], "street"),
        (&[0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x19], "DC"),
        (&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01], "emailAddress"),
    ];
    let mut lines = Vec::new();
    let mut rest = rdns;
    while let Some((0x31, set, used)) = element(rest) {
        rest = &rest[used..];
        let mut members = set;
        let mut parts = Vec::new();
        while let Some((0x30, attribute, member_used)) = element(members) {
            members = &members[member_used..];
            let Some((0x06, oid, oid_used)) = element(attribute) else { continue };
            let Some((_, value, _)) = element(&attribute[oid_used..]) else { continue };
            let name = NAMES.iter().find(|(known, _)| *known == oid).map_or_else(|| hex(oid), |(_, name)| (*name).to_string());
            parts.push(format!("{name}={}", String::from_utf8_lossy(value)));
        }
        lines.push(parts.join(" + "));
    }
    lines.join("\n")
}

pub(super) fn fingerprint(der: &[u8]) -> String {
    Sha256::digest(der).iter().map(|byte| format!("{byte:02X}")).collect::<Vec<_>>().join(":")
}

const OID_RSA: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_EC: [u8; 7] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P256: [u8; 8] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_P384: [u8; 5] = [0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_ED25519: [u8; 3] = [0x2b, 0x65, 0x70];
const OID_PSS: [u8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];

fn algorithm(signature_algorithm: &[u8], key_oid: &[u8], curve: Option<&[u8]>) -> Option<&'static dyn signature::VerificationAlgorithm> {
    let (0x06, oid, used) = element(signature_algorithm)? else { return None };
    let tail = |last: u8| oid.len() == 9 && oid[..8] == [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01] && oid[8] == last;
    if key_oid == OID_RSA {
        return match () {
            _ if tail(0x0b) => Some(&signature::RSA_PKCS1_2048_8192_SHA256),
            _ if tail(0x0c) => Some(&signature::RSA_PKCS1_2048_8192_SHA384),
            _ if tail(0x0d) => Some(&signature::RSA_PKCS1_2048_8192_SHA512),
            _ if tail(0x05) => Some(&signature::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY),
            _ if oid == OID_PSS => pss_hash(&signature_algorithm[used..]),
            _ => None,
        };
    }
    if key_oid == OID_EC {
        let sha256 = oid == [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
        let sha384 = oid == [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
        return match curve? {
            c if c == OID_P256 && sha256 => Some(&signature::ECDSA_P256_SHA256_ASN1),
            c if c == OID_P256 && sha384 => Some(&signature::ECDSA_P256_SHA384_ASN1),
            c if c == OID_P384 && sha384 => Some(&signature::ECDSA_P384_SHA384_ASN1),
            c if c == OID_P384 && sha256 => Some(&signature::ECDSA_P384_SHA256_ASN1),
            _ => None,
        };
    }
    (key_oid == OID_ED25519 && oid == OID_ED25519).then_some(&signature::ED25519 as &dyn signature::VerificationAlgorithm)
}

fn pss_hash(parameters: &[u8]) -> Option<&'static dyn signature::VerificationAlgorithm> {
    let (0x30, params, _) = element(parameters)? else { return None };
    let mut rest = params;
    let mut hash = None;
    let mut salt = None;
    while let Some((tag, content, used)) = element(rest) {
        rest = &rest[used..];
        match tag {
            0xa0 => {
                let (0x30, algorithm, _) = element(content)? else { return None };
                let (0x06, oid, _) = element(algorithm)? else { return None };
                hash = Some(oid.to_vec());
            }
            0xa2 => {
                let (0x02, value, _) = element(content)? else { return None };
                salt = Some(value.iter().fold(0usize, |acc, byte| (acc << 8) | *byte as usize));
            }
            _ => {}
        }
    }
    let sha = |last: u8| hash.as_deref().is_some_and(|oid| oid == [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, last]);
    match salt {
        Some(32) if sha(0x01) => Some(&signature::RSA_PSS_2048_8192_SHA256),
        Some(48) if sha(0x02) => Some(&signature::RSA_PSS_2048_8192_SHA384),
        Some(64) if sha(0x03) => Some(&signature::RSA_PSS_2048_8192_SHA512),
        _ => None,
    }
}

pub(super) fn verifies(child: &Parsed<'_>, key_info: &[u8]) -> bool {
    let Some((0x30, key_algorithm, used)) = element(key_info) else { return false };
    let Some((0x03, key_bits, _)) = element(&key_info[used..]) else { return false };
    let Some((0x06, key_oid, oid_used)) = element(key_algorithm) else { return false };
    let curve = match element(&key_algorithm[oid_used..]) {
        Some((0x06, curve, _)) => Some(curve),
        _ => None,
    };
    let Some(algorithm) = algorithm(child.signature_algorithm, key_oid, curve) else { return false };
    let Some((&0, key)) = key_bits.split_first() else { return false };
    signature::UnparsedPublicKey::new(algorithm, key).verify(child.tbs, child.signature).is_ok()
}

struct Listed {
    start: usize,
    end: usize,
    der: Vec<u8>,
    trust_data: bool,
}

pub(crate) struct Dropped {
    pub text: String,
    pub log: Vec<String>,
    pub self_named: Vec<String>,
    pub count: usize,
}

fn built_in(subject: &[u8], key_info: &[u8]) -> bool {
    webpki_roots::TLS_SERVER_ROOTS.iter().any(|root| root.subject.as_ref() == subject && root.subject_public_key_info.as_ref() == key_info)
}

pub(crate) fn drop_unchained(text: &str, keep_all: bool) -> Dropped {
    let mut listed: Vec<Listed> = Vec::new();
    for (start, end) in pem_blocks(text) {
        let block = &text[start..end];
        if !(block.starts_with("-----BEGIN CERTIFICATE-----") || block.starts_with("-----BEGIN X509 CERTIFICATE-----") || block.starts_with("-----BEGIN TRUSTED CERTIFICATE-----")) {
            continue;
        }
        let bytes = block_bytes(block);
        let Some(der) = der_prefix(&bytes) else { continue };
        if parse(der).is_none() {
            continue;
        }
        listed.push(Listed { start, end, der: der.to_vec(), trust_data: bytes.len() > der.len() });
    }
    let parsed: Vec<Parsed<'_>> = listed.iter().filter_map(|item| parse(&item.der)).collect();
    let mut log = Vec::new();
    if keep_all {
        log.push("CA certs: CLAUDE_CODE_DISABLE_SELF_NAMED_CERT_DROP is set: a certificate whose subject and issuer names match stays, whoever signed it".to_string());
    }
    let mut anchors = Vec::with_capacity(listed.len());
    for (item, cert) in listed.iter().zip(&parsed) {
        let self_named = name_key(cert.subject) == name_key(cert.issuer);
        let mut anchor = item.trust_data;
        let mut unconfirmed = None;
        if !anchor && self_named {
            anchor = keep_all || built_in(cert.subject, cert.key_info) || verifies(cert, cert.key_info);
            if !anchor {
                unconfirmed = Some("its own key did not sign it, or signed it in a form that Claude Code cannot check".to_string());
            }
        }
        anchors.push((anchor, unconfirmed));
    }
    let count = listed.len();
    let mut kept: Vec<bool> = anchors.iter().map(|(anchor, _)| *anchor).collect();
    let issued_by = |child: usize, issuer: usize| {
        let (child, issuer) = (&parsed[child], &parsed[issuer]);
        !std::ptr::eq(child.der.as_ptr(), issuer.der.as_ptr()) && name_key(issuer.subject) == name_key(child.issuer)
            && (name_key(child.subject) != name_key(child.issuer) || issuer.ca)
            && verifies(child, issuer.key_info)
    };
    loop {
        let mut changed = false;
        for child in 0..parsed.len() {
            if kept[child] {
                continue;
            }
            let by_kept = (0..parsed.len()).any(|issuer| kept[issuer] && issued_by(child, issuer));
            let by_runtime = built_in_issuer(&parsed[child]);
            if by_kept || by_runtime {
                kept[child] = true;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let dropped_count = kept.iter().filter(|kept| !**kept).count();
    if dropped_count == 0 || dropped_count == count {
        // `if(_===0||_===R.length)return` keeps the list as it came.
        return Dropped { text: text.to_string(), log, self_named: Vec::new(), count: 0 };
    }
    let mut self_named = Vec::new();
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for (index, item) in listed.iter().enumerate() {
        if kept[index] {
            continue;
        }
        out.push_str(&text[at..item.start]);
        at = item.end;
        if let Some(why) = &anchors[index].1 {
            let print = fingerprint(&item.der);
            let subject = serde_json::to_string(&name_text(parsed[index].subject)).unwrap_or_default();
            log.push(format!(
                "CA certs: Dropped the certificate with SHA-256 fingerprint {print} and subject {subject}: it names itself as its issuer, but {why}, and no CA that chains to a root in the CA list signed it. If another root certificate of the same CA signed it, this one stays once this list holds that root certificate too. Only the lists for Claude Code's own connections take certificates from the NODE_EXTRA_CA_CERTS file. If you add that root and connections still fail, take it out again: while this list holds it, the variable below changes nothing. CLAUDE_CODE_DISABLE_SELF_NAMED_CERT_DROP=1 keeps every such certificate, whoever signed it, and can break connections that work without it."
            ));
            self_named.push(print);
        }
    }
    out.push_str(&text[at..]);
    log.push(format!("CA certs: Dropped {dropped_count} certificate(s) that do not chain to a root in the CA list"));
    Dropped { text: out, log, self_named, count: dropped_count }
}

fn built_in_issuer(child: &Parsed<'_>) -> bool {
    webpki_roots::TLS_SERVER_ROOTS.iter().any(|root| {
        root.subject.as_ref() == child.issuer && {
            // webpki-roots hands the key info as the element's content.
            verifies(child, root.subject_public_key_info.as_ref())
        }
    })
}

pub(crate) fn self_named_notice(fingerprint: &str) -> String {
    format!(
        "Claude Code ignored the certificate with SHA-256 fingerprint {fingerprint} in the NODE_EXTRA_CA_CERTS file: it names itself as its issuer, but Claude Code could not confirm that the certificate's own key signed it. Run Claude Code with --debug to write the certificate's subject and the cause to the debug log. If you do not know where the certificate came from, remove it from the file. If another root certificate of the same CA signed it, as when a CA renews its root with a new key, add the root that signed it to the file, if you still trust that root. If connections still fail, take that root out of the file again. Then, or if no other root signed it, set CLAUDE_CODE_DISABLE_SELF_NAMED_CERT_DROP=1, but only if you trust the ignored certificate, such as a self-signed root whose signature Claude Code cannot check or a server's own certificate. The variable keeps every certificate that Claude Code would ignore for this reason, whoever signed it, and can break connections that work without it."
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn openssl(dir: &std::path::Path, args: &[&str]) -> bool {
        Command::new("openssl").current_dir(dir).args(args).output().is_ok_and(|output| output.status.success())
    }

    fn fixtures() -> Option<(String, String, String)> {
        let dir = std::env::temp_dir().join(format!("ca-chain-{}-{:?}", std::process::id(), std::thread::current().id()));
        let _ = std::fs::create_dir_all(&dir);
        // LibreSSL defaults to a v1 root and explicit EC parameters. Make
        // the issuer a CA and use the named P-256 curve on both providers.
        let ok = std::fs::write(dir.join("root.cnf"), "[req]\ndistinguished_name=dn\nx509_extensions=ca\n[dn]\n[ca]\nbasicConstraints=critical,CA:TRUE\n").is_ok()
            && openssl(&dir, &["req", "-config", "root.cnf", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "k1.pem", "-out", "root.pem", "-subj", "/CN=Test Root", "-days", "3650"])
            && openssl(&dir, &["req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", "k2.pem", "-out", "renewed.csr", "-subj", "/CN=Test Root"])
            && std::fs::write(dir.join("ext.cnf"), "basicConstraints=CA:TRUE\n").is_ok()
            && openssl(&dir, &["x509", "-req", "-in", "renewed.csr", "-CA", "root.pem", "-CAkey", "k1.pem", "-CAcreateserial", "-out", "renewed.pem", "-days", "3650", "-extfile", "ext.cnf"])
            && openssl(&dir, &["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-pkeyopt", "ec_param_enc:named_curve", "-nodes", "-keyout", "k3.pem", "-out", "ec.pem", "-subj", "/CN=EC Root", "-days", "3650"]);
        let read = |name: &str| std::fs::read_to_string(dir.join(name)).ok();
        let found = ok.then(|| Some((read("root.pem")?, read("renewed.pem")?, read("ec.pem")?))).flatten();
        let _ = std::fs::remove_dir_all(&dir);
        found
    }

    #[test]
    fn a_root_signed_by_its_own_key_stays_and_one_signed_by_another_goes() {
        let Some((root, renewed, ec)) = fixtures() else { return };
        let both = format!("{root}{ec}");
        let kept = drop_unchained(&both, false);
        assert_eq!(kept.text, both);
        assert_eq!(kept.count, 0);
        let with_renewed = format!("{root}{renewed}{ec}");
        let kept = drop_unchained(&with_renewed, false);
        assert_eq!(kept.text, with_renewed, "the old root signed it, so the list holds its signer");
        // Only the PEM block is removed. Its trailing line ending belongs
        // to the surrounding file and must survive byte for byte.
        let renewed = renewed.trim_end_matches(['\r', '\n']);
        let drop_with = |ending: &str| {
            let dropped = drop_unchained(&format!("{ec}{renewed}{ending}"), false);
            assert_eq!(dropped.text, format!("{ec}{ending}"));
            assert_eq!(dropped.count, 1);
            dropped
        };
        drop_with("\r\n");
        drop_with("");
        let dropped = drop_with("\n");
        assert_eq!(dropped.self_named.len(), 1);
        assert!(dropped.self_named[0].contains(':') && dropped.self_named[0].len() == 95, "{}", dropped.self_named[0]);
        assert!(dropped.log.iter().any(|line| line.starts_with("CA certs: Dropped the certificate with SHA-256 fingerprint ") && line.contains("\"CN=Test Root\"")), "{:?}", dropped.log);
        assert!(dropped.log.last().unwrap().ends_with("Dropped 1 certificate(s) that do not chain to a root in the CA list"));
    }

    #[test]
    fn disabling_the_drop_keeps_every_self_named_certificate() {
        let Some((_, renewed, ec)) = fixtures() else { return };
        let text = format!("{ec}{renewed}");
        let kept = drop_unchained(&text, true);
        assert_eq!(kept.text, text);
        assert!(kept.log[0].starts_with("CA certs: CLAUDE_CODE_DISABLE_SELF_NAMED_CERT_DROP is set"));
    }

    #[test]
    fn a_file_that_is_all_unchained_certificates_is_left_as_it_came() {
        let Some((_, renewed, _)) = fixtures() else { return };
        let kept = drop_unchained(&renewed, false);
        assert_eq!(kept.text, renewed);
        assert_eq!(kept.count, 0);
    }

    #[test]
    fn names_compare_by_attribute_not_by_spelling() {
        let attribute = |value: &str| element_bytes(0x31, &element_bytes(0x30, &[element_bytes(0x06, &[0x55, 0x04, 0x03]), element_bytes(0x0c, value.as_bytes())].concat()));
        assert_eq!(name_key(&attribute("Test  Root")), name_key(&attribute("test root")));
        assert_ne!(name_key(&attribute("Test Root")), name_key(&attribute("Other Root")));
        assert_eq!(name_text(&attribute("Test Root")), "CN=Test Root");
    }

    fn element_bytes(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag, content.len() as u8];
        out.extend(content);
        out
    }

    #[test]
    fn the_notice_names_the_fingerprint_it_ignored() {
        assert!(self_named_notice("AB:CD").starts_with("Claude Code ignored the certificate with SHA-256 fingerprint AB:CD in the NODE_EXTRA_CA_CERTS file"));
    }
}
