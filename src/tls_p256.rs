// SPDX-License-Identifier: Apache-2.0
//! Does a served certificate chain hit Chrome's ECDSA P-256 CA rule?
//!
//! The Chrome Root Program announced (CCADB mail and Google security blog, both 2026-12-03)
//! that from 2027-03-15 00:00:00 UTC Chrome blocks a TLS server certificate whose chain to a
//! Chrome Root Store root has a CA certificate (root, intermediate or cross-certificate) with
//! an ECDSA P-256 (secp256r1) key. The leaf's own key is not concerned, and private roots are
//! out of the program's scope.
//!
//! At every load of the served certificates (boot, file-watcher reload, pre-warm, ACME
//! renewal) zion builds the path of each served file to a root in the Mozilla list it carries
//! (`webpki-roots`, the stand-in for the Chrome Root Store: the two lists are not the same),
//! with the intermediates the file serves, at the current time, for server authentication and
//! without revocation. On that verified path every intermediate and the root are read: a key
//! on the P-256 curve is reported. zion keeps serving the certificate either way: this warns,
//! it never refuses.
//!
//! Three outcomes per file, on `/metrics`, in the log and in `zion doctor`:
//! - affected: the CA certificates with a P-256 key are named; a warning before the date, an
//!   error from it on;
//! - not affected;
//! - not verifiable: the chain does not verify to a root of the list (a private CA, a
//!   self-signed certificate, a missing intermediate, an expired certificate). Nothing is
//!   known about the rule then, so there is no warning; the reason is logged at info level.

use std::sync::Mutex;

use rustls::pki_types::{CertificateDer, TrustAnchor, UnixTime};

/// 2027-03-15 00:00:00 UTC, the day Chrome starts blocking these chains.
pub(crate) const CHROME_BLOCKS_FROM: u64 = 1_805_068_800;

/// `id-ecPublicKey` (1.2.840.10045.2.1), the content of its OID.
const ID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// `prime256v1` / `secp256r1` (1.2.840.10045.3.1.7), the content of its OID.
const PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

/// What the check found for one served certificate file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// The verified path has no CA certificate with a P-256 key.
    NotAffected,
    /// The CA certificates of the verified path with a P-256 key, leaf side first, each as
    /// `intermediate "<name>"` or `root "<name>"`.
    Affected(Vec<String>),
    /// The chain does not verify to a root of the list: why.
    NotVerifiable(String),
}

/// Whether `spki`, the content of a `SubjectPublicKeyInfo` (what follows its SEQUENCE header),
/// is an EC key on the P-256 curve: its `AlgorithmIdentifier` is `id-ecPublicKey` with the
/// named curve `prime256v1`, followed by the key's BIT STRING and nothing else. Anything else,
/// malformed input included, is not.
///
/// ```text
/// SubjectPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING }
/// AlgorithmIdentifier  ::= SEQUENCE { algorithm OBJECT IDENTIFIER, parameters ANY OPTIONAL }
/// ```
pub(crate) fn spki_is_p256(spki: &[u8]) -> bool {
    let Some((key, algorithm)) = crate::crl::tlv(spki, 0x30) else {
        return false;
    };
    if !matches!(crate::crl::tlv(key, 0x03), Some((rest, _)) if rest.is_empty()) {
        return false;
    }
    let Some((parameters, oid)) = crate::crl::tlv(algorithm, 0x06) else {
        return false;
    };
    oid == ID_EC_PUBLIC_KEY
        && matches!(crate::crl::tlv(parameters, 0x06), Some((rest, curve)) if curve == PRIME256V1 && rest.is_empty())
}

/// [`spki_is_p256`] for a whole `SubjectPublicKeyInfo`, SEQUENCE header included.
pub(crate) fn spki_der_is_p256(der: &[u8]) -> bool {
    matches!(crate::crl::tlv(der, 0x30), Some((rest, spki)) if rest.is_empty() && spki_is_p256(spki))
}

/// A readable name for a certificate from the content of its subject `Name`: its
/// organization, organizational unit and common name, as `O=..., OU=..., CN=...` in the order
/// they appear. Control
/// characters become `?`, so a name cannot forge a log line.
fn name_of(subject: &[u8]) -> String {
    const CN: &[u8] = &[0x55, 0x04, 0x03];
    const O: &[u8] = &[0x55, 0x04, 0x0a];
    const OU: &[u8] = &[0x55, 0x04, 0x0b];
    let mut parts = Vec::new();
    let mut rdns = subject;
    while let Some((rest, set)) = crate::crl::tlv(rdns, 0x31) {
        rdns = rest;
        let mut attrs = set;
        while let Some((rest, attr)) = crate::crl::tlv(attrs, 0x30) {
            attrs = rest;
            let Some((value, oid)) = crate::crl::tlv(attr, 0x06) else {
                continue;
            };
            let label = match oid {
                CN => "CN",
                O => "O",
                OU => "OU",
                _ => continue,
            };
            let Some(&tag) = value.first() else { continue };
            let Some((_, text)) = crate::crl::tlv(value, tag) else {
                continue;
            };
            let text = if tag == 0x1e {
                // BMPString: UTF-16BE.
                let units: Vec<u16> = text
                    .chunks_exact(2)
                    .map(|c| u16::from_be_bytes([c[0], c[1]]))
                    .collect();
                String::from_utf16_lossy(&units)
            } else {
                String::from_utf8_lossy(text).into_owned()
            };
            let text: String = text
                .chars()
                .map(|c| if c.is_control() { '?' } else { c })
                .collect();
            parts.push(format!("{label}={text}"));
        }
    }
    if parts.is_empty() {
        "a CA certificate without a name".to_string()
    } else {
        parts.join(", ")
    }
}

/// Why a chain did not verify, in the operator's words.
fn reason(e: &webpki::Error) -> String {
    match e {
        webpki::Error::UnknownIssuer => "it does not chain to a root of the Mozilla list zion carries (a private CA, a self-signed certificate, or a missing intermediate)".to_string(),
        webpki::Error::CaUsedAsEndEntity => "the served certificate is itself a CA certificate, as a self-signed one usually is, not a server certificate under a public root".to_string(),
        webpki::Error::CertExpired { .. } => "a certificate of the chain has expired".to_string(),
        webpki::Error::CertNotValidYet { .. } => {
            "a certificate of the chain is not valid yet".to_string()
        }
        other => format!("the chain does not verify ({other})"),
    }
}

/// Check one chain, leaf first, against `anchors` at `now`.
pub(crate) fn check_chain(
    chain: &[CertificateDer<'_>],
    anchors: &[TrustAnchor<'_>],
    now: UnixTime,
) -> Outcome {
    let Some((leaf, intermediates)) = chain.split_first() else {
        return Outcome::NotVerifiable("no certificate in the file".to_string());
    };
    let leaf = match webpki::EndEntityCert::try_from(leaf) {
        Ok(leaf) => leaf,
        Err(e) => {
            return Outcome::NotVerifiable(format!("the leaf certificate does not parse ({e})"))
        }
    };
    let algorithms = rustls::crypto::aws_lc_rs::default_provider()
        .signature_verification_algorithms
        .all;
    let path = match leaf.verify_for_usage(
        algorithms,
        anchors,
        intermediates,
        now,
        webpki::KeyUsage::server_auth(),
        None,
        None,
    ) {
        Ok(path) => path,
        Err(e) => return Outcome::NotVerifiable(reason(&e)),
    };
    let mut p256 = Vec::new();
    for ca in path.intermediate_certificates() {
        if spki_der_is_p256(ca.subject_public_key_info().as_ref()) {
            p256.push(format!("intermediate \"{}\"", name_of(ca.subject())));
        }
    }
    let anchor = path.anchor();
    if spki_is_p256(anchor.subject_public_key_info.as_ref()) {
        p256.push(format!("root \"{}\"", name_of(anchor.subject.as_ref())));
    }
    if p256.is_empty() {
        Outcome::NotAffected
    } else {
        Outcome::Affected(p256)
    }
}

/// Check the certificate file at `cert_path` against the Mozilla list, now.
pub(crate) fn check_file(cert_path: &str) -> Outcome {
    let pem = match std::fs::read(cert_path) {
        Ok(pem) => pem,
        Err(e) => return Outcome::NotVerifiable(format!("cannot read the file ({e})")),
    };
    let chain = match crate::pem::certs(&pem) {
        Ok(chain) => chain,
        Err(e) => return Outcome::NotVerifiable(format!("the file does not parse ({e})")),
    };
    check_chain(&chain, webpki_roots::TLS_SERVER_ROOTS, UnixTime::now())
}

/// The certificate files zion serves under `tls`: the default one, then each SNI one, once.
pub(crate) fn served_files(tls: &crate::config::TlsConfig) -> Vec<&str> {
    let mut files: Vec<&str> = Vec::with_capacity(1 + tls.sni.len());
    for path in std::iter::once(&tls.cert_path).chain(tls.sni.iter().map(|e| &e.cert_path)) {
        if !files.contains(&path.as_str()) {
            files.push(path);
        }
    }
    files
}

/// How bad an affected chain is at `now`: a warning before Chrome blocks it, an error after.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Level {
    Warn,
    Error,
}

pub(crate) fn level_at(now_secs: u64) -> Level {
    if now_secs < CHROME_BLOCKS_FROM {
        Level::Warn
    } else {
        Level::Error
    }
}

/// The log line for an affected file.
pub(crate) fn affected_message(cert_path: &str, names: &[String], level: Level) -> String {
    let when = match level {
        Level::Warn => "Chrome blocks such chains from 2027-03-15 00:00 UTC",
        Level::Error => "Chrome has blocked such chains since 2027-03-15 00:00 UTC",
    };
    format!(
        "certificate {cert_path}: its chain to a public root has CA certificate(s) with an ECDSA P-256 key: {}. {when} (Chrome Root Program); the leaf's own key does not matter. Install a chain whose intermediates and root use P-384 or RSA keys.",
        names.join(", ")
    )
}

/// The outcome of every served file at the last load, for `/metrics`.
static LAST: Mutex<Vec<(String, Outcome)>> = Mutex::new(Vec::new());

/// Check every certificate file zion now serves, log what it finds and keep it for
/// `/metrics`. Reads the files: call it off the async workers. Called after each load that
/// zion serves (boot, reload, pre-warm, ACME renewal), so the gauges follow the files.
pub(crate) fn report(tls: &crate::config::TlsConfig) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let results: Vec<(String, Outcome)> = served_files(tls)
        .into_iter()
        .map(|path| (path.to_string(), check_file(path)))
        .collect();
    for (path, outcome) in &results {
        match outcome {
            Outcome::Affected(names) => {
                let level = level_at(now);
                let msg = affected_message(path, names, level);
                match level {
                    Level::Warn => crate::logging::warn("tls", &msg),
                    Level::Error => crate::logging::error("tls", &msg),
                }
            }
            Outcome::NotVerifiable(why) => crate::logging::info(
                "tls",
                &format!("certificate {path}: chain not checked for Chrome's P-256 CA rule: {why}"),
            ),
            Outcome::NotAffected => {}
        }
    }
    *LAST.lock().unwrap_or_else(|p| p.into_inner()) = results;
}

/// The two gauges in Prometheus text format: nothing before the first load, and no
/// `zion_tls_chain_p256_ca` family when no served chain verified.
pub(crate) fn render(out: &mut String, escape: &dyn Fn(&str) -> String) {
    let last = LAST.lock().unwrap_or_else(|p| p.into_inner());
    if last.is_empty() {
        return;
    }
    out.push_str(
        "# HELP zion_tls_chain_verifiable 1 when the served certificate file's chain verified to a root of the Mozilla list zion carries (webpki-roots) at its last load, 0 when it did not (private CA, self-signed, incomplete or expired chain).\n\
         # TYPE zion_tls_chain_verifiable gauge\n",
    );
    for (path, outcome) in last.iter() {
        let v = u8::from(!matches!(outcome, Outcome::NotVerifiable(_)));
        out.push_str(&format!(
            "zion_tls_chain_verifiable{{cert_path=\"{}\"}} {v}\n",
            escape(path)
        ));
    }
    if last
        .iter()
        .all(|(_, o)| matches!(o, Outcome::NotVerifiable(_)))
    {
        return;
    }
    out.push_str(
        "# HELP zion_tls_chain_p256_ca 1 when the verified chain of the served certificate file has a CA certificate (intermediate or root) with an ECDSA P-256 key, which Chrome blocks from 2027-03-15; 0 when it has none. Only for chains that verified.\n\
         # TYPE zion_tls_chain_p256_ca gauge\n",
    );
    for (path, outcome) in last.iter() {
        let v = match outcome {
            Outcome::Affected(_) => 1,
            Outcome::NotAffected => 0,
            Outcome::NotVerifiable(_) => continue,
        };
        out.push_str(&format!(
            "zion_tls_chain_p256_ca{{cert_path=\"{}\"}} {v}\n",
            escape(path)
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fixtures. The `leaf-*` and `root-*` files are a throwaway hierarchy made with
    /// `openssl` 4.1 (100-year validity, keys discarded, nothing secret): a P-256 and a P-384
    /// root, a P-256 and a P-384 intermediate under the P-384 root, a P-256 leaf under each
    /// intermediate, and a P-384 leaf directly under the P-256 root. The two real chains are
    /// what `openssl s_client -showcerts` received from www.google.com and letsencrypt.org on
    /// 2026-12-06; they are checked at [`REAL_NOW`], inside every validity window they hold.
    fn chain(name: &str) -> Vec<CertificateDer<'static>> {
        let pem = std::fs::read(format!(
            "{}/tests/fixtures/tls_chain/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        crate::pem::certs(&pem).unwrap()
    }

    /// The fixture `name` (one certificate) as a trust anchor.
    fn anchor(name: &str) -> TrustAnchor<'static> {
        let der = chain(name).remove(0);
        webpki::anchor_from_trusted_cert(&der).unwrap().to_owned()
    }

    /// 2026-12-06 12:00:00 UTC.
    const REAL_NOW: u64 = 1_796_558_400;
    /// 2027-01-01 00:00:00 UTC, inside the synthetic hierarchy's validity.
    const TEST_NOW: u64 = 1_798_761_600;

    fn at(secs: u64) -> UnixTime {
        UnixTime::since_unix_epoch(std::time::Duration::from_secs(secs))
    }

    #[test]
    fn a_p256_intermediate_is_named() {
        assert_eq!(
            check_chain(
                &chain("leaf-via-p256-intermediate.pem"),
                &[anchor("root-p384.pem")],
                at(TEST_NOW)
            ),
            Outcome::Affected(vec![
                "intermediate \"O=Zion Test, CN=Test Intermediate P-256\"".to_string()
            ])
        );
    }

    #[test]
    fn a_p256_root_is_named() {
        assert_eq!(
            check_chain(
                &chain("leaf-under-p256-root.pem"),
                &[anchor("root-p256.pem")],
                at(TEST_NOW)
            ),
            Outcome::Affected(vec!["root \"O=Zion Test, CN=Test Root P-256\"".to_string()])
        );
    }

    #[test]
    fn a_p256_leaf_under_p384_cas_is_not_affected() {
        assert_eq!(
            check_chain(
                &chain("leaf-via-p384-intermediate.pem"),
                &[anchor("root-p384.pem")],
                at(TEST_NOW)
            ),
            Outcome::NotAffected
        );
    }

    #[test]
    fn a_chain_that_does_not_verify_is_not_verifiable() {
        let p384 = chain("leaf-via-p384-intermediate.pem");
        // A private root: not in the Mozilla list.
        let private = check_chain(&p384, webpki_roots::TLS_SERVER_ROOTS, at(TEST_NOW));
        assert!(
            matches!(&private, Outcome::NotVerifiable(why) if why.contains("does not chain")),
            "{private:?}"
        );
        // The intermediate is missing from the file.
        let incomplete = check_chain(&p384[..1], &[anchor("root-p384.pem")], at(TEST_NOW));
        assert!(
            matches!(&incomplete, Outcome::NotVerifiable(why) if why.contains("missing intermediate")),
            "{incomplete:?}"
        );
        // Expired: 2128, after the whole hierarchy (it ends in 2125 and 2126).
        let expired = check_chain(&p384, &[anchor("root-p384.pem")], at(5_000_000_000));
        assert!(
            matches!(&expired, Outcome::NotVerifiable(why) if why.contains("expired")),
            "{expired:?}"
        );
        // Not valid yet: made on 2026-12-06.
        let early = check_chain(&p384, &[anchor("root-p384.pem")], at(1_700_000_000));
        assert!(
            matches!(&early, Outcome::NotVerifiable(why) if why.contains("not valid yet")),
            "{early:?}"
        );
        // A root served as the certificate (what `openssl req -x509` makes: CA:TRUE).
        let root = check_chain(
            &chain("root-p256.pem"),
            webpki_roots::TLS_SERVER_ROOTS,
            at(TEST_NOW),
        );
        assert!(
            matches!(&root, Outcome::NotVerifiable(why) if why.contains("itself a CA certificate")),
            "{root:?}"
        );
        assert_eq!(
            check_chain(&[], webpki_roots::TLS_SERVER_ROOTS, at(TEST_NOW)),
            Outcome::NotVerifiable("no certificate in the file".to_string())
        );
    }

    /// Google's chain has the P-256 intermediate WE2 under GTS Root R4 (P-384).
    #[test]
    fn the_real_google_chain_is_affected_by_its_intermediate() {
        assert_eq!(
            check_chain(
                &chain("www.google.com-2026-12-06.pem"),
                webpki_roots::TLS_SERVER_ROOTS,
                at(REAL_NOW)
            ),
            Outcome::Affected(vec![
                "intermediate \"O=Google Trust Services, CN=WE2\"".to_string()
            ])
        );
    }

    /// Let's Encrypt's ECDSA chain (YE2, Root YE, ISRG Root X2) is P-384 throughout, under a
    /// P-256 leaf.
    #[test]
    fn the_real_lets_encrypt_ecdsa_chain_is_not_affected() {
        assert_eq!(
            check_chain(
                &chain("letsencrypt.org-2026-12-06.pem"),
                webpki_roots::TLS_SERVER_ROOTS,
                at(REAL_NOW)
            ),
            Outcome::NotAffected
        );
    }

    /// The SPKI test on keys built by hand: only `id-ecPublicKey` with `prime256v1` is P-256,
    /// and nothing malformed panics.
    #[test]
    fn only_an_ec_key_on_prime256v1_is_p256() {
        fn der(tag: u8, content: &[u8]) -> Vec<u8> {
            let mut out = vec![tag, content.len() as u8];
            out.extend(content);
            out
        }
        let spki = |alg: &[u8]| {
            let mut s = der(0x30, alg);
            s.extend(der(0x03, &[0x00, 0x04, 0x01]));
            s
        };
        let ec = der(0x06, ID_EC_PUBLIC_KEY);
        let with = |params: &[u8]| {
            let mut a = ec.clone();
            a.extend(params);
            spki(&a)
        };
        let p256 = with(&der(0x06, PRIME256V1));
        assert!(spki_is_p256(&p256));
        assert!(spki_der_is_p256(&der(0x30, &p256)));
        // secp384r1 (1.3.132.0.34).
        assert!(!spki_is_p256(&with(&der(
            0x06,
            &[0x2b, 0x81, 0x04, 0x00, 0x22]
        ))));
        // rsaEncryption (1.2.840.113549.1.1.1) with NULL parameters.
        let mut rsa = der(
            0x06,
            &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
        );
        rsa.extend([0x05, 0x00]);
        assert!(!spki_is_p256(&spki(&rsa)));
        // Ed25519 (1.3.101.112), no parameters.
        assert!(!spki_is_p256(&spki(&der(0x06, &[0x2b, 0x65, 0x70]))));
        // prime256v1 as the algorithm itself, not as the curve of an EC key.
        assert!(!spki_is_p256(&spki(&der(0x06, PRIME256V1))));
        // An EC key without a named curve, and with trailing bytes after the curve.
        assert!(!spki_is_p256(&with(&[])));
        let mut trailing = der(0x06, PRIME256V1);
        trailing.extend([0x05, 0x00]);
        assert!(!spki_is_p256(&with(&trailing)));
        // Every prefix of a good key is refused, none panics; the wrapped form needs its header.
        for end in 0..p256.len() {
            assert!(!spki_is_p256(&p256[..end]), "prefix of {end} bytes");
        }
        assert!(!spki_der_is_p256(&p256));
        let mut extra = der(0x30, &p256);
        extra.push(0);
        assert!(!spki_der_is_p256(&extra));
    }

    /// The real certificates through the SPKI test: the Google leaf and WE2 are P-256, GTS Root
    /// R4 and every CA of the Let's Encrypt chain are not.
    #[test]
    fn real_certificates_read_as_their_curve() {
        let is_p256 = |der: &CertificateDer<'_>| {
            let anchor = webpki::anchor_from_trusted_cert(der).unwrap();
            spki_is_p256(anchor.subject_public_key_info.as_ref())
        };
        let google = chain("www.google.com-2026-12-06.pem");
        assert_eq!(
            google.iter().map(is_p256).collect::<Vec<_>>(),
            [true, true, false]
        );
        let le = chain("letsencrypt.org-2026-12-06.pem");
        assert_eq!(
            le.iter().map(is_p256).collect::<Vec<_>>(),
            [true, false, false, false]
        );
    }

    #[test]
    fn names_carry_organization_and_common_name_and_no_control_characters() {
        fn der(tag: u8, content: &[u8]) -> Vec<u8> {
            let mut out = vec![tag, content.len() as u8];
            out.extend(content);
            out
        }
        let rdn = |oid: &[u8], tag: u8, value: &[u8]| {
            let mut attr = der(0x06, oid);
            attr.extend(der(tag, value));
            der(0x31, &der(0x30, &attr))
        };
        let mut name = rdn(&[0x55, 0x04, 0x06], 0x13, b"US"); // C, skipped
        name.extend(rdn(&[0x55, 0x04, 0x0a], 0x0c, b"Org\nEvil"));
        name.extend(rdn(&[0x55, 0x04, 0x03], 0x1e, &[0x00, b'W', 0x00, b'E']));
        assert_eq!(name_of(&name), "O=Org?Evil, CN=WE");
        assert_eq!(name_of(&[]), "a CA certificate without a name");
        assert_eq!(
            name_of(&[0x31, 0x05, 0x30]),
            "a CA certificate without a name"
        );
    }

    #[test]
    fn the_level_turns_to_error_on_the_day_chrome_blocks() {
        assert_eq!(level_at(CHROME_BLOCKS_FROM - 1), Level::Warn);
        assert_eq!(level_at(CHROME_BLOCKS_FROM), Level::Error);
        let names = vec!["intermediate \"CN=WE2\"".to_string()];
        let before = affected_message("/etc/zion/tls.crt", &names, Level::Warn);
        assert!(
            before.contains("/etc/zion/tls.crt")
                && before.contains("intermediate \"CN=WE2\"")
                && before.contains("from 2027-03-15"),
            "{before}"
        );
        let after = affected_message("/etc/zion/tls.crt", &names, Level::Error);
        assert!(after.contains("since 2027-03-15"), "{after}");
    }

    #[test]
    fn each_served_file_is_checked_once() {
        let cfg: crate::config::ZionConfig = toml::from_str(
            r#"
[server]
listen_http = "0.0.0.0:80"
listen_https = "0.0.0.0:443"
[tls]
cert_path = "/a.crt"
key_path = "/a.key"
[[tls.sni]]
server_name = "b.example"
cert_path = "/b.crt"
key_path = "/b.key"
[[tls.sni]]
server_name = "a.example"
cert_path = "/a.crt"
key_path = "/a.key"
[upstreams]
be = "http://127.0.0.1:8000"
[[route]]
path = "/{*rest}"
upstream = "be"
"#,
        )
        .unwrap();
        assert_eq!(served_files(&cfg.tls), ["/a.crt", "/b.crt"]);
    }

    /// The gauges follow the last load: a verifiable file has both series, one that is not
    /// has only `verifiable 0`, and a file no longer served disappears.
    #[test]
    fn the_gauges_hold_the_last_load() {
        let render_now = || {
            let mut out = String::new();
            render(&mut out, &|s: &str| s.replace('"', "\\\""));
            out
        };
        *LAST.lock().unwrap() = vec![
            ("/x\"y.crt".to_string(), Outcome::Affected(vec!["r".into()])),
            ("/ok.crt".to_string(), Outcome::NotAffected),
            ("/self.crt".to_string(), Outcome::NotVerifiable("n".into())),
        ];
        let text = render_now();
        for line in [
            "# TYPE zion_tls_chain_verifiable gauge\n",
            "# TYPE zion_tls_chain_p256_ca gauge\n",
            "zion_tls_chain_verifiable{cert_path=\"/x\\\"y.crt\"} 1\n",
            "zion_tls_chain_verifiable{cert_path=\"/ok.crt\"} 1\n",
            "zion_tls_chain_verifiable{cert_path=\"/self.crt\"} 0\n",
            "zion_tls_chain_p256_ca{cert_path=\"/x\\\"y.crt\"} 1\n",
            "zion_tls_chain_p256_ca{cert_path=\"/ok.crt\"} 0\n",
        ] {
            assert!(text.contains(line), "missing {line:?} in:\n{text}");
        }
        assert!(!text.contains("p256_ca{cert_path=\"/self.crt\""), "{text}");

        // A load of a config whose files cannot be read replaces everything.
        let cfg: crate::config::ZionConfig = toml::from_str(
            "[server]\nlisten_http = \"0.0.0.0:80\"\nlisten_https = \"0.0.0.0:443\"\n\
             [tls]\ncert_path = \"/nonexistent/zion-p256.crt\"\nkey_path = \"/k\"\n\
             [upstreams]\nbe = \"http://127.0.0.1:8000\"\n\
             [[route]]\npath = \"/{*rest}\"\nupstream = \"be\"\n",
        )
        .unwrap();
        report(&cfg.tls);
        let text = render_now();
        assert!(
            text.contains(
                "zion_tls_chain_verifiable{cert_path=\"/nonexistent/zion-p256.crt\"} 0\n"
            ),
            "{text}"
        );
        assert!(
            !text.contains("/ok.crt") && !text.contains("zion_tls_chain_p256_ca"),
            "no verified chain, no P-256 family at all: {text}"
        );
    }

    /// Measurement aid, not an assertion of the list's content: how many roots of the list
    /// zion carries have a P-256 key. Run with `--nocapture` to read it.
    #[test]
    fn count_p256_roots_in_webpki_roots() {
        let p256: Vec<String> = webpki_roots::TLS_SERVER_ROOTS
            .iter()
            .filter(|a| spki_is_p256(a.subject_public_key_info.as_ref()))
            .map(|a| name_of(a.subject.as_ref()))
            .collect();
        eprintln!(
            "webpki-roots: {} of {} roots have a P-256 key: {p256:?}",
            p256.len(),
            webpki_roots::TLS_SERVER_ROOTS.len()
        );
        assert!(!p256.is_empty(), "the list has P-256 roots");
    }
}
