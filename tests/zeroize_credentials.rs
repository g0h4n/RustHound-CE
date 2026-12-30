use std::time::Duration;

use rusthound_ce::args::{CollectionMethod, Options, Transport};
use zeroize::ZeroizeOnDrop;

fn sample_options() -> Options {
    Options {
        domain: "corp.local".to_string(),
        username: Some("alice@corp.local".to_string()),
        password: Some("SuperSecretPassword!123".to_string()),
        ldapfqdn: Some("dc01.corp.local".to_string()),
        ip: Some("10.0.0.10".to_string()),
        port: Some(636),
        name_server: "10.0.0.10".to_string(),
        path: "./".to_string(),
        collection_method: CollectionMethod::All,
        ldaps: true,
        transport: Transport::Ldap,
        dns_tcp: false,
        fqdn_resolver: false,
        hashes: Some("aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0".to_string()),
        kerberos: false,
        pfx: Some("/tmp/client.pfx".to_string()),
        pfx_pass: Some("PfxSecretPass!456".to_string()),
        crt: None,
        key: None,
        zip: false,
        verbose: log::LevelFilter::Info,
        ldap_filter: "(objectClass=*)".to_string(),
        cache: false,
        cache_buffer_size: 1000,
        resume: false,
        ldap_timeout: Duration::from_secs(10),
        smb_timeout: Duration::from_secs(1),
        host_timeout: Duration::from_secs(8),
        http_timeout: Duration::from_secs(2),
        computer_expiry_days: 60,
        workers: 50,
        throttle: 0,
        jitter: 0,
        opsec: false,
    }
}

#[test]
fn options_implements_zeroize_on_drop() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<Options>();
}

#[test]
fn options_debug_redacts_all_secret_fields() {
    let opts = sample_options();
    let rendered = format!("{opts:?}");

    assert!(rendered.contains("corp.local"));
    assert!(rendered.contains("alice@corp.local"));
    assert!(rendered.contains("password: \"[REDACTED]\""));
    assert!(rendered.contains("hashes: \"[REDACTED]\""));
    assert!(rendered.contains("pfx_pass: \"[REDACTED]\""));

    assert!(!rendered.contains("SuperSecretPassword!123"));
    assert!(!rendered.contains("31d6cfe0d16ae931b73c59d7e0c089c0"));
    assert!(!rendered.contains("aad3b435b51404ee"));
    assert!(!rendered.contains("PfxSecretPass!456"));
}

#[test]
fn options_debug_shows_none_for_absent_or_empty_secrets() {
    let mut opts = sample_options();
    opts.password = None;
    opts.hashes = Some(String::new());
    opts.pfx_pass = None;

    let rendered = format!("{opts:?}");
    assert!(rendered.contains("password: \"None\""));
    assert!(rendered.contains("hashes: \"None\""));
    assert!(rendered.contains("pfx_pass: \"None\""));
}

#[test]
fn options_zeroize_credentials_clears_only_secret_fields() {
    let mut opts = sample_options();
    opts.zeroize_credentials();

    assert_eq!(opts.password.as_deref(), Some(""));
    assert_eq!(opts.hashes.as_deref(), Some(""));
    assert_eq!(opts.pfx_pass.as_deref(), Some(""));

    // Non-secret fields remain intact.
    assert_eq!(opts.domain, "corp.local");
    assert_eq!(opts.username.as_deref(), Some("alice@corp.local"));
    assert_eq!(opts.pfx.as_deref(), Some("/tmp/client.pfx"));
}

#[test]
fn options_clone_and_drop_handle_populated_and_empty_secrets() {
    let opts = sample_options();
    let mut cloned = opts.clone();
    assert_eq!(cloned.password.as_deref(), Some("SuperSecretPassword!123"));
    cloned.zeroize_credentials();
    // Original remains independent until dropped.
    assert_eq!(opts.password.as_deref(), Some("SuperSecretPassword!123"));
    drop(cloned);
    drop(opts);
}