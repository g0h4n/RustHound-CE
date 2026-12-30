//! LDAP authentication and collection.
//!
//! [`ldap_auth`] connects and authenticates, returning a ready `Ldap` session.
//! The full workflow is `api::run_collection`; collection itself is
//! `collect_from_ldap_into`.
//!
//! [`LdapTransport`] wraps the session as a [`DirectoryTransport`], so the
//! collection can run over LDAP or ADWS/SOAP behind the same trait.

use crate::args::Options;
use crate::banner::progress_bar;
use crate::transport::DirectoryTransport;
use crate::utils::format::{domain_to_dc, parse_hash};

use async_trait::async_trait;
use colored::Colorize;
use indicatif::ProgressBar;
use ldap3::adapters::{Adapter, EntriesOnly};
use ldap3::exop::WhoAmI;
use ldap3::{adapters::PagedResults, controls::RawControl, LdapConnAsync, LdapConnSettings};
use ldap3::{Scope, SearchEntry};
use log::{info, debug, error, trace};
use std::io::{self, Write, stdin};
use std::collections::HashMap;
use std::error::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Connect to the DC and authenticate, returning a ready `ldap3::Ldap` session.
/// The method is picked from `options`: certificate (`pfx` or `crt`/`key`),
/// NTLM pass-the-hash (`hashes`), Kerberos (`kerberos`), else simple bind.
/// Certificate auth defaults to StartTLS on 389, or LDAPS 636 with `--ldaps`.
/// The caller owns the session (never unbound here).
pub async fn ldap_auth(options: &Options) -> Result<ldap3::Ldap, Box<dyn Error>> {
    let use_cert = options.pfx.is_some() || options.crt.is_some();

    // Certificate transport: StartTLS by default, LDAPS with --ldaps.
    let starttls = use_cert && !options.ldaps;
    let effective_ldaps = if use_cert { !starttls } else { options.ldaps };
    let effective_port = if use_cert {
        options.port.or(Some(if starttls { 389 } else { 636 }))
    } else {
        options.port
    };

    let ldap_args = ldap_constructor(
        effective_ldaps,
        options.ip.as_deref(),
        effective_port,
        &options.domain,
        options.ldapfqdn.as_deref(),
        options.username.as_deref(),
        options.password.as_deref(),
        options.hashes.as_deref(),
        options.kerberos,
        use_cert,
    )?;

    debug!("LDAP connection timeout: {:?}", options.ldap_timeout);
    let mut consettings = LdapConnSettings::new()
        .set_conn_timeout(options.ldap_timeout)
        .set_no_tls_verify(true);

    // Resolve the DC hostname with trust-dns before connecting: ldap3 would
    // otherwise hand it to getaddrinfo, which is fatal in static glibc builds
    // when NSS has to dlopen a module (see `resolve_url_host`).
    let connect_url = match resolve_url_host(&ldap_args.s_url).await {
        Some(resolved) => resolved,
        None => ldap_args.s_url.clone(),
    };
    if use_cert {
        let config = crate::transport::cert::build_client_config(
            options.pfx.as_deref(),
            options.pfx_pass.as_deref(),
            options.crt.as_deref(),
            options.key.as_deref(),
        )?;
        consettings = consettings.set_config(config);
        if starttls {
            consettings = consettings.set_starttls(true);
        }
    }

    let (conn, mut ldap) = LdapConnAsync::with_settings(consettings, &connect_url).await?;
    ldap3::drive!(conn);

    let domain = &options.domain;

    if use_cert {
        // Pass-the-Certificate: SASL EXTERNAL over StartTLS, or implicit
        // Schannel mapping over LDAPS. Confirm the mapped identity with whoami.
        if starttls {
            debug!("Certificate authentication (StartTLS + SASL EXTERNAL)");
            ldap.sasl_external_bind()
                .await
                .and_then(|r| r.success())
                .map_err(|e| format!("certificate SASL EXTERNAL bind failed (try --ldaps): {e}"))?;
        } else {
            debug!("Certificate authentication (LDAPS, implicit Schannel mapping)");
        }
        let who = ldap
            .extended(WhoAmI)
            .await
            .map(|r| r.success())
            .map_err(|e| format!("certificate whoami request failed: {e}"))?
            .map_err(|e| format!("certificate whoami failed: {e}"))?
            .0
            .val
            .as_ref()
            .map(|v| String::from_utf8_lossy(v).to_string())
            .unwrap_or_default();
        if who.is_empty() {
            return Err(format!(
                "certificate not mapped by {} (empty whoami); check the cert SID and DC enforcement (KB5014754)",
                domain.to_uppercase()
            )
            .into());
        }
        info!(
            "Connected to {} Active Directory via certificate as {} on LDAP!",
            domain.to_uppercase().bold().green(),
            who.bold().green()
        );
    } else if let Some(ref ntlm_password) = ldap_args.s_ntlm_password {
        debug!("NTLM pass-the-hash (sasl_ntlm_bind)");
        ldap.sasl_ntlm_bind(&ldap_args.s_username, ntlm_password)
            .await?
            .success()
            .map_err(|e| format!("NTLM authentication to {} failed: {e}", domain.to_uppercase()))?;
        info!("Connected to {} Active Directory via NTLM on LDAP!", domain.to_uppercase().bold().green());
    } else if !options.kerberos {
        debug!("Simple bind (username:password)");
        ldap.simple_bind(&ldap_args.s_username, &ldap_args.s_password)
            .await?
            .success()
            .map_err(|e| format!("authentication to {} failed: {e}", domain.to_uppercase()))?;
        info!("Connected to {} Active Directory on LDAP!", domain.to_uppercase().bold().green());
    } else {
        debug!("Kerberos (sasl_gssapi_bind)");
        let fqdn = options
            .ldapfqdn
            .as_deref()
            .filter(|f| !f.is_empty())
            .ok_or("Kerberos requires the Domain Controller FQDN (set options.ldapfqdn, e.g. DC01.DOMAIN.LOCAL)")?;
        #[cfg(not(feature = "nogssapi"))]
        {
            gssapi_connection(&mut ldap, fqdn, domain).await?;
        }
        #[cfg(feature = "nogssapi")]
        {
            let _ = fqdn;
            return Err("Kerberos/GSSAPI is not available in this build (nogssapi feature)".into());
        }
    }

    Ok(ldap)
}

/// Walk a single namingContext `cn` with the SD-flags and show-deleted controls,
/// completing ranged attributes, and hand each entry to `sink`. Returns the
/// number of entries streamed. Shared by `collect_from_ldap_into` and by the
/// `DirectoryTransport` impl (hence the `?Sized` sink, which accepts both a
/// concrete closure and a `&mut dyn FnMut`).
async fn collect_context_into<F>(
    ldap: &mut ldap3::Ldap,
    cn: &str,
    ldapfilter: &str,
    sink: &mut F,
) -> Result<usize, Box<dyn Error>>
where
    F: FnMut(LdapSearchEntry) -> Result<(), Box<dyn Error>> + ?Sized,
{
    // Control 1: LDAP_SERVER_SD_FLAGS_OID to get nTSecurityDescriptor.
    let sd_flags = RawControl {
        ctype: String::from("1.2.840.113556.1.4.801"),
        crit: true,
        val: Some(vec![48, 3, 2, 1, 5]), // SEQUENCE { INTEGER 5 }
    };
    // Control 2: LDAP_SERVER_SHOW_DELETED_OID.
    let show_deleted = RawControl {
        ctype: String::from("1.2.840.113556.1.4.417"),
        crit: false,
        val: None,
    };
    ldap.with_controls(vec![sd_flags, show_deleted]);

    info!("Ldap filter : {}", ldapfilter.bold().green());

    let adapters: Vec<Box<dyn Adapter<_, _>>> = vec![
        Box::new(EntriesOnly::new()),
        Box::new(PagedResults::new(999)),
    ];

    let mut search = ldap
        .streaming_search_with(
            adapters,
            cn,
            Scope::Subtree,
            ldapfilter,
            vec!["*", "nTSecurityDescriptor", "msDS-User-Account-Control-Computed"],
        )
        .await?;

    // Ranged-retrieval side channel (#76): a cloned `Ldap` handle multiplexes
    // the follow-up queries over the same connection while the main stream is
    // consumed. The controls above were already taken by the search
    let mut ranged_ldap = ldap.clone();

    let pb = ProgressBar::new(1);
    let mut count = 0;
    let mut total = 0usize;
    while let Some(entry) = search.next().await? {
        let mut entry = SearchEntry::construct(entry);
        complete_ranged_attributes(&mut ranged_ldap, &mut entry).await?;
        total += 1;
        count += 1;
        progress_bar(
            pb.to_owned(),
            "LDAP objects retrieved".to_string(),
            count,
            "#".to_string(),
        );
        sink(entry.into())?;
    }
    pb.finish_and_clear();

    match search.finish().await.success() {
        Ok(_) => info!("All data collected for NamingContext {}", &cn.bold()),
        Err(err) => error!("No data collected on {}! Reason: {err}", &cn.bold().red()),
    }

    Ok(total)
}

/// LDAP(S) implementation of [`DirectoryTransport`] (the existing behaviour,
/// behind the trait). Wraps an authenticated `ldap3::Ldap` session.
pub struct LdapTransport(pub ldap3::Ldap);

#[async_trait]
impl DirectoryTransport for LdapTransport {
    async fn naming_contexts(&mut self) -> Result<Vec<String>, Box<dyn Error>> {
        get_all_naming_contexts(&mut self.0).await
    }

    async fn collect_context(
        &mut self,
        cn: &str,
        filter: &str,
        sink: &mut (dyn FnMut(LdapSearchEntry) -> Result<(), Box<dyn Error>> + Send),
    ) -> Result<usize, Box<dyn Error>> {
        collect_context_into(&mut self.0, cn, filter, sink).await
    }
}

/// Complete attributes truncated by AD ranged retrieval, then re-key the values
/// under the plain attribute name so parsers (e.g. the `"member"` arm in
/// `objects::group`) see them unchanged.
///
/// Past `MaxValRange` (default 1500) AD renames an attribute to
/// `attr;range=0-1499` and drops the plain key, why groups with >1499 members
/// looked empty (#76). Each chunk is fetched with base-scoped
/// `attr;range=<next>-*` queries until the final `-*` chunk. Generic (covers
/// `member`, `memberOf`, …); a no-op for normal entries.
async fn complete_ranged_attributes(
    ldap: &mut ldap3::Ldap,
    entry: &mut SearchEntry,
) -> Result<(), Box<dyn Error>> {
    // Attributes returned as `name;range=low-high` (AD may capitalise `Range`).
    let ranged: Vec<(String, String)> = entry
        .attrs
        .keys()
        .filter_map(|k| {
            let (base, opt) = k.split_once(';')?;
            if opt.to_ascii_lowercase().starts_with("range=") {
                Some((k.to_string(), base.to_string()))
            } else {
                None
            }
        })
        .collect();

    for (ranged_key, base_attr) in ranged {
        // Take the first chunk's values, re-keyed under `base_attr` later.
        let mut values = entry.attrs.remove(&ranged_key).unwrap_or_default();

        let mut next_start = match range_high(&ranged_key) {
            Some(high) => high + 1,
            None => {
                // Already `-*`: single chunk, just rename.
                entry.attrs.entry(base_attr).or_default().append(&mut values);
                continue;
            }
        };

        debug!("Ranged attribute '{}' on {} exceeds MaxValRange; retrieving remaining values", base_attr.bold().yellow(), entry.dn.bold());

        // Pull the remaining chunks: `base_attr;range=<next_start>-*`.
        loop {
            let want = format!("{base_attr};range={next_start}-*");
            let (rs, _res) = ldap
                .search(&entry.dn, Scope::Base, "(objectClass=*)", vec![want.as_str()])
                .await?
                .success()?;

            let Some(re) = rs.into_iter().next() else { break };
            let chunk = SearchEntry::construct(re);

            // Find the returned ranged key.
            let found = chunk.attrs.iter().find_map(|(k, _)| {
                let (b, opt) = k.split_once(';')?;
                if b.eq_ignore_ascii_case(&base_attr)
                    && opt.to_ascii_lowercase().starts_with("range=")
                {
                    Some((k.clone(), opt.ends_with("-*")))
                } else {
                    None
                }
            });

            let Some((key, is_last)) = found else { break };

            if let Some(v) = chunk.attrs.get(&key) {
                values.extend(v.iter().cloned());
            }

            if is_last {
                break; // final chunk
            }
            match range_high(&key) {
                Some(high) => next_start = high + 1,
                None => break,
            }
        }

        trace!("'{}' on {}: {} values after ranged retrieval", base_attr, entry.dn, values.len());
        entry.attrs.entry(base_attr).or_default().append(&mut values);
    }

    Ok(())
}

/// High bound of a `...;range=low-high` descriptor. `None` for `-*` (final
/// chunk) or an unparsable range — both meaning "complete" to the caller.
fn range_high(key: &str) -> Option<usize> {
    let opt = key.split(';').nth(1)?;      // range=low-high
    let spec = opt.split_once('=')?.1;     // low-high
    let high = spec.split_once('-')?.1;    // high
    high.parse::<usize>().ok()
}

/// Structure containing the LDAP connection arguments.
#[derive(Zeroize, ZeroizeOnDrop)]
struct LdapArgs {
    #[zeroize(skip)]
    s_url: String,
    #[zeroize(skip)]
    _s_dc: Vec<String>,
    #[zeroize(skip)]
    _s_email: String,
    #[zeroize(skip)]
    s_username: String,
    s_password: String,
    s_ntlm_password: Option<String>,
}

/// What the debug summary shows for the password: whether one is set,
/// never the password itself. `"not set"` is the placeholder used when
/// there is none.
fn password_state(password: &str) -> &'static str {
    if password.is_empty() || password == "not set" { "(not set)" } else { "(set)" }
}

/// Function to prepare LDAP arguments.
#[allow(clippy::too_many_arguments)]
fn ldap_constructor(
    ldaps: bool,
    ip: Option<&str>,
    port: Option<u16>,
    domain: &str,
    ldapfqdn: Option<&str>,
    username: Option<&str>,
    password: Option<&str>,
    hashes: Option<&str>,
    kerberos: bool,
    use_cert: bool,
) -> Result<LdapArgs, Box<dyn Error>> {
    let s_url = prepare_ldap_url(ldaps, ip, port, domain);
    let s_dc = prepare_ldap_dc(domain);
    let use_ntlm = hashes.is_some();

    // Username prompt (skipped for Kerberos and certificate auth)
    let mut s = String::new();
    let mut _s_username: String;
    if username.is_none() && !kerberos && !use_cert {
        print!("Username: ");
        io::stdout().flush()?;
        stdin().read_line(&mut s).expect("Did not enter a correct username");
        io::stdout().flush()?;
        if let Some('\n') = s.chars().next_back() { s.pop(); }
        if let Some('\r') = s.chars().next_back() { s.pop(); }
        _s_username = s.to_owned();
    } else {
        _s_username = username.unwrap_or("not set").to_owned();
    }

    // Format username and email
    let mut s_email: String = "".to_owned();
    if !_s_username.contains("@") {
        s_email.push_str(&_s_username.to_string());
        s_email.push_str("@");
        s_email.push_str(domain);
        if !use_ntlm {
            _s_username = s_email.to_string();
        }
    } else {
        s_email = _s_username.to_string().to_lowercase();
    }

    // For NTLM, format username as DOMAIN\user for sspi
    if use_ntlm && !_s_username.contains("\\") && !_s_username.contains("@") {
        let domain_upper = domain.split('.').next().unwrap_or(domain).to_uppercase();
        _s_username = format!("{}\\{}", domain_upper, _s_username);
    }

    // Validate and build NTLM password from NT hash if provided.
    // parse_hash returns None for both absent and malformed; use_ntlm already
    // distinguishes them, so a present-but-malformed hash is a hard error.
    let s_ntlm_password = if use_ntlm {
        match parse_hash(hashes).map(Zeroizing::new) {
            Some(nt) => Some(nt_hash_to_ntlm_password(&nt)),
            None => {
                error!("Invalid NT hash: expected 'LMHASH:NTHASH', ':NTHASH' or a bare 32-hex NT hash");
                return Err("invalid NT hash".into());
            }
        }
    } else {
        None
    };

    // Password prompt (skip for NTLM hash, Kerberos, and certificate auth)
    let s_password = if !use_ntlm && !_s_username.contains("not set") && !kerberos && !use_cert {
        match password {
            Some(p) => p.to_owned(),
            None => rpassword::prompt_password("Password: ").unwrap_or_else(|_| "not set".to_string()),
        }
    } else {
        password.unwrap_or("not set").to_owned()
    };

    debug!("IP: {}", ip.unwrap_or("not set"));
    debug!("PORT: {}", match port { Some(p) => p.to_string(), None => "not set".to_owned() });
    debug!("FQDN: {}", ldapfqdn.unwrap_or("not set"));
    debug!("Url: {}", s_url);
    debug!("Domain: {}", domain);
    debug!("Username: {}", _s_username);
    debug!("Email: {}", s_email.to_lowercase());
    if use_cert {
        debug!("Auth: certificate (Pass-the-Certificate)");
    } else if use_ntlm {
        debug!("Auth: NTLM pass-the-hash");
    } else {
        debug!("Password: {}", password_state(&s_password));
    }
    debug!("DC: {:?}", s_dc);
    debug!("Kerberos: {:?}", kerberos);

    Ok(LdapArgs {
        s_url: s_url.to_string(),
        _s_dc: s_dc,
        _s_email: s_email.to_string().to_lowercase(),
        s_username: if use_ntlm { _s_username.to_string() } else { s_email.to_string().to_lowercase() },
        s_password,
        s_ntlm_password,
    })
}

/// Encode an NT hash into a password string that triggers pass-the-hash
/// in the sspi crate's NTLM implementation.
fn nt_hash_to_ntlm_password(nt: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut hex = Zeroizing::new([0u8; 32]);
    for (i, &b) in nt.iter().enumerate() {
        hex[i * 2] = HEX[(b >> 4) as usize];
        hex[i * 2 + 1] = HEX[(b & 0x0F) as usize];
    }
    let mut password = String::with_capacity(16 * 3 + 256);
    for pair in hex.chunks_exact(2) {
        let low_byte = pair[0] as u32;
        let high_byte = pair[1] as u32;
        let code_point = (high_byte << 8) | low_byte;
        password.push(char::from_u32(code_point).unwrap_or('\0'));
    }
    for _ in 0..256 {
        password.push('\0');
    }
    password
}

/// Split an LDAP URL into `(scheme://, host, rest)`.
///
/// `host` never carries brackets nor the port, and `rest` starts right after it
/// (`:port`, `/path` or an empty string).
fn split_url(url: &str) -> Option<(&str, &str, &str)> {
    let scheme_end = url.find("://")? + 3;
    let prefix = &url[..scheme_end];
    let rest = &url[scheme_end..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let (host, host_end) = match authority.strip_prefix('[') {
        Some(bracketed) => {
            let close = bracketed.find(']')?;
            (&bracketed[..close], close + 2)
        }
        None => match authority.rfind(':') {
            Some(colon) => (&authority[..colon], colon),
            None => (authority, authority.len()),
        },
    };
    Some((prefix, host, &rest[host_end..]))
}

/// Host of an LDAP URL, without brackets nor port.
fn url_host(url: &str) -> &str {
    split_url(url).map(|(_, host, _)| host).unwrap_or("")
}

/// `url` with its host replaced by `host`, keeping the scheme, port and path.
fn with_host(url: &str, host: &str) -> String {
    let Some((prefix, _, tail)) = split_url(url) else {
        return url.to_string();
    };
    let rendered = if host.contains(':') { format!("[{host}]") } else { host.to_string() };
    format!("{prefix}{rendered}{tail}")
}

/// Resolve the host of an LDAP URL to an IP literal, returning the rewritten URL.
///
/// `getaddrinfo` hands name lookups to NSS, which `dlopen`s the configured NSS
/// modules (e.g. `libnss_mdns4_minimal.so.2`) and, through them, `libc.so.6`. In a
/// statically linked glibc binary that second libc re-runs `__libc_early_init` and
/// the process dies with a divide error (SIGFPE) instead of just failing to
/// resolve. Resolving with the in-tree trust-dns resolver keeps hostname lookups
/// away from NSS, so the URL carries an IP literal before anything connects.
///
/// Returns `None` when the URL already carries an IP literal (nothing to do), or
/// when resolution fails, in which case the caller keeps the original URL.
pub(crate) async fn resolve_url_host(s_url: &str) -> Option<String> {
    let host = url_host(s_url);
    if host.is_empty() || host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let ip = crate::modules::resolver::resolv::resolve_hostname(host).await?;
    debug!("Resolved {} to {}", host, ip);
    Some(with_host(s_url, &ip))
}

/// Function to prepare LDAP url.
fn prepare_ldap_url(ldaps: bool, ip: Option<&str>, port: Option<u16>, domain: &str) -> String {
    let protocol = if ldaps || port.unwrap_or(0) == 636 { "ldaps" } else { "ldap" };
    let target = match ip { Some(ip) => ip, None => domain };
    match port {
        Some(port) => format!("{protocol}://{target}:{port}"),
        None => format!("{protocol}://{target}"),
    }
}

/// Function to prepare LDAP DC from DOMAIN.LOCAL
pub fn prepare_ldap_dc(domain: &str) -> Vec<String> {
    let mut dc: String = "".to_owned();
    let mut naming_context: Vec<String> = Vec::new();
    if !domain.contains(".") {
        dc.push_str("DC=");
        dc.push_str(domain);
        naming_context.push(dc[..].to_string());
    } else {
        naming_context.push(domain_to_dc(domain));
    }
    naming_context.push(format!("{}{}", "CN=Configuration,", &dc[..]));
    naming_context
}

/// Function to make GSSAPI ldap connection.
#[cfg(not(feature = "nogssapi"))]
async fn gssapi_connection(
    ldap: &mut ldap3::Ldap,
    ldapfqdn: &str,
    domain: &str,
) -> Result<(), Box<dyn Error>> {
    ldap.sasl_gssapi_bind(ldapfqdn)
        .await?
        .success()
        .map_err(|e| format!("Kerberos authentication to {} failed: {e}", domain.to_uppercase()))?;
    info!("Connected to {} Active Directory!", domain.to_uppercase().bold().green());
    Ok(())
}

/// Get all namingContext for DC
pub async fn get_all_naming_contexts(ldap: &mut ldap3::Ldap) -> Result<Vec<String>, Box<dyn Error>> {
    let adapters: Vec<Box<dyn Adapter<_, _>>> = vec![
        Box::new(EntriesOnly::new()),
        Box::new(PagedResults::new(999)),
    ];
    let mut search = ldap.streaming_search_with(
        adapters,
        "",
        Scope::Base,
        "(objectClass=*)",
        vec!["namingContexts"],
    ).await?;

    let mut rs: Vec<SearchEntry> = Vec::new();
    while let Some(entry) = search.next().await? {
        rs.push(SearchEntry::construct(entry));
    }
    let res = search.finish().await.success();

    let mut naming_contexts: Vec<String> = Vec::new();
    match res {
        Ok(_res) => {
            debug!("All namingContexts collected!");
            for result in rs {
                for (_key, value) in &result.attrs {
                    for naming_context in value {
                        debug!("namingContext found: {}", &naming_context.bold().green());
                        naming_contexts.push(naming_context.to_string());
                    }
                }
            }
            naming_contexts.sort_by_key(|cn| {
                if cn.contains("CN=Schema") { 0 }
                else if cn.to_lowercase().starts_with("dc=") { 1 }
                else if cn.contains("CN=Configuration") { 2 }
                else { 3 }
            });
            for (i, nc) in naming_contexts.iter().enumerate() {
                trace!("NamingContext order [{}]: {}", i, nc);
            }
            return Ok(naming_contexts);
        }
        Err(err) => {
            error!("No namingContexts found! Reason: {err}");
        }
    }
    Ok(Vec::new())
}

// New type to implement Serialize and Deserialize for SearchEntry
#[derive(Debug, Clone, bincode::Encode, bincode::Decode)]
pub struct LdapSearchEntry {
    pub dn: String,
    pub attrs: HashMap<String, Vec<String>>,
    pub bin_attrs: HashMap<String, Vec<Vec<u8>>>,
}

impl From<SearchEntry> for LdapSearchEntry {
    fn from(entry: SearchEntry) -> Self {
        LdapSearchEntry { dn: entry.dn, attrs: entry.attrs, bin_attrs: entry.bin_attrs }
    }
}

impl From<LdapSearchEntry> for SearchEntry {
    fn from(entry: LdapSearchEntry) -> Self {
        SearchEntry { dn: entry.dn, attrs: entry.attrs, bin_attrs: entry.bin_attrs }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_high_parsing() {
        assert_eq!(range_high("member;range=0-1499"), Some(1499));
        assert_eq!(range_high("member;range=1500-2999"), Some(2999));
        assert_eq!(range_high("member;range=3000-*"), None); // final chunk
        assert_eq!(range_high("member"), None); // not ranged
        assert_eq!(range_high("member;range=bad"), None); // unparsable
    }

    #[test]
    fn password_state_never_shows_the_password() {
        assert_eq!(password_state("S3cret!"), "(set)");
        assert_eq!(password_state("not set"), "(not set)");
        assert_eq!(password_state(""), "(not set)");
    }

    #[test]
    fn ldap_args_zeroizes_passwords_and_implements_zeroize_on_drop() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<LdapArgs>();

        let mut args = LdapArgs {
            s_url: "ldaps://dc01.corp.local:636".to_string(),
            _s_dc: vec!["DC=corp,DC=local".to_string()],
            _s_email: "alice@corp.local".to_string(),
            s_username: "alice@corp.local".to_string(),
            s_password: "SuperSecretPassword!".to_string(),
            s_ntlm_password: Some("ntlm-encoded-secret".to_string()),
        };

        args.zeroize();
        assert!(args.s_password.is_empty());
        assert_eq!(args.s_ntlm_password, None);
        assert_eq!(args.s_url, "ldaps://dc01.corp.local:636");
        assert_eq!(args.s_username, "alice@corp.local");
    }

    #[test]
    fn nt_hash_encoding_roundtrip() {
        let nt = parse_hash(Some("aad3b435b51404eeaad3b435b51404ee")).unwrap();
        let password = nt_hash_to_ntlm_password(&nt);
        let utf16_bytes: Vec<u8> = password.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        assert!(utf16_bytes.len() > 512);
        let hash_portion = &utf16_bytes[..utf16_bytes.len() - 512];
        assert_eq!(hash_portion.len(), 32);
        assert_eq!(hash_portion, b"AAD3B435B51404EEAAD3B435B51404EE");
    }

    #[test]
    fn nt_hash_encoding_all_zeros() {
        let nt = parse_hash(Some("00000000000000000000000000000000")).unwrap();
        let password = nt_hash_to_ntlm_password(&nt);
        let utf16_bytes: Vec<u8> = password.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        assert!(utf16_bytes.len() > 512);
        let hash_portion = &utf16_bytes[..utf16_bytes.len() - 512];
        assert_eq!(hash_portion, b"00000000000000000000000000000000");
    }

    #[test]
    fn nt_hash_encoding_all_f() {
        let nt = parse_hash(Some("ffffffffffffffffffffffffffffffff")).unwrap();
        let password = nt_hash_to_ntlm_password(&nt);
        let utf16_bytes: Vec<u8> = password.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        assert!(utf16_bytes.len() > 512);
        let hash_portion = &utf16_bytes[..utf16_bytes.len() - 512];
        assert_eq!(hash_portion, b"FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF");
    }

    #[test]
    fn url_host_strips_scheme_and_port() {
        assert_eq!(url_host("ldaps://dc01.corp.local:636"), "dc01.corp.local");
        assert_eq!(url_host("ldap://dc01.corp.local"), "dc01.corp.local");
        assert_eq!(url_host("ldaps://dc01"), "dc01");
        assert_eq!(url_host("ldaps://10.0.0.5:636"), "10.0.0.5");
        assert_eq!(url_host("ldaps://[::1]:636"), "::1");
    }

    #[test]
    fn with_host_keeps_scheme_and_port() {
        assert_eq!(with_host("ldaps://dc01.corp.local:636", "10.0.0.5"), "ldaps://10.0.0.5:636");
        assert_eq!(with_host("ldap://dc01.corp.local", "10.0.0.5"), "ldap://10.0.0.5");
    }

    #[test]
    fn with_host_brackets_ipv6_literal() {
        assert_eq!(with_host("ldaps://dc01.corp.local:636", "::1"), "ldaps://[::1]:636");
    }

    #[tokio::test]
    async fn ip_literal_url_is_not_resolved_again() {
        assert_eq!(resolve_url_host("ldaps://10.0.0.5:636").await, None);
        assert_eq!(resolve_url_host("ldaps://[::1]:636").await, None);
    }
}