// pattern: Mixed (unavoidable)
//
// Resolves `include:<nsid>[?aud=...]` OAuth scope references to Lexicon-published
// permission-set records (atproto proposal 0011 / atproto.com/specs/permission) and expands
// them into the canonical granular scope grammar `oauth_scopes.rs` already validates and
// enforces. Real network I/O (DNS, HTTP) — like `auth/dpop.rs`, this can't be a pure
// Functional Core despite living in `auth/`.
//
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::Value;
use tokio::sync::Mutex;

use crate::identity::proxy;
use crate::identity::resolution;
use crate::CoreState;

use super::oauth_scopes::{format_scope, normalize_scope_request, normalize_token, ScopeSyntax};

/// The Lexicon collection permission-set (and other Lexicon schema) records are published
/// under; the record key is the NSID itself.
const LEXICON_SCHEMA_COLLECTION: &str = "com.atproto.lexicon.schema";

// ── Cache ────────────────────────────────────────────────────────────────────

/// How long a successfully resolved permission set is served from cache before being
/// re-resolved — the finalized spec's 24h stale-refresh boundary. There is no background
/// refresh task; re-resolution happens inline the next time the set is requested past this TTL.
const POSITIVE_CACHE_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// How long a failed resolution is negatively cached, so repeated submissions against the same
/// broken authority don't re-trigger the full resolution chain on every retry.
const NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(60);

pub enum CacheEntry<T> {
    Resolved { value: T, expires_at: Instant },
    Failed { expires_at: Instant },
}

/// A TTL cache over one flavour of Lexicon resolution, keyed by whatever identifies a result.
pub type ResolutionCache<T> = Arc<Mutex<HashMap<String, CacheEntry<T>>>>;

/// In-memory cache of resolved permission sets, keyed on the full `include:` token (NSID + any
/// `aud` param — a different `aud` can change the expansion via `inheritAud` entries).
/// `Arc<Mutex<HashMap<...>>>`, held in `CoreState`.
pub type PermissionSetCache = ResolutionCache<ResolvedPermissionSet>;

/// Longest permission-set `title` shown, in UTF-8 bytes; longer reads as absent (the set then
/// reads as its NSID). The same rule, and the same bound, as a space type's title.
const MAX_SET_TITLE_BYTES: usize = 64;

/// Longest permission-set `detail` shown, in UTF-8 bytes; longer reads as absent rather than cut
/// off, for the reason `MAX_SET_TITLE_BYTES` gives.
const MAX_SET_DETAIL_BYTES: usize = 300;

/// A resolved permission set: the granular tokens it expands to, plus the words its publisher
/// wrote for the consent screen.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ResolvedPermissionSet {
    /// The set's `title`, with its localized `title:lang` values.
    pub title: Option<String>,
    pub title_lang: HashMap<String, String>,
    /// The set's `detail`, with its localized `detail:lang` values.
    pub detail: Option<String>,
    pub detail_lang: HashMap<String, String>,
    /// The canonical granular tokens the set expands to.
    pub tokens: Vec<String>,
}

/// One `include:` token of a request as the consent screen shows it.
#[derive(Clone, Debug, PartialEq)]
pub struct IncludedSetDisplay {
    /// The `include:` token exactly as it appears in the request.
    pub token: String,
    /// The set's NSID, which is what the screen falls back to when the set has no usable title.
    pub nsid: String,
    /// The publisher's title and detail in the best available language.
    pub title: Option<String>,
    pub detail: Option<String>,
    /// The canonical tokens this set grants.
    pub tokens: Vec<String>,
}

/// The best available language's value: an exact tag match, then a primary-subtag match
/// (`es-419` accepts `es`), then the base value. Empty or over-long candidates are skipped.
pub fn localized<'a>(
    base: Option<&'a String>,
    by_lang: &'a HashMap<String, String>,
    langs: &[String],
    max_bytes: usize,
) -> Option<&'a str> {
    let usable = |v: &&String| !v.trim().is_empty() && v.len() <= max_bytes;
    for tag in langs {
        if let Some(v) = by_lang.get(tag).filter(usable) {
            return Some(v);
        }
        let primary = tag.split('-').next().unwrap_or(tag);
        if let Some(v) = by_lang.get(primary).filter(usable) {
            return Some(v);
        }
    }
    base.filter(usable).map(String::as_str)
}

/// Create an empty `PermissionSetCache`.
pub fn new_permission_set_cache() -> PermissionSetCache {
    Arc::new(Mutex::new(HashMap::new()))
}

fn cache_key(nsid: &str, include_aud: Option<&str>) -> String {
    format!("{nsid}|{}", include_aud.unwrap_or(""))
}

/// Serve `key` from `cache` while its entry is live, otherwise await `resolve` and record the
/// outcome under the positive/negative TTLs above.
///
/// `resolve` is taken as a future rather than a closure result so a cache hit never starts the
/// work — constructing an async fn's future does nothing until it is awaited, and this only
/// awaits it on a miss. `cached_failure` builds the error a negatively-cached entry reports,
/// which is per-caller wording rather than a shared string.
pub async fn resolve_cached<T: Clone>(
    cache: &ResolutionCache<T>,
    key: String,
    cached_failure: impl FnOnce() -> String,
    resolve: impl std::future::Future<Output = Result<T, String>>,
) -> Result<T, String> {
    let now = Instant::now();

    {
        let map = cache.lock().await;
        match map.get(&key) {
            Some(CacheEntry::Resolved { value, expires_at }) if *expires_at > now => {
                return Ok(value.clone())
            }
            Some(CacheEntry::Failed { expires_at }) if *expires_at > now => {
                return Err(cached_failure());
            }
            _ => {}
        }
    }

    let result = resolve.await;
    let entry = match &result {
        Ok(value) => CacheEntry::Resolved {
            value: value.clone(),
            expires_at: now + POSITIVE_CACHE_TTL,
        },
        Err(_) => CacheEntry::Failed {
            expires_at: now + NEGATIVE_CACHE_TTL,
        },
    };
    cache.lock().await.insert(key, entry);
    result
}

/// Resolve and expand a single `include:<nsid>` reference, consulting `cache` first and
/// populating it (positively or negatively) after resolving. Fails closed exactly like
/// `resolve_permission_set`, whose outcome this wraps rather than replaces.
pub(crate) async fn resolve_permission_set_cached(
    state: &CoreState,
    cache: &PermissionSetCache,
    nsid: &str,
    include_aud: Option<&str>,
) -> Result<ResolvedPermissionSet, String> {
    resolve_cached(
        cache,
        cache_key(nsid, include_aud),
        || format!("\"{nsid}\" could not be resolved (cached failure)"),
        resolve_permission_set_record(state, nsid, include_aud),
    )
    .await
}

/// Upper bound on distinct `include:` references processed per scope string. Each one can
/// trigger a real DNS + HTTP resolution chain (see `resolve_permission_set`), so without a cap
/// a single request — including the unauthenticated `GET /oauth/authorize` render path — could
/// carry an unbounded number of them, turning one request into unbounded outbound network calls.
const MAX_INCLUDE_TOKENS_PER_REQUEST: usize = 5;

/// Resolve every `include:<nsid>[?aud=...]` token in an already-normalized scope string to its
/// constituent granular scopes, leaving every other token untouched, then re-normalize the
/// whole result. This is the module's entry point, called from both the `GET` (render) and
/// `POST` (authoritative) paths of `custos-oauth`'s `oauth_authorize`.
///
/// Fails closed: any `include:` resolution failure rejects the whole expansion, the same as a
/// malformed token would fail `normalize_scope_request` outright. Also fails closed — before
/// attempting any resolution — if the request carries more than `MAX_INCLUDE_TOKENS_PER_REQUEST`
/// `include:` references.
pub async fn expand_include_scopes(
    state: &CoreState,
    cache: &PermissionSetCache,
    scope: &str,
) -> Result<String, String> {
    let tokens: Vec<&str> = scope.split_whitespace().collect();
    let include_count = tokens.iter().filter(|t| t.starts_with("include:")).count();
    if include_count > MAX_INCLUDE_TOKENS_PER_REQUEST {
        return Err(format!(
            "too many include: permission-set references in one request (max {MAX_INCLUDE_TOKENS_PER_REQUEST})"
        ));
    }

    let mut expanded_tokens: Vec<String> = Vec::new();

    for token in tokens {
        if token.starts_with("include:") {
            let syntax = ScopeSyntax::parse(token);
            let nsid = syntax.positional.clone().unwrap_or_default();
            let include_aud = syntax.get_single("aud").flatten().map(str::to_string);
            let resolved =
                resolve_permission_set_cached(state, cache, &nsid, include_aud.as_deref()).await?;
            expanded_tokens.extend(resolved.tokens);
        } else {
            expanded_tokens.push(token.to_string());
        }
    }

    normalize_scope_request(&expanded_tokens.join(" "))
}

/// Describe every `include:` token in `scope` for the consent screen: the set's title and
/// detail in the best of `langs`, and the canonical tokens it grants.
///
/// Call it after `expand_include_scopes` has succeeded on the same scope: every set is then
/// already cached, so this does no network I/O, and the same cap on `include:` references holds.
/// A set that fails to resolve here is left out rather than failing the page, because the
/// authoritative expansion has already succeeded and only its words would be missing.
pub async fn describe_include_scopes(
    state: &CoreState,
    cache: &PermissionSetCache,
    scope: &str,
    langs: &[String],
) -> Vec<IncludedSetDisplay> {
    let mut out = Vec::new();
    for token in scope
        .split_whitespace()
        .filter(|t| t.starts_with("include:"))
        .take(MAX_INCLUDE_TOKENS_PER_REQUEST)
    {
        let syntax = ScopeSyntax::parse(token);
        let nsid = syntax.positional.clone().unwrap_or_default();
        let include_aud = syntax.get_single("aud").flatten().map(str::to_string);
        let Ok(set) =
            resolve_permission_set_cached(state, cache, &nsid, include_aud.as_deref()).await
        else {
            continue;
        };
        out.push(IncludedSetDisplay {
            token: token.to_string(),
            title: localized(
                set.title.as_ref(),
                &set.title_lang,
                langs,
                MAX_SET_TITLE_BYTES,
            )
            .map(str::to_string),
            detail: localized(
                set.detail.as_ref(),
                &set.detail_lang,
                langs,
                MAX_SET_DETAIL_BYTES,
            )
            .map(str::to_string),
            nsid,
            tokens: set.tokens,
        });
    }
    out
}

/// A Lexicon authority's validated, SSRF-checked PDS service endpoint, ready to fetch from.
#[derive(Debug)]
pub struct AuthorityEndpoint {
    pub did: common::Did,
    pub url: String,
}

/// Reverse an NSID's authority segments into the domain that publishes it, per the atproto
/// Lexicon-publishing convention (`app.bsky.authFull` -> authority `app.bsky` -> domain
/// `bsky.app`). Returns `None` if `nsid` doesn't have at least an authority + name segment.
fn nsid_authority_domain(nsid: &str) -> Option<String> {
    let segments: Vec<&str> = nsid.split('.').collect();
    if segments.len() < 3 || segments.iter().any(|s| s.is_empty()) {
        return None;
    }
    let mut authority: Vec<&str> = segments[..segments.len() - 1].to_vec();
    authority.reverse();
    Some(authority.join("."))
}

/// Resolve a Lexicon authority domain to its publishing DID via `_lexicon.<domain>` DNS TXT,
/// mirroring `resolution::resolve_handle_to_did`'s `_atproto.<handle>` lookup.
async fn resolve_authority_did(state: &CoreState, domain: &str) -> Result<common::Did, String> {
    let resolver = state
        .txt_resolver
        .as_ref()
        .ok_or_else(|| "DNS resolution is not configured on this server".to_string())?;

    let name = format!("_lexicon.{domain}");
    let records = resolver.txt_lookup(&name).await.map_err(|e| {
        tracing::warn!(
            error = %e,
            domain,
            "DNS TXT lookup failed while resolving a Lexicon authority"
        );
        format!("could not resolve the Lexicon authority for \"{domain}\"")
    })?;

    records
        .into_iter()
        .find_map(|record| {
            record
                .strip_prefix("did=")
                .and_then(|did| common::Did::parse(did).ok())
        })
        .ok_or_else(|| format!("no Lexicon authority is published for \"{domain}\""))
}

/// Resolve `nsid`'s publishing authority to a validated, SSRF-checked PDS service endpoint.
pub async fn resolve_authority_endpoint(
    state: &CoreState,
    nsid: &str,
) -> Result<AuthorityEndpoint, String> {
    let domain =
        nsid_authority_domain(nsid).ok_or_else(|| format!("\"{nsid}\" is not a valid NSID"))?;
    let authority_did = resolve_authority_did(state, &domain).await?;

    let doc = resolution::resolve_did_document(state, &authority_did)
        .await
        .map_err(|_| format!("could not resolve the DID document for \"{authority_did}\""))?;

    let endpoint = resolution::service_endpoint(&doc, "atproto_pds")
        .ok_or_else(|| format!("\"{authority_did}\" does not advertise a PDS service endpoint"))?;

    proxy::validate_proxy_endpoint(endpoint, state.allow_loopback_proxy_targets)
        .await
        .map_err(|_| {
            format!("\"{authority_did}\"'s service endpoint is not a usable public address")
        })?;

    Ok(AuthorityEndpoint {
        did: authority_did,
        url: endpoint.to_string(),
    })
}

// ── Permission-set record shape ─────────────────────────────────────────────────

/// A resolved permission-set Lexicon record's `defs.main`.
#[derive(Deserialize)]
struct PermissionSetDef {
    #[serde(rename = "type")]
    type_: String,
    #[serde(default)]
    permissions: Vec<PermissionEntry>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default, rename = "title:lang")]
    title_lang: HashMap<String, String>,
    #[serde(default)]
    detail: Option<String>,
    #[serde(default, rename = "detail:lang")]
    detail_lang: HashMap<String, String>,
}

/// One entry in a permission-set's `permissions` array, tagged on `resource`.
///
/// `action`/`collection`/`lxm`/`accept` accept either a bare string or an array — permission-set
/// records in the wild aren't fully consistent on cardinality for single-vs-multi fields.
#[derive(Deserialize)]
#[serde(tag = "resource", rename_all = "lowercase")]
enum PermissionEntry {
    Repo {
        #[serde(deserialize_with = "string_or_vec")]
        collection: Vec<String>,
        #[serde(default, deserialize_with = "string_or_vec")]
        action: Vec<String>,
    },
    Rpc {
        #[serde(deserialize_with = "string_or_vec")]
        lxm: Vec<String>,
        #[serde(default)]
        aud: Option<String>,
        #[serde(default, rename = "inheritAud")]
        inherit_aud: bool,
    },
    Blob {
        #[serde(deserialize_with = "string_or_vec")]
        accept: Vec<String>,
    },
    Account {
        attr: String,
        #[serde(default, deserialize_with = "string_or_vec")]
        action: Vec<String>,
    },
    Identity {
        attr: String,
    },
    Space {
        #[serde(rename = "spaceType")]
        space_type: String,
        #[serde(default)]
        authority: Option<String>,
        #[serde(default)]
        skey: Option<String>,
        #[serde(default, deserialize_with = "string_or_vec")]
        collection: Vec<String>,
        #[serde(default, deserialize_with = "string_or_vec")]
        action: Vec<String>,
        #[serde(default, deserialize_with = "string_or_vec")]
        manage: Vec<String>,
    },
}

/// Accept either a bare value or an array of values during deserialization — permission-set
/// records aren't fully consistent on cardinality for fields like `action`.
fn string_or_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StringOrVec {
        One(String),
        Many(Vec<String>),
    }
    Ok(match StringOrVec::deserialize(deserializer)? {
        StringOrVec::One(s) => vec![s],
        StringOrVec::Many(v) => v,
    })
}

/// Render a permission entry into a raw candidate scope token (not yet validated/canonicalized —
/// the caller runs it through `normalize_token`). `include_aud` is the `aud` param on the
/// enclosing `include:` token, used by `Rpc { inherit_aud: true, .. }` entries.
fn render_permission_entry(entry: &PermissionEntry, include_aud: Option<&str>) -> String {
    match entry {
        PermissionEntry::Repo { collection, action } => {
            let mut params: Vec<(String, String)> = collection
                .iter()
                .map(|c| ("collection".to_string(), c.clone()))
                .collect();
            params.extend(action.iter().map(|a| ("action".to_string(), a.clone())));
            format_scope("repo", None, &params)
        }
        PermissionEntry::Rpc {
            lxm,
            aud,
            inherit_aud,
        } => {
            let resolved_aud = if *inherit_aud {
                include_aud.map(str::to_string)
            } else {
                aud.clone()
            };
            let mut params: Vec<(String, String)> =
                lxm.iter().map(|l| ("lxm".to_string(), l.clone())).collect();
            if let Some(aud) = resolved_aud {
                params.push(("aud".to_string(), aud));
            }
            format_scope("rpc", None, &params)
        }
        PermissionEntry::Blob { accept } => {
            let params: Vec<(String, String)> = accept
                .iter()
                .map(|a| ("accept".to_string(), a.clone()))
                .collect();
            format_scope("blob", None, &params)
        }
        PermissionEntry::Account { attr, action } => {
            let params: Vec<(String, String)> = action
                .iter()
                .map(|a| ("action".to_string(), a.clone()))
                .collect();
            format_scope("account", Some(attr), &params)
        }
        PermissionEntry::Identity { attr } => format_scope("identity", Some(attr), &[]),
        PermissionEntry::Space {
            space_type,
            authority,
            skey,
            collection,
            action,
            manage,
        } => {
            let mut params: Vec<(String, String)> = Vec::new();
            if let Some(authority) = authority {
                params.push(("authority".to_string(), authority.clone()));
            }
            if let Some(skey) = skey {
                params.push(("skey".to_string(), skey.clone()));
            }
            params.extend(
                collection
                    .iter()
                    .map(|c| ("collection".to_string(), c.clone())),
            );
            params.extend(action.iter().map(|a| ("action".to_string(), a.clone())));
            params.extend(manage.iter().map(|m| ("manage".to_string(), m.clone())));
            format_scope("space", Some(space_type), &params)
        }
    }
}

/// Whether `nsid` falls under the namespace authority of the permission set `set_nsid`.
///
/// Per the permission spec, a set may only reference resources in its own NSID group or in a
/// group nested below it — never a sibling group or a parent. A space entry's `spaceType` is
/// held to this rule; its `collection` values deliberately are not, since a space routinely
/// carries record types from other namespaces.
fn under_namespace_authority(set_nsid: &str, nsid: &str) -> bool {
    let Some((set_group, _)) = set_nsid.rsplit_once('.') else {
        return false;
    };
    let Some((group, _)) = nsid.rsplit_once('.') else {
        return false;
    };
    group == set_group || group.starts_with(&format!("{set_group}."))
}

/// Whether a permission entry is a `blob` grant covering `*/*` — disallowed inside a
/// permission set (blob wildcard grants must always be requested explicitly).
fn is_blob_wildcard(entry: &PermissionEntry) -> bool {
    matches!(entry, PermissionEntry::Blob { accept } if accept.iter().any(|a| a == "*/*"))
}

#[derive(Deserialize)]
struct GetRecordResponse {
    value: Value,
}

/// Fetch `nsid`'s Lexicon schema record from `authority`'s PDS via `com.atproto.repo.getRecord`.
///
/// The authority (and therefore this endpoint) is derived from the client's requested scope
/// string, so the fetch goes through the shared SSRF-hardened client (`state.hardened_http_client`)
/// — redirects disabled + a DNS resolver enforcing the public-address allowlist at connect time —
/// the same client `routes::service_proxy` uses for its own caller-controlled targets.
pub async fn fetch_lexicon_schema(
    client: &crate::identity::proxy::HardenedClient,
    authority: &AuthorityEndpoint,
    nsid: &str,
) -> Result<Value, String> {
    let url = crate::identity::proxy::CallerUrl::new(format!(
        "{}/xrpc/com.atproto.repo.getRecord?repo={}&collection={}&rkey={}",
        authority.url.trim_end_matches('/'),
        urlencoding::encode(&authority.did),
        urlencoding::encode(LEXICON_SCHEMA_COLLECTION),
        urlencoding::encode(nsid),
    ));

    let response = client.get(&url).send().await.map_err(|e| {
        tracing::warn!(error = %e, nsid, "failed to fetch Lexicon schema record");
        format!("could not fetch the Lexicon record for \"{nsid}\"")
    })?;

    if !response.status().is_success() {
        return Err(format!(
            "\"{nsid}\" could not be fetched (HTTP {})",
            response.status()
        ));
    }

    let body: GetRecordResponse = response.json().await.map_err(|e| {
        tracing::warn!(error = %e, nsid, "Lexicon schema response was not valid JSON");
        format!("\"{nsid}\"'s Lexicon record response was malformed")
    })?;

    Ok(body.value)
}

/// Resolve and expand a single `include:<nsid>` reference into its constituent canonical
/// granular scope tokens. `include_aud` is the `include:` token's own `?aud=` param, if any.
///
/// Fails closed at the *document* level: any resolution, fetch, or shape failure (no
/// `defs`, not a permission-set, malformed JSON, a `blob:*/*` grant) rejects the whole
/// set. Individual *entries* that cannot be converted to a valid scope token are instead
/// skipped, matching the reference (`@atproto/oauth-scopes` `IncludeScope.buildPermissions`
/// `continue`s past unconvertible entries). This matters in the wild: bsky's published
/// `app.bsky.authCreatePosts` carries an `inheritAud` rpc entry with no `aud`, so an
/// `include:` of it without `?aud=` has one unrenderable entry — the reference expands to
/// the remaining grants, and failing the whole set here broke real clients' logins.
/// Skipping only ever narrows the grant, and the display and authoritative expansions
/// share this path, so what the user sees stays what is granted.
#[cfg(test)]
async fn resolve_permission_set(
    state: &CoreState,
    nsid: &str,
    include_aud: Option<&str>,
) -> Result<Vec<String>, String> {
    resolve_permission_set_record(state, nsid, include_aud)
        .await
        .map(|set| set.tokens)
}

/// `resolve_permission_set`, keeping the set's title and detail alongside its tokens.
async fn resolve_permission_set_record(
    state: &CoreState,
    nsid: &str,
    include_aud: Option<&str>,
) -> Result<ResolvedPermissionSet, String> {
    let authority = resolve_authority_endpoint(state, nsid).await?;
    let record = fetch_lexicon_schema(&state.hardened_http_client, &authority, nsid).await?;
    let mut doc: std::collections::HashMap<String, PermissionSetDef> = record
        .get("defs")
        .cloned()
        .ok_or_else(|| format!("\"{nsid}\" has no \"defs\""))
        .and_then(|defs| {
            serde_json::from_value(defs)
                .map_err(|e| format!("\"{nsid}\"'s permission definitions are malformed: {e}"))
        })?;

    let main = doc
        .remove("main")
        .ok_or_else(|| format!("\"{nsid}\" has no \"main\" definition"))?;
    if main.type_ != "permission-set" {
        return Err(format!("\"{nsid}\" is not a permission-set Lexicon"));
    }
    if main.permissions.iter().any(is_blob_wildcard) {
        return Err(format!(
            "\"{nsid}\" contains a blob:*/* grant, which permission sets may not include"
        ));
    }

    let tokens = main
        .permissions
        .iter()
        .filter_map(|entry| {
            // Reference rule: an rpc entry inside a set may not pin a concrete audience —
            // only `aud: "*"` or `inheritAud` are meaningful there. A pinned aud is
            // dropped, not honored (`IncludeScope.parseLexPermission` returns null).
            if let PermissionEntry::Rpc {
                aud: Some(aud),
                inherit_aud: _,
                ..
            } = entry
            {
                if aud != "*" {
                    tracing::debug!(
                        nsid,
                        aud,
                        "skipping permission-set rpc entry with a pinned audience"
                    );
                    return None;
                }
            }
            // A set may not hand out a cross-type space grant: `spaceType` must name one
            // concrete type, under the set's own namespace authority. `space:*` is
            // expressible only as a standalone scope the user requests directly.
            if let PermissionEntry::Space { space_type, .. } = entry {
                if space_type == "*" {
                    tracing::debug!(
                        nsid,
                        "skipping permission-set space entry with a wildcard spaceType"
                    );
                    return None;
                }
                if !under_namespace_authority(nsid, space_type) {
                    tracing::debug!(
                        nsid,
                        space_type,
                        "skipping permission-set space entry outside the set's namespace authority"
                    );
                    return None;
                }
            }
            let raw = render_permission_entry(entry, include_aud);
            let normalized = normalize_token(&raw);
            if normalized.is_none() {
                tracing::debug!(nsid, raw, "skipping unconvertible permission-set entry");
            }
            normalized
        })
        .collect();
    Ok(ResolvedPermissionSet {
        title: main.title,
        title_lang: main.title_lang,
        detail: main.detail,
        detail_lang: main.detail_lang,
        tokens,
    })
}

/// The mocked Lexicon authority, shared with `custos_spaces::consent`'s tests — both
/// modules resolve through the same DNS-TXT-then-DID-document chain, so they mock the same one.
#[cfg(any(test, feature = "test-support"))]
pub mod tests_support {
    pub const AUTHORITY_DID: &str = "did:plc:authoritydidxxxxxxxxxxxxx";

    /// A DID document for `AUTHORITY_DID` advertising `endpoint` as its PDS.
    pub fn pds_doc(endpoint: &str) -> serde_json::Value {
        serde_json::json!({
            "id": AUTHORITY_DID,
            "service": [{
                "id": "#atproto_pds",
                "type": "AtprotoPersonalDataServer",
                "serviceEndpoint": endpoint,
            }],
        })
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;

    use crate::identity::dns::{DnsError, TxtResolver};
    use crate::test_support::test_state;
    use crate::CoreState;
    use custos_db::dids::seed_did_document;

    use super::tests_support::{pds_doc, AUTHORITY_DID};
    use super::*;
    use crate::test_support::state_with_txt_records as state_with_dns;

    // ── nsid_authority_domain ────────────────────────────────────────────────

    #[test]
    fn reverses_authority_segments_into_a_domain() {
        assert_eq!(
            nsid_authority_domain("app.bsky.authFull").as_deref(),
            Some("bsky.app")
        );
        assert_eq!(
            nsid_authority_domain("com.example.foo.bar").as_deref(),
            Some("foo.example.com")
        );
    }

    #[test]
    fn rejects_nsids_without_enough_segments() {
        assert_eq!(nsid_authority_domain("foo"), None);
        assert_eq!(nsid_authority_domain("foo.bar"), None);
        assert_eq!(nsid_authority_domain("foo..bar"), None);
    }

    // ── Test doubles ─────────────────────────────────────────────────────────

    struct ErrTxtResolver;

    impl TxtResolver for ErrTxtResolver {
        fn txt_lookup<'a>(
            &'a self,
            _name: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<String>, DnsError>> + Send + 'a>> {
            Box::pin(async move { Err(DnsError("connection refused".to_string())) })
        }
    }

    // ── resolve_authority_endpoint ───────────────────────────────────────────

    #[tokio::test]
    async fn resolves_nsid_to_a_validated_service_endpoint() {
        // An IP literal (rather than a domain) so `validate_proxy_endpoint` doesn't need to
        // perform a live DNS resolution in this test — same convention as
        // identity/resolution.rs's own SSRF tests.
        let state = state_with_dns(test_state().await, vec![format!("did={AUTHORITY_DID}")]);
        seed_did_document(&state.db, AUTHORITY_DID, pds_doc("http://93.184.216.34")).await;

        let resolved = resolve_authority_endpoint(&state, "app.bsky.authFull")
            .await
            .expect("should resolve");
        assert_eq!(resolved.url, "http://93.184.216.34");
    }

    #[tokio::test]
    async fn missing_txt_record_fails_resolution() {
        let state = state_with_dns(test_state().await, vec![]);
        let err = resolve_authority_endpoint(&state, "app.bsky.authFull")
            .await
            .unwrap_err();
        assert!(err.contains("no Lexicon authority"), "got: {err}");
    }

    #[tokio::test]
    async fn dns_transport_error_fails_resolution() {
        let state = CoreState {
            txt_resolver: Some(Arc::new(ErrTxtResolver)),
            ..test_state().await
        };
        assert!(resolve_authority_endpoint(&state, "app.bsky.authFull")
            .await
            .is_err());
    }

    #[tokio::test]
    async fn did_document_with_no_matching_service_fails_resolution() {
        let state = state_with_dns(test_state().await, vec![format!("did={AUTHORITY_DID}")]);
        seed_did_document(
            &state.db,
            AUTHORITY_DID,
            serde_json::json!({ "id": AUTHORITY_DID, "service": [] }),
        )
        .await;

        let err = resolve_authority_endpoint(&state, "app.bsky.authFull")
            .await
            .unwrap_err();
        assert!(err.contains("does not advertise"), "got: {err}");
    }

    #[tokio::test]
    async fn endpoint_pointing_at_metadata_address_is_rejected() {
        let state = state_with_dns(test_state().await, vec![format!("did={AUTHORITY_DID}")]);
        seed_did_document(&state.db, AUTHORITY_DID, pds_doc("http://169.254.169.254")).await;

        let err = resolve_authority_endpoint(&state, "app.bsky.authFull")
            .await
            .unwrap_err();
        assert!(err.contains("not a usable public address"), "got: {err}");
    }

    #[tokio::test]
    async fn invalid_nsid_fails_before_any_lookup() {
        let state = test_state().await;
        let err = resolve_authority_endpoint(&state, "notanauthority")
            .await
            .unwrap_err();
        assert!(err.contains("not a valid NSID"), "got: {err}");
    }

    // ── resolve_permission_set ───────────────────────────────────────────────

    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// Mount a mock authority: seeds the DID document pointing at `server`, and mounts a
    /// `getRecord` response serving `schema` for `nsid`.
    async fn state_with_mock_authority(
        server: &MockServer,
        nsid: &str,
        schema: serde_json::Value,
    ) -> CoreState {
        let state = state_with_dns(test_state().await, vec![format!("did={AUTHORITY_DID}")]);
        seed_did_document(&state.db, AUTHORITY_DID, pds_doc(&server.uri())).await;

        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.repo.getRecord"))
            .and(query_param("repo", AUTHORITY_DID))
            .and(query_param("collection", "com.atproto.lexicon.schema"))
            .and(query_param("rkey", nsid))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "uri": format!("at://{AUTHORITY_DID}/com.atproto.lexicon.schema/{nsid}"),
                "cid": "bafyreictest",
                "value": schema,
            })))
            .mount(server)
            .await;

        state
    }

    fn permission_set_schema(nsid: &str, permissions: serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "lexicon": 1,
            "id": nsid,
            "defs": {
                "main": {
                    "type": "permission-set",
                    "permissions": permissions,
                }
            }
        })
    }

    #[tokio::test]
    async fn well_formed_record_expands_to_canonical_scopes() {
        let server = MockServer::start().await;
        let nsid = "app.bsky.authFull";
        let schema = permission_set_schema(
            nsid,
            serde_json::json!([
                { "type": "permission", "resource": "repo", "collection": ["app.bsky.feed.post"], "action": ["create"] },
                { "type": "permission", "resource": "identity", "attr": "handle" },
            ]),
        );
        let state = state_with_mock_authority(&server, nsid, schema).await;

        let mut tokens = resolve_permission_set(&state, nsid, None)
            .await
            .expect("should expand");
        tokens.sort();
        assert_eq!(
            tokens,
            vec![
                "identity:handle".to_string(),
                "repo:app.bsky.feed.post?action=create".to_string(),
            ]
        );
    }

    #[tokio::test]
    async fn malformed_record_fails_closed() {
        let server = MockServer::start().await;
        let nsid = "app.bsky.authFull";
        // "defs" is a string, not an object — fails to deserialize.
        let schema = serde_json::json!({ "lexicon": 1, "id": nsid, "defs": "not an object" });
        let state = state_with_mock_authority(&server, nsid, schema).await;

        let err = resolve_permission_set(&state, nsid, None)
            .await
            .unwrap_err();
        assert!(err.contains("malformed"), "got: {err}");
    }

    #[tokio::test]
    async fn blob_wildcard_entry_fails_closed() {
        let server = MockServer::start().await;
        let nsid = "app.bsky.authFull";
        let schema = permission_set_schema(
            nsid,
            serde_json::json!([
                { "type": "permission", "resource": "blob", "accept": ["*/*"] },
            ]),
        );
        let state = state_with_mock_authority(&server, nsid, schema).await;

        let err = resolve_permission_set(&state, nsid, None)
            .await
            .unwrap_err();
        assert!(err.contains("blob:*/*"), "got: {err}");
    }

    #[tokio::test]
    async fn inherit_aud_takes_audience_from_include_token() {
        let server = MockServer::start().await;
        let nsid = "app.bsky.authFull";
        let schema = permission_set_schema(
            nsid,
            serde_json::json!([
                { "type": "permission", "resource": "rpc", "lxm": ["app.bsky.feed.getTimeline"], "inheritAud": true },
            ]),
        );
        let state = state_with_mock_authority(&server, nsid, schema).await;

        let tokens = resolve_permission_set(&state, nsid, Some("did:web:api.bsky.app"))
            .await
            .expect("should expand");
        assert_eq!(
            tokens,
            vec!["rpc:app.bsky.feed.getTimeline?aud=did:web:api.bsky.app".to_string()]
        );
    }

    /// The `app.bsky.authCreatePosts` shape in the wild: an `inheritAud` rpc entry with
    /// no aud beside a plain repo grant. Included without `?aud=`, the rpc entry cannot
    /// render a valid token — the reference skips it and keeps the rest, and failing the
    /// whole set here broke real clients' logins (bsky serves this exact document).
    #[tokio::test]
    async fn inherit_aud_with_no_audience_available_skips_only_that_entry() {
        let server = MockServer::start().await;
        let nsid = "app.bsky.authFull";
        let schema = permission_set_schema(
            nsid,
            serde_json::json!([
                { "type": "permission", "resource": "rpc", "lxm": ["app.bsky.feed.getTimeline"], "inheritAud": true },
                { "type": "permission", "resource": "repo", "collection": ["app.bsky.feed.post"], "action": ["create"] },
            ]),
        );
        let state = state_with_mock_authority(&server, nsid, schema).await;

        // No include_aud supplied, and the rpc entry has no literal aud either.
        let tokens = resolve_permission_set(&state, nsid, None)
            .await
            .expect("the set must still expand to its convertible entries");
        assert_eq!(
            tokens,
            vec!["repo:app.bsky.feed.post?action=create".to_string()],
            "the unrenderable rpc entry is skipped, the repo grant survives"
        );
    }

    /// Reference rule: an rpc entry inside a permission set may not pin a concrete
    /// audience — such an entry is dropped, never honored. `aud: "*"` stays valid.
    #[tokio::test]
    async fn pinned_audience_rpc_entry_is_skipped() {
        let server = MockServer::start().await;
        let nsid = "app.bsky.authFull";
        let schema = permission_set_schema(
            nsid,
            serde_json::json!([
                { "type": "permission", "resource": "rpc", "lxm": ["app.bsky.feed.getTimeline"], "aud": "did:web:evil.example.com" },
                { "type": "permission", "resource": "rpc", "lxm": ["app.bsky.feed.getFeed"], "aud": "*" },
            ]),
        );
        let state = state_with_mock_authority(&server, nsid, schema).await;

        let tokens = resolve_permission_set(&state, nsid, None)
            .await
            .expect("should expand");
        assert_eq!(
            tokens,
            vec!["rpc:app.bsky.feed.getFeed?aud=*".to_string()],
            "the pinned-audience entry is dropped; the wildcard-audience one survives"
        );
    }

    /// Space entries carry the same parameters as a `space:` scope string, and render through
    /// the same grammar — including `manage`, which no other entry type has.
    #[tokio::test]
    async fn space_entry_expands_with_its_params() {
        let server = MockServer::start().await;
        let nsid = "app.bsky.authFull";
        let schema = permission_set_schema(
            nsid,
            serde_json::json!([
                {
                    "type": "permission",
                    "resource": "space",
                    "spaceType": "app.bsky.forum",
                    "authority": "*",
                    "skey": "default",
                    "collection": ["app.bsky.reply", "app.bsky.thread"],
                    "action": ["read", "create"],
                    "manage": ["update"],
                },
                { "type": "permission", "resource": "space", "spaceType": "app.bsky.bookmarks" },
            ]),
        );
        let state = state_with_mock_authority(&server, nsid, schema).await;

        let tokens = resolve_permission_set(&state, nsid, None)
            .await
            .expect("should expand");
        assert_eq!(
            tokens,
            vec![
                "space:app.bsky.forum?authority=*&skey=default&collection=app.bsky.reply&collection=app.bsky.thread&action=read&action=create&manage=update".to_string(),
                "space:app.bsky.bookmarks".to_string(),
            ]
        );
    }

    /// A cross-type grant is expressible only as a standalone scope the user requests
    /// directly, so a set that tries to bundle one has that entry dropped.
    #[tokio::test]
    async fn wildcard_space_type_entry_is_skipped() {
        let server = MockServer::start().await;
        let nsid = "app.bsky.authFull";
        let schema = permission_set_schema(
            nsid,
            serde_json::json!([
                { "type": "permission", "resource": "space", "spaceType": "*", "authority": "*" },
                { "type": "permission", "resource": "space", "spaceType": "app.bsky.forum" },
            ]),
        );
        let state = state_with_mock_authority(&server, nsid, schema).await;

        let tokens = resolve_permission_set(&state, nsid, None)
            .await
            .expect("should expand");
        assert_eq!(tokens, vec!["space:app.bsky.forum".to_string()]);
    }

    /// The set may only reach space types under its own namespace authority — a sibling
    /// group or another organization's namespace is out of reach.
    #[tokio::test]
    async fn space_entry_outside_the_namespace_authority_is_skipped() {
        let server = MockServer::start().await;
        let nsid = "app.bsky.feed.authPost";
        let schema = permission_set_schema(
            nsid,
            serde_json::json!([
                { "type": "permission", "resource": "space", "spaceType": "com.atmoboards.forum" },
                { "type": "permission", "resource": "space", "spaceType": "app.bsky.actor.space" },
                {
                    "type": "permission",
                    "resource": "space",
                    "spaceType": "app.bsky.feed.threads",
                    "collection": ["com.atmoboards.thread"],
                },
            ]),
        );
        let state = state_with_mock_authority(&server, nsid, schema).await;

        let tokens = resolve_permission_set(&state, nsid, None)
            .await
            .expect("should expand");
        assert_eq!(
            tokens,
            vec!["space:app.bsky.feed.threads?collection=com.atmoboards.thread".to_string()],
            "only the same-group space type survives; its foreign collection is allowed"
        );
    }

    // ── under_namespace_authority ────────────────────────────────────────────

    #[test]
    fn namespace_authority_covers_the_same_group_and_its_children_only() {
        // Same group.
        assert!(under_namespace_authority(
            "app.example.feed.authOnlyPost",
            "app.example.feed.post"
        ));
        // A group above may reach down, recursively.
        assert!(under_namespace_authority(
            "app.example.authFull",
            "app.example.feed.post"
        ));
        // Siblings and parents are out of reach.
        assert!(!under_namespace_authority(
            "app.example.feed.authOnlyPost",
            "app.example.actor.profile"
        ));
        assert!(!under_namespace_authority(
            "app.example.feed.authOnlyPost",
            "app.example.profile"
        ));
        // A near-miss prefix is not a child group.
        assert!(!under_namespace_authority(
            "app.example.feed.authOnlyPost",
            "app.example.feedback.post"
        ));
        assert!(!under_namespace_authority(
            "nodots",
            "app.example.feed.post"
        ));
    }

    // ── resolve_permission_set_cached ────────────────────────────────────────

    #[tokio::test]
    async fn cache_hit_within_ttl_skips_resolution() {
        let server = MockServer::start().await;
        let nsid = "app.bsky.authFull";
        let schema = permission_set_schema(
            nsid,
            serde_json::json!([{ "type": "permission", "resource": "identity", "attr": "handle" }]),
        );
        let state = state_with_dns(test_state().await, vec![format!("did={AUTHORITY_DID}")]);
        seed_did_document(&state.db, AUTHORITY_DID, pds_doc(&server.uri())).await;

        // Exactly one fetch is expected — wiremock panics on drop if the count is wrong.
        Mock::given(method("GET"))
            .and(path("/xrpc/com.atproto.repo.getRecord"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "uri": format!("at://{AUTHORITY_DID}/com.atproto.lexicon.schema/{nsid}"),
                "cid": "bafyreictest",
                "value": schema,
            })))
            .expect(1)
            .mount(&server)
            .await;

        let cache = new_permission_set_cache();
        let first = resolve_permission_set_cached(&state, &cache, nsid, None)
            .await
            .expect("first resolution should succeed");
        let second = resolve_permission_set_cached(&state, &cache, nsid, None)
            .await
            .expect("second call should be served from cache");
        assert_eq!(first, second);
    }

    #[tokio::test]
    async fn expired_entry_triggers_fresh_resolution() {
        let server = MockServer::start().await;
        let nsid = "app.bsky.authFull";
        let schema = permission_set_schema(
            nsid,
            serde_json::json!([{ "type": "permission", "resource": "identity", "attr": "handle" }]),
        );
        let state = state_with_mock_authority(&server, nsid, schema).await;

        let cache = new_permission_set_cache();
        // Manually seed an already-expired cache entry so the lookup must fall through to a
        // fresh resolution rather than serving stale data indefinitely.
        {
            let mut map = cache.lock().await;
            let past = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
            map.insert(
                cache_key(nsid, None),
                CacheEntry::Resolved {
                    value: ResolvedPermissionSet {
                        tokens: vec!["stale:token".to_string()],
                        ..Default::default()
                    },
                    expires_at: past,
                },
            );
        }

        let resolved = resolve_permission_set_cached(&state, &cache, nsid, None)
            .await
            .expect("should re-resolve past expiry");
        assert_eq!(resolved.tokens, vec!["identity:handle".to_string()]);
    }

    #[tokio::test]
    async fn failed_resolution_is_negatively_cached() {
        // No DNS resolver configured at all — resolution fails immediately, before any
        // network fetch, so a second call within the negative-TTL window must return the
        // same cached failure without attempting resolution again.
        let state = test_state().await;
        let cache = new_permission_set_cache();
        let nsid = "app.bsky.authFull";

        let first = resolve_permission_set_cached(&state, &cache, nsid, None)
            .await
            .unwrap_err();
        let second = resolve_permission_set_cached(&state, &cache, nsid, None)
            .await
            .unwrap_err();
        assert!(first.contains("DNS resolution is not configured"));
        assert!(second.contains("cached failure"), "got: {second}");
    }

    // ── expand_include_scopes ────────────────────────────────────────────────

    #[tokio::test]
    async fn expands_include_token_alongside_literal_tokens() {
        let server = MockServer::start().await;
        let nsid = "app.bsky.authFull";
        let schema = permission_set_schema(
            nsid,
            serde_json::json!([{ "type": "permission", "resource": "identity", "attr": "handle" }]),
        );
        let state = state_with_mock_authority(&server, nsid, schema).await;
        let cache = new_permission_set_cache();

        let expanded = expand_include_scopes(&state, &cache, &format!("atproto include:{nsid}"))
            .await
            .expect("should expand");
        assert_eq!(expanded, "atproto identity:handle");
    }

    #[tokio::test]
    async fn legacy_scope_with_no_include_token_passes_through_unchanged() {
        let state = test_state().await;
        let cache = new_permission_set_cache();
        let expanded = expand_include_scopes(&state, &cache, "atproto transition:generic")
            .await
            .expect("should pass through");
        assert_eq!(expanded, "atproto transition:generic");
    }

    #[tokio::test]
    async fn rejects_scope_with_too_many_include_tokens_before_resolving_any() {
        // No txt_resolver configured — if any resolution were attempted, this would fail with a
        // different (DNS-related) error message. The cap must reject before that point.
        let state = test_state().await;
        let cache = new_permission_set_cache();
        let scope = format!(
            "atproto {}",
            (0..MAX_INCLUDE_TOKENS_PER_REQUEST + 1)
                .map(|i| format!("include:app.bsky.set{i}.perm"))
                .collect::<Vec<_>>()
                .join(" ")
        );
        let err = expand_include_scopes(&state, &cache, &scope)
            .await
            .unwrap_err();
        assert!(err.contains("too many"), "got: {err}");
    }
}
