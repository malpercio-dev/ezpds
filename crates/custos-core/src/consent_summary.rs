// pattern: Functional Core
//
//! What an OAuth consent screen says about a request, as a short list of capability cards
//! rather than one row per scope token.
//!
//! The rationale and the reference behaviour this follows are in
//! `docs/archive/design-plans/2026-12-20-readable-oauth-consent.md`. In short: a permission set keeps
//! its publisher's title and detail as one card; every other token is folded by what it touches
//! (Bluesky, Bluesky chat, one app's records, one service, uploads, a space, an account
//! setting); grants that can take over or break the account sort first and carry a warning in
//! words. Each card lists the exact tokens it stands for, so the screen can show them one tap
//! away and the card's toggle can grant or drop them together.
//!
//! Everything here is pure: the caller resolves permission sets and space declarations first.

use serde::{Deserialize, Serialize};

use crate::auth::oauth_scopes::ScopeSyntax;
use crate::auth::permission_sets::IncludedSetDisplay;
use crate::scope_display::{AuthorityDisplay, SpaceDisplay, SpaceDisplayMap};

/// How much a card needs the user's attention. `Danger` must be acknowledged before approving.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Level {
    Danger,
    Caution,
    Default,
}

/// Which icon a card carries. The renderer maps these to its own glyphs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CardIcon {
    PermissionSet,
    Bluesky,
    Chat,
    AppData,
    Service,
    Upload,
    Space,
    Account,
    Email,
    Identity,
    FullAccess,
    Other,
}

/// One capability the request asks for. Serialized camelCase: the wallet's consent preview
/// carries these cards, so the sign-in page and Obsign describe a request the same way.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsentCard {
    pub icon: CardIcon,
    pub title: String,
    /// One plain sentence. May be empty when the title says it all.
    pub description: String,
    pub level: Level,
    /// The warning shown under a `Caution` or `Danger` card, in words.
    pub warning: Option<String>,
    /// Plain lines for the card's expanded view (what each part of the grant covers).
    pub details: Vec<String>,
    /// What the card's toggle grants: its tokens, or for a set that was never expanded, the
    /// `include:` token itself.
    pub grant_values: Vec<String>,
    /// The exact tokens the card stands for, shown in its expanded view.
    pub tokens: Vec<String>,
}

const DANGER_IDENTITY: &str = "Could permanently break or take over your account";
const DANGER_FULL: &str = "Gives this app almost everything your account can do";
const DANGER_BROAD_SPACE: &str = "Covers every kind of space, run by anyone, including \
spaces you join later. Grant it only to an app you would trust with all of them.";
const CAUTION_ANY_SERVICE: &str = "Not limited to one service";
const CAUTION_ALL_DATA: &str = "Not limited to one app's data";

/// Build the cards for a request.
///
/// `scope` is the scope the screen offers: normally already expanded, with any connector
/// ceiling applied. `sets` describes the request's `include:` tokens; a set's tokens that are
/// in `scope` become its card, and any `include:` token still in `scope` (a set that was not
/// expanded) becomes a card of its own, named by its NSID.
pub fn build_consent_summary(
    scope: &str,
    sets: &[IncludedSetDisplay],
    spaces: &SpaceDisplayMap,
) -> Vec<ConsentCard> {
    let offered: Vec<&str> = scope
        .split_whitespace()
        .filter(|t| *t != "atproto")
        .collect();
    let mut claimed: Vec<&str> = Vec::new();
    let mut cards: Vec<ConsentCard> = Vec::new();

    for set in sets {
        let tokens: Vec<&str> = set
            .tokens
            .iter()
            .map(String::as_str)
            .filter(|t| offered.contains(t) && !claimed.contains(t))
            .collect();
        if tokens.is_empty() {
            continue;
        }
        claimed.extend(&tokens);
        let inner = bucket(&tokens, spaces);
        let title = set.title.clone().unwrap_or_else(|| set.nsid.clone());
        let description = set.detail.clone().unwrap_or_else(|| {
            format!("A set of permissions published by {}", publisher(&set.nsid))
        });
        cards.push(ConsentCard {
            icon: CardIcon::PermissionSet,
            title,
            description,
            // The set's publisher vouches for what it bundles, as in the reference; a set that
            // reaches identity or full access still says so.
            level: inner
                .iter()
                .map(|c| c.level)
                .min()
                .unwrap_or(Level::Default),
            warning: inner.iter().find_map(|c| {
                (c.level == Level::Danger)
                    .then(|| c.warning.clone())
                    .flatten()
            }),
            details: inner
                .iter()
                .map(|c| {
                    if c.description.is_empty() {
                        c.title.clone()
                    } else {
                        format!("{}: {}", c.title, c.description)
                    }
                })
                .collect(),
            grant_values: tokens.iter().map(|t| t.to_string()).collect(),
            tokens: tokens.iter().map(|t| t.to_string()).collect(),
        });
    }

    let rest: Vec<&str> = offered
        .iter()
        .copied()
        .filter(|t| !claimed.contains(t))
        .collect();
    cards.extend(bucket(&rest, spaces));
    // Stable: within a level, the order above (sets first, then by resource) holds.
    cards.sort_by_key(|c| c.level);
    cards
}

/// Who published a set: its NSID's authority as a domain (`app.bsky.authFull` -> `bsky.app`).
fn publisher(nsid: &str) -> String {
    let segs: Vec<&str> = nsid.split('.').collect();
    if segs.len() < 3 {
        return nsid.to_string();
    }
    let mut authority = segs[..segs.len() - 1].to_vec();
    authority.reverse();
    authority.join(".")
}

/// The domain an NSID's records belong to, from its first two segments (`fm.plyr.track` ->
/// `plyr.fm`): the grouping a user recognizes as "one app".
fn app_domain(nsid: &str) -> String {
    let mut segs = nsid.split('.');
    match (segs.next(), segs.next()) {
        (Some(a), Some(b)) => format!("{b}.{a}"),
        _ => nsid.to_string(),
    }
}

fn is_bluesky_collection(c: &str) -> bool {
    c.starts_with("app.bsky.") || c == "chat.bsky.actor.declaration"
}

/// The bare DID of an `aud` value, without its `#service` fragment.
fn aud_did(aud: &str) -> &str {
    aud.split('#').next().unwrap_or(aud)
}

fn is_bluesky_app_service(aud: &str) -> bool {
    aud_did(aud) == "did:web:api.bsky.app"
}

fn is_bluesky_chat_service(aud: &str) -> bool {
    aud_did(aud) == "did:web:api.bsky.chat"
}

/// A service DID as a user can read it: a `did:web` by its host, anything else as itself.
fn service_label(aud: &str) -> String {
    let did = aud_did(aud);
    did.strip_prefix("did:web:")
        .map(|h| h.replace("%3A", ":"))
        .unwrap_or_else(|| did.to_string())
}

/// "create, edit, and delete" for a set of repo actions, in canonical order.
fn verbs(actions: &[String]) -> String {
    let words: Vec<&str> = [
        ("create", "create"),
        ("update", "edit"),
        ("delete", "delete"),
    ]
    .iter()
    .filter(|(a, _)| actions.iter().any(|x| x == a))
    .map(|(_, w)| *w)
    .collect();
    join_words(&words)
}

fn join_words<S: AsRef<str>>(words: &[S]) -> String {
    match words {
        [] => String::new(),
        [one] => one.as_ref().to_string(),
        [a, b] => format!("{} and {}", a.as_ref(), b.as_ref()),
        _ => {
            let head: Vec<&str> = words[..words.len() - 1].iter().map(AsRef::as_ref).collect();
            format!(
                "{}, and {}",
                head.join(", "),
                words[words.len() - 1].as_ref()
            )
        }
    }
}

/// Up to four items, then "and N more".
fn short_list(items: &[String]) -> String {
    const SHOWN: usize = 4;
    if items.len() <= SHOWN {
        return join_words(items);
    }
    let mut shown: Vec<String> = items[..SHOWN].to_vec();
    shown.push(format!("{} more", items.len() - SHOWN));
    join_words(&shown)
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

/// The Bluesky nouns a summary names first, most recognizable first.
const BLUESKY_NOUN_ORDER: [&str; 6] = ["posts", "likes", "reposts", "follows", "profile", "lists"];

/// What a Bluesky collection is, in the words the app uses.
fn bluesky_noun(collection: &str) -> String {
    let name = collection.rsplit('.').next().unwrap_or(collection);
    match name {
        "post" => "posts",
        "like" => "likes",
        "repost" => "reposts",
        "follow" => "follows",
        "block" => "blocks",
        "list" | "listitem" | "listblock" => "lists",
        "profile" => "profile",
        "generator" => "feeds",
        "threadgate" | "postgate" => "reply settings",
        "starterpack" => "starter packs",
        "verification" => "verifications",
        "status" => "status",
        "declaration" => "settings",
        other => other,
    }
    .to_string()
}

/// One repo token's collections and actions.
struct RepoGrant {
    collections: Vec<String>,
    actions: Vec<String>,
}

fn parse_repo(token: &str) -> Option<RepoGrant> {
    let syntax = ScopeSyntax::parse(token);
    if syntax.prefix != "repo" {
        return None;
    }
    let mut collections: Vec<String> = syntax.positional.iter().cloned().collect();
    collections.extend(
        syntax
            .get_multi("collection")
            .into_iter()
            .map(str::to_string),
    );
    let mut actions: Vec<String> = syntax
        .get_multi("action")
        .into_iter()
        .map(str::to_string)
        .collect();
    if actions.is_empty() {
        actions = vec!["create".into(), "update".into(), "delete".into()];
    }
    Some(RepoGrant {
        collections,
        actions,
    })
}

/// One rpc token's methods and audience.
struct RpcGrant {
    methods: Vec<String>,
    aud: String,
}

fn parse_rpc(token: &str) -> Option<RpcGrant> {
    let syntax = ScopeSyntax::parse(token);
    if syntax.prefix != "rpc" {
        return None;
    }
    let mut methods: Vec<String> = syntax.positional.iter().cloned().collect();
    methods.extend(syntax.get_multi("lxm").into_iter().map(str::to_string));
    let aud = syntax
        .get_single("aud")
        .flatten()
        .unwrap_or("*")
        .to_string();
    Some(RpcGrant { methods, aud })
}

/// A card being filled in: the tokens it covers and what they say.
#[derive(Default)]
struct Group {
    tokens: Vec<String>,
    collections: Vec<String>,
    actions: Vec<String>,
    methods: Vec<String>,
    details: Vec<String>,
}

impl Group {
    fn add_repo(&mut self, token: &str, grant: &RepoGrant) {
        self.tokens.push(token.to_string());
        for c in &grant.collections {
            if !self.collections.contains(c) {
                self.collections.push(c.clone());
            }
        }
        for a in &grant.actions {
            if !self.actions.contains(a) {
                self.actions.push(a.clone());
            }
        }
        for c in &grant.collections {
            self.details.push(format!("{c}: {}", verbs(&grant.actions)));
        }
    }

    fn add_rpc(&mut self, token: &str, grant: &RpcGrant) {
        self.tokens.push(token.to_string());
        for m in &grant.methods {
            if !self.methods.contains(m) {
                self.methods.push(m.clone());
            }
            let m = if m == "*" { "any action" } else { m.as_str() };
            self.details
                .push(format!("{m} on {}", service_label(&grant.aud)));
        }
    }

    fn card(self, icon: CardIcon, title: String, description: String) -> ConsentCard {
        ConsentCard {
            icon,
            title,
            description,
            level: Level::Default,
            warning: None,
            details: self.details,
            grant_values: self.tokens.clone(),
            tokens: self.tokens,
        }
    }
}

/// "N actions" in words.
fn actions_count(n: usize) -> String {
    if n == 1 {
        "1 action".to_string()
    } else {
        format!("{n} actions")
    }
}

/// Fold tokens (none of them `atproto`) into cards, in the order a reader meets them.
fn bucket(tokens: &[&str], spaces: &SpaceDisplayMap) -> Vec<ConsentCard> {
    let mut cards: Vec<ConsentCard> = Vec::new();
    let mut bluesky = Group::default();
    let mut chat = Group::default();
    let mut apps: Vec<(String, Group)> = Vec::new();
    let mut all_data = Group::default();
    let mut services: Vec<(String, Group)> = Vec::new();
    let mut any_service = Group::default();
    let mut uploads: Vec<String> = Vec::new();
    let mut accept: Vec<String> = Vec::new();
    let mut tail: Vec<ConsentCard> = Vec::new();

    for &token in tokens {
        if let Some(grant) = parse_repo(token) {
            if grant.collections.iter().any(|c| c == "*") {
                all_data.add_repo(token, &grant);
            } else if grant.collections.iter().all(|c| is_bluesky_collection(c)) {
                bluesky.add_repo(token, &grant);
            } else {
                let domains: Vec<String> =
                    grant.collections.iter().map(|c| app_domain(c)).collect();
                if domains.iter().all(|d| *d == domains[0]) {
                    let key = domains[0].clone();
                    match apps.iter_mut().find(|(d, _)| *d == key) {
                        Some((_, g)) => g.add_repo(token, &grant),
                        None => {
                            let mut g = Group::default();
                            g.add_repo(token, &grant);
                            apps.push((key, g));
                        }
                    }
                } else {
                    all_data.add_repo(token, &grant);
                }
            }
            continue;
        }
        if let Some(grant) = parse_rpc(token) {
            let all_chat = grant.methods.iter().all(|m| m.starts_with("chat.bsky."));
            let all_bsky = grant.methods.iter().all(|m| m.starts_with("app.bsky."));
            if is_bluesky_chat_service(&grant.aud) || (grant.aud != "*" && all_chat) {
                chat.add_rpc(token, &grant);
            } else if is_bluesky_app_service(&grant.aud) || (grant.aud != "*" && all_bsky) {
                bluesky.add_rpc(token, &grant);
            } else if grant.aud == "*" {
                any_service.add_rpc(token, &grant);
            } else {
                let key = aud_did(&grant.aud).to_string();
                match services.iter_mut().find(|(d, _)| *d == key) {
                    Some((_, g)) => g.add_rpc(token, &grant),
                    None => {
                        let mut g = Group::default();
                        g.add_rpc(token, &grant);
                        services.push((key, g));
                    }
                }
            }
            continue;
        }
        let syntax = ScopeSyntax::parse(token);
        match syntax.prefix.as_str() {
            "blob" => {
                uploads.push(token.to_string());
                accept.extend(syntax.positional.iter().cloned());
                accept.extend(syntax.get_multi("accept").into_iter().map(str::to_string));
            }
            "transition" => tail.push(transition_card(token, syntax.positional.as_deref())),
            "identity" => tail.push(identity_card(token, syntax.positional.as_deref())),
            "account" => tail.push(account_card(token, &syntax)),
            "space" => tail.push(space_card(token, spaces.get(token))),
            "include" => tail.push(ConsentCard {
                icon: CardIcon::PermissionSet,
                title: syntax
                    .positional
                    .clone()
                    .unwrap_or_else(|| token.to_string()),
                description: format!(
                    "A set of permissions published by {}",
                    publisher(syntax.positional.as_deref().unwrap_or(token))
                ),
                level: Level::Default,
                warning: None,
                details: Vec::new(),
                grant_values: vec![token.to_string()],
                tokens: vec![token.to_string()],
            }),
            _ => tail.push(ConsentCard {
                icon: CardIcon::Other,
                title: token.to_string(),
                description: "A permission this server can't describe in plain words".into(),
                level: Level::Caution,
                warning: None,
                details: Vec::new(),
                grant_values: vec![token.to_string()],
                tokens: vec![token.to_string()],
            }),
        }
    }

    if !bluesky.tokens.is_empty() {
        let mut parts: Vec<String> = Vec::new();
        if !bluesky.collections.is_empty() {
            let mut nouns: Vec<String> = Vec::new();
            for c in &bluesky.collections {
                let n = bluesky_noun(c);
                if !nouns.contains(&n) {
                    nouns.push(n);
                }
            }
            // Lead with what people recognize; the rest stays in its canonical order.
            nouns.sort_by_key(|n| {
                BLUESKY_NOUN_ORDER
                    .iter()
                    .position(|p| p == n)
                    .unwrap_or(BLUESKY_NOUN_ORDER.len())
            });
            parts.push(format!(
                "{} your {}",
                capitalize(&verbs(&bluesky.actions)),
                short_list(&nouns)
            ));
        }
        if !bluesky.methods.is_empty() {
            parts.push(bluesky_reads(&bluesky.methods));
        }
        let description = parts.join(". ");
        cards.push(bluesky.card(CardIcon::Bluesky, "Bluesky".into(), description));
    }
    if !chat.tokens.is_empty() {
        let sends = chat
            .methods
            .iter()
            .any(|m| m == "*" || m.ends_with(".sendMessage"));
        let description = if sends {
            "Read and send your direct messages"
        } else {
            "Read your direct messages"
        };
        cards.push(chat.card(CardIcon::Chat, "Bluesky chat".into(), description.into()));
    }
    for (domain, group) in apps {
        let names: Vec<String> = group
            .collections
            .iter()
            .map(|c| c.rsplit('.').next().unwrap_or(c).to_string())
            .collect();
        let description = format!(
            "{} {} records",
            capitalize(&verbs(&group.actions)),
            short_list(&names)
        );
        cards.push(group.card(CardIcon::AppData, format!("{domain} data"), description));
    }
    if !all_data.tokens.is_empty() {
        let description = if all_data.collections.iter().any(|c| c == "*") {
            format!(
                "{} anything in your public data, from every app",
                capitalize(&verbs(&all_data.actions))
            )
        } else {
            format!(
                "{} records for several apps",
                capitalize(&verbs(&all_data.actions))
            )
        };
        let mut card = all_data.card(CardIcon::AppData, "Your public data".into(), description);
        if card
            .tokens
            .iter()
            .any(|t| parse_repo(t).is_some_and(|g| g.collections.iter().any(|c| c == "*")))
        {
            card.level = Level::Caution;
            card.warning = Some(CAUTION_ALL_DATA.into());
        }
        cards.push(card);
    }
    for (did, group) in services {
        let label = service_label(&did);
        let n = group.methods.len();
        let description = if group.methods.iter().any(|m| m == "*") {
            "Use this service as you".to_string()
        } else {
            format!("Use this service as you ({})", actions_count(n))
        };
        cards.push(group.card(CardIcon::Service, label, description));
    }
    if !any_service.tokens.is_empty() {
        let mut card = any_service.card(
            CardIcon::Service,
            "Other services".into(),
            "Use any service as you".into(),
        );
        card.level = Level::Caution;
        card.warning = Some(CAUTION_ANY_SERVICE.into());
        cards.push(card);
    }
    if !uploads.is_empty() {
        cards.push(ConsentCard {
            icon: CardIcon::Upload,
            title: "Upload files".into(),
            description: describe_accept(&accept),
            level: Level::Default,
            warning: None,
            details: accept.clone(),
            grant_values: uploads.clone(),
            tokens: uploads,
        });
    }
    cards.extend(tail);
    cards
}

/// What the Bluesky app-service methods let the app read, named only by what is present.
fn bluesky_reads(methods: &[String]) -> String {
    if methods.iter().any(|m| m == "*") {
        return "Use Bluesky as you".into();
    }
    let mut what: Vec<&str> = Vec::new();
    let has = |needle: &str| methods.iter().any(|m| m.contains(needle));
    if has("app.bsky.feed.") {
        what.push("feeds");
    }
    if has("app.bsky.notification.") {
        what.push("notifications");
    }
    if has("Preferences") {
        what.push("settings");
    }
    if has("app.bsky.graph.") {
        what.push("follows and lists");
    }
    if what.is_empty() {
        format!("Use Bluesky as you ({})", actions_count(methods.len()))
    } else {
        format!("Load your {} from Bluesky", join_words(&what))
    }
}

fn describe_accept(accept: &[String]) -> String {
    if accept.is_empty() || accept.iter().any(|a| a == "*/*") {
        return "Any type of file, such as images, audio, and video".into();
    }
    let kinds: Vec<String> = accept
        .iter()
        .map(|a| match a.as_str() {
            "image/*" => "images".to_string(),
            "video/*" => "videos".to_string(),
            "audio/*" => "audio".to_string(),
            other => format!("{other} files"),
        })
        .collect();
    capitalize(&join_words(&kinds))
}

fn transition_card(token: &str, which: Option<&str>) -> ConsentCard {
    let (icon, title, description, level, warning) = match which {
        Some("generic") => (
            CardIcon::FullAccess,
            "Full access to your account",
            "Create, edit, and delete anything in your public data, upload files, and use other \
services as you",
            Level::Danger,
            Some(DANGER_FULL),
        ),
        Some("chat.bsky") => (
            CardIcon::Chat,
            "Bluesky chat",
            "Read and send your direct messages",
            Level::Default,
            None,
        ),
        Some("email") => (
            CardIcon::Email,
            "See your email address",
            "",
            Level::Default,
            None,
        ),
        _ => (
            CardIcon::Other,
            token,
            "A legacy permission this server can't describe in plain words",
            Level::Caution,
            None,
        ),
    };
    ConsentCard {
        icon,
        title: title.into(),
        description: description.into(),
        level,
        warning: warning.map(Into::into),
        details: Vec::new(),
        grant_values: vec![token.to_string()],
        tokens: vec![token.to_string()],
    }
}

fn identity_card(token: &str, attr: Option<&str>) -> ConsentCard {
    let (title, description) = match attr {
        Some("handle") => (
            "Change your handle",
            "Change the name people find you by. Usually only account apps need this.",
        ),
        _ => (
            "Control your identity",
            "Change your handle and the keys that prove this account is yours",
        ),
    };
    ConsentCard {
        icon: CardIcon::Identity,
        title: title.into(),
        description: description.into(),
        level: Level::Danger,
        warning: Some(DANGER_IDENTITY.into()),
        details: Vec::new(),
        grant_values: vec![token.to_string()],
        tokens: vec![token.to_string()],
    }
}

fn account_card(token: &str, syntax: &ScopeSyntax) -> ConsentCard {
    let attr = syntax.positional.as_deref().unwrap_or("*");
    let manage = syntax.get_multi("action").contains(&"manage");
    let (icon, title, description, level, warning) = match (attr, manage) {
        ("email", false) => (
            CardIcon::Email,
            "See your email address",
            "",
            Level::Default,
            None,
        ),
        ("email", true) => (
            CardIcon::Email,
            "See and change your email address",
            "",
            Level::Caution,
            Some("Your email address is how you recover this account"),
        ),
        ("repo", _) => (
            CardIcon::Account,
            "Import or replace your data",
            "Bring in or overwrite everything in your public data at once",
            Level::Caution,
            Some("Can replace everything in your account"),
        ),
        ("status", _) => (
            CardIcon::Account,
            "Deactivate or reactivate your account",
            "",
            Level::Caution,
            None,
        ),
        (_, true) => (
            CardIcon::Account,
            "Change your account settings",
            "",
            Level::Caution,
            None,
        ),
        _ => (
            CardIcon::Account,
            "See your account settings",
            "",
            Level::Default,
            None,
        ),
    };
    ConsentCard {
        icon,
        title: title.into(),
        description: description.into(),
        level,
        warning: warning.map(Into::into),
        details: Vec::new(),
        grant_values: vec![token.to_string()],
        tokens: vec![token.to_string()],
    }
}

/// One `space:` grant: the space type's declared name, whose spaces it covers, and what it can
/// write there. The declared name is the requesting app's own claim, which is why the card's
/// expanded view always carries the token the server will enforce.
fn space_card(token: &str, display: Option<&SpaceDisplay>) -> ConsentCard {
    let Some(display) = display else {
        return ConsentCard {
            icon: CardIcon::Space,
            title: "Private spaces".into(),
            description: "Access data in private spaces".into(),
            level: Level::Default,
            warning: None,
            details: Vec::new(),
            grant_values: vec![token.to_string()],
            tokens: vec![token.to_string()],
        };
    };
    let mut detail: Vec<String> = Vec::new();
    // The unverified state is said in words, and the DID is on the card in both states: a
    // handle is a claim the user should be able to check against the identifier it stands for.
    detail.push(match (&display.authority, display.any_authority) {
        (_, true) => "In spaces run by anyone".to_string(),
        (Some(AuthorityDisplay::Verified { handle, did }), _) => {
            format!("In spaces run by {handle} ({did})")
        }
        (Some(AuthorityDisplay::Unverified { did }), _) => {
            format!("In spaces run by an account we couldn't confirm ({did})")
        }
        (None, _) => "In your own spaces".to_string(),
    });
    if !display.collections.is_empty() {
        detail.push(if display.collections.iter().any(|c| c == "*") {
            "Can write any collection".to_string()
        } else {
            format!("Can write {}", display.collections.join(", "))
        });
    }
    if !display.manage.is_empty() {
        // Separate from the write verbs: `manage` acts on the spaces themselves, not on records
        // in them, and collapsing the two would read as one capability.
        detail.push(format!("Can manage spaces: {}", display.manage.join(", ")));
    }
    ConsentCard {
        icon: CardIcon::Space,
        title: display.type_label.clone(),
        description: detail.join(" · "),
        level: if display.broad {
            Level::Danger
        } else {
            Level::Default
        },
        warning: display.broad.then(|| DANGER_BROAD_SPACE.to_string()),
        details: Vec::new(),
        grant_values: vec![token.to_string()],
        tokens: vec![token.to_string()],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(token: &str, title: Option<&str>, tokens: &[&str]) -> IncludedSetDisplay {
        IncludedSetDisplay {
            token: token.into(),
            nsid: token.trim_start_matches("include:").into(),
            title: title.map(Into::into),
            detail: Some("Everything the app needs".into()),
            tokens: tokens.iter().map(|t| t.to_string()).collect(),
        }
    }

    fn summary(scope: &str, sets: &[IncludedSetDisplay]) -> Vec<ConsentCard> {
        build_consent_summary(scope, sets, &SpaceDisplayMap::default())
    }

    #[test]
    fn a_permission_set_is_one_card_under_its_publishers_title() {
        let tokens = [
            "repo?collection=app.bsky.feed.like&collection=app.bsky.feed.post",
            "rpc?aud=did:web:api.bsky.app%23bsky_appview&lxm=app.bsky.feed.getTimeline",
        ];
        let cards = summary(
            &format!("atproto {} {}", tokens[0], tokens[1]),
            &[set(
                "include:app.bsky.authFullApp",
                Some("Bluesky app"),
                &tokens,
            )],
        );
        assert_eq!(cards.len(), 1);
        assert_eq!(cards[0].title, "Bluesky app");
        assert_eq!(cards[0].description, "Everything the app needs");
        assert_eq!(cards[0].grant_values, tokens);
        assert_eq!(cards[0].tokens, tokens);
    }

    #[test]
    fn a_set_without_a_title_reads_as_its_nsid() {
        let cards = summary(
            "atproto repo:fm.plyr.track",
            &[set(
                "include:fm.plyr.authFull",
                None,
                &["repo:fm.plyr.track"],
            )],
        );
        assert_eq!(cards[0].title, "fm.plyr.authFull");
    }

    #[test]
    fn granular_bluesky_grants_fold_into_one_card() {
        let cards = summary(
            "atproto repo?collection=app.bsky.feed.like&collection=app.bsky.feed.post \
             repo:app.bsky.graph.follow \
             rpc?aud=did:web:api.bsky.app%23bsky_appview&lxm=app.bsky.actor.getPreferences&lxm=app.bsky.feed.getTimeline",
            &[],
        );
        assert_eq!(cards.len(), 1);
        assert_eq!(cards[0].title, "Bluesky");
        assert_eq!(
            cards[0].description,
            "Create, edit, and delete your posts, likes, and follows. Load your feeds and settings from Bluesky"
        );
        assert_eq!(cards[0].grant_values.len(), 3);
    }

    #[test]
    fn another_apps_records_group_under_its_domain() {
        let cards = summary(
            "atproto repo:fm.plyr.track repo:fm.plyr.like?action=create",
            &[],
        );
        assert_eq!(cards.len(), 1);
        assert_eq!(cards[0].title, "plyr.fm data");
        assert_eq!(
            cards[0].description,
            "Create, edit, and delete track and like records"
        );
    }

    #[test]
    fn identity_and_full_access_sort_first_with_a_warning() {
        let cards = summary(
            "atproto blob:image/* identity:handle transition:generic",
            &[],
        );
        assert_eq!(cards[0].level, Level::Danger);
        assert_eq!(cards[1].level, Level::Danger);
        assert!(cards[0].warning.is_some() && cards[1].warning.is_some());
        assert_eq!(cards[2].title, "Upload files");
        assert_eq!(cards[2].description, "Images");
    }

    #[test]
    fn a_set_reaching_identity_carries_the_danger() {
        let cards = summary(
            "atproto identity:handle",
            &[set(
                "include:com.example.authAll",
                Some("All"),
                &["identity:handle"],
            )],
        );
        assert_eq!(cards[0].level, Level::Danger);
        assert_eq!(cards[0].warning.as_deref(), Some(DANGER_IDENTITY));
    }

    #[test]
    fn an_unexpanded_include_still_gets_a_card() {
        let cards = summary("atproto include:fm.plyr.authFull", &[]);
        assert_eq!(cards[0].title, "fm.plyr.authFull");
        assert_eq!(cards[0].grant_values, vec!["include:fm.plyr.authFull"]);
        assert!(cards[0].description.contains("plyr.fm"));
    }

    #[test]
    fn every_offered_token_lands_on_exactly_one_card() {
        let scope = "atproto account:email blob:*/* identity:handle repo:fm.plyr.track \
                     repo:app.bsky.feed.post rpc:com.example.do?aud=did:web:svc.example.com \
                     rpc:app.bsky.feed.getFeed?aud=* repo:* weird:thing";
        let cards = summary(scope, &[]);
        let mut seen: Vec<String> = cards.iter().flat_map(|c| c.tokens.clone()).collect();
        seen.sort();
        let mut want: Vec<String> = scope
            .split_whitespace()
            .filter(|t| *t != "atproto")
            .map(str::to_string)
            .collect();
        want.sort();
        assert_eq!(seen, want);
    }
}
