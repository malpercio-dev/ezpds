// pattern: Functional Core
//
// Pure rendering functions for the OAuth consent UI. All inputs are plain data; all
// outputs are plain strings or Axum response types that carry no side effects.
// No I/O, no database, no CoreState.
//
// Visual system: "The Sealed Credential" (see DESIGN.md). Brand fonts are served by the
// the PDS's own /static/fonts route (no third-party CDN — an auth page must not leak logins).

use axum::http::StatusCode;
use axum::response::{Html, Redirect};

use crate::auth::oauth_response_mode::ResponseMode;
use common::html::html_escape;
use custos_core::auth::permission_sets::IncludedSetDisplay;
use custos_core::consent_summary::{build_consent_summary, CardIcon, ConsentCard, Level};
use custos_core::scope_display::SpaceDisplayMap;

// ── Public rendering functions ────────────────────────────────────────────────
/// Render the `state` parameter for an authorization response, or nothing at all.
///
/// `state` is RECOMMENDED rather than required (RFC 6749 §4.1.1), and §4.1.2 says to echo it
/// back "if present in the client authorization request" — so a client that sent none must
/// not receive an empty `state=`, which some clients reject as a mismatched value. An empty
/// stored state means the client sent none.
fn state_param(state: &str) -> String {
    if state.is_empty() {
        String::new()
    } else {
        format!("&state={}", urlencoding::encode(state))
    }
}

/// Build an OAuth error redirect (303) to `redirect_uri` with error parameters.
///
/// `issuer` is emitted as the RFC 9207 `iss` parameter. The AT Protocol OAuth metadata
/// advertises `authorization_response_iss_parameter_supported: true`, so a conformant
/// client validates `iss` on every authorization response — including error responses
/// (e.g. the user denying) — and rejects one that omits it. Error responses use the
/// same `response_mode` as a success would (a fragment-mode client only reads the
/// fragment, so a query-string error is invisible to it).
pub(super) fn error_redirect(
    redirect_uri: &str,
    error: &str,
    description: &str,
    state: &str,
    issuer: &str,
    mode: ResponseMode,
) -> Redirect {
    // Structured trace of every authorization-response error: the redirect delivers the
    // error to the client, not the operator, so without this line a failed authorize leg
    // is only a bare 3xx in the request counters. Mechanical facts only.
    tracing::info!(
        error,
        description,
        "OAuth authorization error redirect issued"
    );
    let url = format!(
        "{}{}error={}&error_description={}{}&iss={}",
        redirect_uri,
        mode.separator(redirect_uri),
        urlencoding::encode(error),
        urlencoding::encode(description),
        state_param(state),
        urlencoding::encode(issuer),
    );
    Redirect::to(&url)
}

/// Render a standalone HTML error page for cases where redirecting is unsafe
/// (unknown `client_id`, mismatched `redirect_uri`).
pub(super) fn error_page(title: &str, message: &str) -> (StatusCode, Html<String>) {
    // Structured trace of every no-redirect error page: the page dead-ends in the user's
    // browser, so this line is the only operator-visible record of the refusal. The page
    // copy stays in the user register; mechanical detail belongs here and at the call site.
    tracing::info!(title, message, "OAuth error page rendered");
    let mut html = String::with_capacity(2048);
    html.push_str(ERROR_PAGE_HEADER);
    html.push_str(&html_escape(title));
    html.push_str("</title>\n  <style>");
    html.push_str(FONT_FACES);
    html.push_str(ERROR_CSS);
    html.push_str("  </style>\n</head>\n<body>\n");
    html.push_str(
        "  <div class=\"card\">\n    <div class=\"top\">\n      <span class=\"seal alarm\">",
    );
    html.push_str(ICON_ALARM);
    html.push_str("</span>\n      <h1>");
    html.push_str(&html_escape(title));
    html.push_str("</h1>\n      <p class=\"err-msg\">");
    html.push_str(&html_escape(message));
    html.push_str("</p>\n    </div>\n  </div>\n</body>\n</html>");
    (StatusCode::BAD_REQUEST, Html(html))
}

/// Build an authorization-code success redirect (303) back to the client, carrying the plaintext
/// `code`, the round-tripped `state`, and the RFC 9207 `iss` parameter. Shared by the password
/// consent path and the wallet-completion path so both emit byte-identical responses.
pub(super) fn build_code_redirect(
    redirect_uri: &str,
    code: &str,
    state: &str,
    issuer: &str,
    mode: ResponseMode,
) -> Redirect {
    let url = format!(
        "{}{}code={}{}&iss={}",
        redirect_uri,
        mode.separator(redirect_uri),
        urlencoding::encode(code),
        state_param(state),
        urlencoding::encode(issuer),
    );
    Redirect::to(&url)
}

/// The wallet-path data the consent page renders alongside the password form: the pending
/// request's high-entropy `request_id` (poll key + handoff/complete linkage), its human-typeable
/// `user_code`, and the requesting `origin` (snapshotted on creation, encoded into the scan QR
/// alongside the `request_id`). Present only when the GET handler created a pending request.
pub(super) struct WalletConsentPath<'a> {
    pub user_code: &'a str,
    pub request_id: &'a str,
    pub origin: Option<&'a str>,
    /// The two-digit number-match code, present only when a `login-approval` push was dispatched
    /// (Phase C). The page must display it: the wallet requires the user to type it before the
    /// biometric gate, proving the approver can see this login surface.
    pub match_code: Option<&'a str>,
}

/// Custom URL scheme the identity wallet registers for the consent handoff; the QR and the
/// "Open in Obsign" link target it. Deliberately the product name rather than the wallet's
/// reverse-FQDN OAuth-callback scheme: the iOS Camera app's chip displays the raw scheme
/// string ("Open in obsign"), so the scheme is the user-facing label. Changing this value is
/// a wallet-compatibility break — the typed `user_code` is the fallback path for any wallet
/// build that wouldn't recognize a new one.
const WALLET_HANDOFF_SCHEME: &str = "obsign";

/// Render the OAuth consent + sign-in page.
///
/// All user-controlled values are HTML-escaped before insertion.
/// `login_hint` pre-populates the identifier field (from the ATProto `login_hint` param
/// or from a previous failed submission so the user can correct their handle).
/// `error` renders an error banner above the form when credential validation fails.
/// `wallet` renders the wallet-approval path (typed code + handoff link + status polling); `None`
/// on a password-error re-render, where no pending request exists. `paths` picks which ways to
/// approve the page offers (see `SignInPaths`); without a wallet path it is the password form.
/// `connector` is the connector resource the request named, if any; it renders the notice that
/// the access is not tied to a device key (ADR-0042).
/// `spaces` supplies the user-legible text for the request's `space:` tokens (see
/// `custos_core::scope_display`); tokens missing from it render as the raw token. `sets` carries
/// the request's permission sets, so each reads as one card under its publisher's title.
#[allow(clippy::too_many_arguments)]
pub(super) fn render_consent_page(
    client_name: &str,
    client_id: &str,
    redirect_uri: &str,
    code_challenge: &str,
    code_challenge_method: &str,
    state: &str,
    scope: &str,
    response_type: &str,
    response_mode: ResponseMode,
    resource: Option<&str>,
    connector: Option<&str>,
    public_url: &str,
    login_hint: Option<&str>,
    error: Option<&str>,
    wallet: Option<&WalletConsentPath>,
    paths: SignInPaths,
    spaces: &SpaceDisplayMap,
    sets: &[IncludedSetDisplay],
    client_scope: Option<&str>,
) -> String {
    // Monogram for the application mark — the first character of the client name.
    let app_initial = client_name
        .chars()
        .next()
        .map(|c| c.to_uppercase().to_string())
        .unwrap_or_else(|| "·".to_string());

    // Build HTML by concatenation — avoids doubling all CSS braces for format!.
    let mut html = String::with_capacity(6144);
    html.push_str(CONSENT_PAGE_HEADER);
    html.push_str(FONT_FACES);
    html.push_str(CONSENT_CSS);
    html.push_str("  </style>\n</head>\n<body>\n");
    html.push_str("  <div class=\"card\">\n");

    // Header: seal, title, subtitle.
    html.push_str("    <div class=\"top\">\n      <span class=\"seal\">");
    html.push_str(ICON_SEAL_LG);
    html.push_str("</span>\n      <h1>Authorize access</h1>\n");
    html.push_str("      <p class=\"sub\">An app wants to sign in as you. Review the request, then approve to continue.</p>\n    </div>\n");
    html.push_str("    <div class=\"rule\"></div>\n");

    // Application.
    html.push_str("    <div class=\"section-label\">Application</div>\n");
    html.push_str("    <div class=\"app\">\n      <span class=\"app-mark\">");
    html.push_str(&html_escape(&app_initial));
    html.push_str("</span>\n      <span class=\"app-text\">\n        <div class=\"client-name\">");
    html.push_str(&html_escape(client_name));
    html.push_str("</div>\n");
    html.push_str(&render_client_origin(client_id));
    html.push_str("      </span>\n    </div>\n");

    if let Some(connector) = connector {
        html.push_str(&render_connector_notice(connector));
    }

    // Permissions lead, as capability cards (`custos_core::consent_summary`). They sit above the
    // wallet block, whose own no-JS form cannot nest inside the consent form, so each toggle
    // joins the consent form by its `form` attribute instead. `atproto` is the mandatory base:
    // always granted, never a toggle, and not worth a card of its own.
    let cards = build_consent_summary(scope, sets, spaces);
    html.push_str(&render_cards(&cards));

    let hidden: Vec<(&str, &str)> = vec![
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("code_challenge", code_challenge),
        ("code_challenge_method", code_challenge_method),
        ("state", state),
        ("scope", scope),
        ("response_type", response_type),
        ("response_mode", response_mode.as_str()),
        ("resource", resource.unwrap_or_default()),
        ("client_scope", client_scope.unwrap_or_default()),
    ];
    // How the user approves (see `SignInPaths`). The wallet path is the only one for a
    // passwordless account; scope reduction moves into the wallet there — the granted set is
    // chosen in Obsign, not with the toggles above.
    let paths = match wallet {
        Some(_) => paths,
        None => SignInPaths::PasswordFirst,
    };
    let has_danger = cards.iter().any(|c| c.level == Level::Danger);
    match (paths, wallet) {
        (SignInPaths::WalletOnly, Some(w)) => {
            html.push_str(&render_wallet_path(w));
            html.push_str(&render_consent_form(&hidden, None, None, false, false));
        }
        (SignInPaths::Choose, Some(w)) => {
            html.push_str("    <p class=\"wants\">How do you sign in?</p>\n");
            html.push_str("    <details class=\"path\"><summary>Approve with Obsign</summary>\n");
            html.push_str(&render_wallet_path(w));
            html.push_str("    </details>\n");
            html.push_str("    <details class=\"path\"><summary>Use a password</summary>\n");
            html.push_str(&render_consent_form(
                &hidden, error, login_hint, true, has_danger,
            ));
            html.push_str("    </details>\n");
        }
        (_, w) => {
            html.push_str("    <div class=\"section-label\">Sign in to approve</div>\n");
            html.push_str(&render_consent_form(
                &hidden, error, login_hint, true, has_danger,
            ));
            if let Some(w) = w {
                html.push_str(
                    "    <details class=\"path\"><summary>Approve with Obsign instead</summary>\n",
                );
                html.push_str(&render_wallet_path(w));
                html.push_str("    </details>\n");
            }
        }
    }

    // Footer: which account host is serving this page.
    html.push_str("    <div class=\"server-info\">");
    html.push_str(ICON_LOCK);
    html.push_str("<span>Your account host: ");
    html.push_str(&html_escape(public_url));
    html.push_str("</span></div>\n  </div>\n</body>\n</html>");
    html
}

/// The consent `<form>`: the request's hidden fields, then either the password sign-in (with
/// the danger acknowledgment when a card demands it) and Approve, or — on the wallet-only path —
/// just Deny, since approval happens in Obsign.
fn render_consent_form(
    hidden: &[(&str, &str)],
    error: Option<&str>,
    login_hint: Option<&str>,
    with_password: bool,
    has_danger: bool,
) -> String {
    let mut html = String::new();
    html.push_str(&format!(
        "    <form method=\"POST\" action=\"/oauth/authorize\" id=\"{CONSENT_FORM_ID}\">\n"
    ));
    if let Some(msg) = error {
        html.push_str("    <div class=\"error-banner\">");
        html.push_str(ICON_ALERT);
        html.push_str("<span>");
        html.push_str(&html_escape(msg));
        html.push_str("</span></div>\n");
    }
    for (name, value) in hidden {
        html.push_str(&format!(
            "      <input type=\"hidden\" name=\"{}\" value=\"{}\" />\n",
            name,
            html_escape(value)
        ));
    }
    if !with_password {
        html.push_str("      <div class=\"actions\">\n");
        html.push_str("        <button type=\"submit\" name=\"action\" value=\"deny\" class=\"btn btn-deny\" formnovalidate>Deny</button>\n");
        html.push_str("      </div>\n    </form>\n");
        return html;
    }
    // autocapitalize/autocorrect/spellcheck are all disabled: handles and DIDs are
    // case-sensitive, lowercase identifiers, so iOS's default first-letter capitalization
    // (and autocorrect) would silently mangle a typed identifier and break sign-in.
    html.push_str(&format!(
        "      <input type=\"text\" name=\"identifier\" placeholder=\"yourname.bsky.social\" \
         autocomplete=\"username\" autocapitalize=\"none\" autocorrect=\"off\" spellcheck=\"false\" \
         value=\"{}\" class=\"field mono\" />\n",
        html_escape(login_hint.unwrap_or(""))
    ));
    html.push_str(
        "      <input type=\"password\" name=\"password\" placeholder=\"Password\" \
         autocomplete=\"current-password\" class=\"field\" />\n",
    );
    if has_danger {
        html.push_str(DANGER_ACK);
    }
    html.push_str("      <div class=\"actions\">\n");
    // `formnovalidate`: denying never needs the danger acknowledgment.
    html.push_str("        <button type=\"submit\" name=\"action\" value=\"deny\" class=\"btn btn-deny\" formnovalidate>Deny</button>\n");
    html.push_str("        <button type=\"submit\" name=\"action\" value=\"approve\" class=\"btn btn-approve\">");
    html.push_str(ICON_SEAL_SM);
    html.push_str("Approve</button>\n");
    html.push_str("      </div>\n    </form>\n");
    html
}

/// The line under the app's name that says where the app is from.
///
/// `client_name` is the app's own claim and can say anything, so the line under it carries what
/// the server verified: the host that served the client metadata. The full `client_id` is shown
/// only when it is not the conventional `https://<host>/oauth-client-metadata.json`, because one
/// host can serve several clients and only the path tells them apart. A loopback (`http:`) client
/// is a native app on the user's own device and has no host worth naming.
fn render_client_origin(client_id: &str) -> String {
    let Ok(url) = url::Url::parse(client_id) else {
        return format!(
            "        <div class=\"client-id\">{}</div>\n",
            html_escape(client_id)
        );
    };
    match (url.scheme(), url.host_str()) {
        ("http", _) => {
            "        <div class=\"client-host\">An app on this device</div>\n".to_string()
        }
        ("https", Some(host)) => {
            let mut out = format!(
                "        <div class=\"client-host\">from <strong>{}</strong></div>\n",
                html_escape(host)
            );
            let conventional = url.path() == "/oauth-client-metadata.json"
                && url.port().is_none()
                && url.query().is_none();
            if !conventional {
                out.push_str(&format!(
                    "        <div class=\"client-id\">{}</div>\n",
                    html_escape(client_id)
                ));
            }
            out
        }
        _ => format!(
            "        <div class=\"client-id\">{}</div>\n",
            html_escape(client_id)
        ),
    }
}

// ── Sign-in paths ──────────────────────────────────────────────────────────────

/// Which ways to approve the page offers, decided by the account the request names.
///
/// The account is known from the client's `login_hint` when it sends one. A passwordless
/// account can only approve in Obsign, so it sees nothing else; a password account sees the
/// password form with Obsign one tap away; an unknown or unnamed account is asked which it uses.
/// Account existence is already public on atproto (a DID document names its host), so tailoring
/// the page to the hinted account reveals nothing new.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SignInPaths {
    Choose,
    WalletOnly,
    PasswordFirst,
}

// ── Permission cards ────────────────────────────────────────────────────────────

/// The consent form's id: the permission toggles and the danger acknowledgment sit outside the
/// `<form>` element (above the wallet block) and join it by `form="…"`.
const CONSENT_FORM_ID: &str = "consent-form";

/// The acknowledgment a `Danger` card demands before Approve, as the reference requires.
/// `required` blocks Approve without it (Deny carries `formnovalidate`), and the script drops
/// the requirement once every danger card is unchecked, since nothing dangerous is left to grant.
const DANGER_ACK: &str = r#"      <label class="ack"><input type="checkbox" id="danger-ack" name="acknowledge" value="danger" required /> <span>I understand the warnings above and trust this app with them.</span></label>
    <script>
      (function () {
        var ack = document.getElementById('danger-ack');
        var boxes = document.querySelectorAll('input[data-danger]');
        function sync() {
          var any = false;
          boxes.forEach(function (b) { if (b.checked) any = true; });
          ack.required = any;
        }
        boxes.forEach(function (b) { b.addEventListener('change', sync); });
      })();
    </script>
"#;

/// Render the capability cards: an icon, a title, one sentence, a warning in words for a
/// risky grant, and a native `<details>` holding what the card covers and its exact tokens.
///
/// Each card has one toggle, checked by default, whose value is every token the card stands
/// for, space-joined; the authorize handler splits it back into tokens and grants only those
/// that were requested.
fn render_cards(cards: &[ConsentCard]) -> String {
    let mut html = String::new();
    if cards.is_empty() {
        html.push_str("    <p class=\"wants\">This app wants to confirm who you are. It asks for no other access.</p>\n");
        return html;
    }
    html.push_str("    <p class=\"wants\" id=\"wants-label\">This app wants to:</p>\n");
    html.push_str("    <ul class=\"cards\" aria-labelledby=\"wants-label\">\n");
    for card in cards {
        let level_class = match card.level {
            Level::Danger => " pc--danger",
            Level::Caution => " pc--caution",
            Level::Default => "",
        };
        let title = html_escape(&card.title);
        html.push_str(&format!(
            "      <li class=\"pc{level_class}\">\n        <label class=\"pc-row\">"
        ));
        html.push_str(&format!(
            "<span class=\"pc-ic\" aria-hidden=\"true\">{}</span>",
            card_icon(card.icon)
        ));
        html.push_str(&format!(
            "<span class=\"pc-b\"><span class=\"pc-t\">{title}</span>"
        ));
        if !card.description.is_empty() {
            html.push_str(&format!(
                "<span class=\"pc-d\">{}</span>",
                html_escape(&card.description)
            ));
        }
        if let Some(warning) = &card.warning {
            html.push_str(&format!(
                "<span class=\"pc-w\"><span class=\"warn-icon\" aria-hidden=\"true\">{ICON_ALERT}</span><span><strong>Warning:</strong> {}</span></span>",
                html_escape(warning)
            ));
        }
        html.push_str("</span>");
        html.push_str(&format!(
            "<input type=\"checkbox\" name=\"granted_scope\" value=\"{}\" form=\"{CONSENT_FORM_ID}\" checked{} />",
            html_escape(&card.grant_values.join(" ")),
            if card.level == Level::Danger { " data-danger" } else { "" }
        ));
        html.push_str("</label>\n");
        html.push_str("        <details class=\"pc-more\"><summary>What this includes</summary>\n");
        if !card.details.is_empty() {
            html.push_str("          <ul class=\"pc-lines\">");
            for line in &card.details {
                html.push_str(&format!("<li>{}</li>", html_escape(line)));
            }
            html.push_str("</ul>\n");
        }
        html.push_str("          <p class=\"pc-tok-label\">Exact permissions</p>\n");
        for token in &card.tokens {
            html.push_str(&format!(
                "          <code class=\"pc-tok\">{}</code>\n",
                html_escape(token)
            ));
        }
        html.push_str("        </details>\n      </li>\n");
    }
    html.push_str("    </ul>\n");
    html.push_str("    <p class=\"scope-note\">Uncheck anything you don't want to allow. The app may not work fully without it.</p>\n");
    html
}

/// The glyph for a card. Lucide-style strokes, sized like the page's other inline icons.
fn card_icon(icon: CardIcon) -> &'static str {
    match icon {
        CardIcon::PermissionSet => ICON_PACKAGE,
        CardIcon::Bluesky => ICON_BUTTERFLY,
        CardIcon::Chat => ICON_CHAT,
        CardIcon::AppData => ICON_BOOK,
        CardIcon::Service => ICON_PLUG,
        CardIcon::Upload => ICON_UPLOAD,
        CardIcon::Space => ICON_DOOR,
        CardIcon::Account => ICON_USER,
        CardIcon::Email => ICON_MAIL,
        CardIcon::Identity => ICON_ID,
        CardIcon::FullAccess => ICON_KEY,
        CardIcon::Other => ICON_DOT,
    }
}

/// What a user must know before approving a connector (ADR-0042): the access is a bearer token,
/// so it is not held to one device, and it is capped below identity and account changes. Carried
/// by words and an icon like the broad-space warning, and shown before either approval path.
fn render_connector_notice(connector: &str) -> String {
    let host = url::Url::parse(connector)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| connector.to_string());
    format!(
        "    <div class=\"warn-banner\"><span class=\"warn-icon\" aria-hidden=\"true\">{ICON_ALERT}</span>\
<span><strong>This app connects through {host}.</strong> Its access isn't tied to your device, \
so anyone who gets hold of it can use it until it expires. It cannot change your handle, \
your keys or your account settings.</span></div>\n",
        host = html_escape(&host)
    )
}

// ── Wallet approval path ────────────────────────────────────────────────────────

/// The scan-QR / handoff payload: the wallet's private-use scheme carrying the pending request's
/// `request_id` and (informationally) the requesting `origin`. The wallet resolves and displays the
/// request **server-side by `request_id`** (it never trusts the QR contents for what it shows), so
/// the origin here is a snapshot for context/debugging only. The same string backs both the QR the
/// phone scans and the same-device "Open in Obsign" link.
fn wallet_handoff_uri(request_id: &str, origin: Option<&str>) -> String {
    let mut uri = format!(
        "{WALLET_HANDOFF_SCHEME}:/consent?request_id={}",
        urlencoding::encode(request_id)
    );
    if let Some(origin) = origin {
        uri.push_str("&origin=");
        uri.push_str(&urlencoding::encode(origin));
    }
    uri
}

/// Render the wallet-approval block: a scan QR encoding the `request_id` (+ origin) for the
/// cross-device phone-scan path, the human-typeable `user_code` fallback (no camera / accessibility),
/// an "Open in Obsign" handoff link carrying the same payload for the same-device path, a live status
/// region, and a no-JS "I've approved — continue" form that POSTs to `/oauth/authorize/complete`. An
/// inline script polls `GET /oauth/authorize/status` (backing off on the `slow_down` 429) and, on
/// approval, submits the same completion form — so JS and no-JS reach the identical completion path.
fn render_wallet_path(w: &WalletConsentPath) -> String {
    let request_id = html_escape(w.request_id);
    let user_code = html_escape(w.user_code);
    let handoff = wallet_handoff_uri(w.request_id, w.origin);
    let mut html = String::with_capacity(2048);
    html.push_str("    <div class=\"section-label\">Approve in your wallet</div>\n");
    html.push_str("    <div class=\"wallet\" id=\"wallet-path\" data-request-id=\"");
    html.push_str(&request_id);
    html.push_str("\">\n");
    // Push-delivered prompt (Phase C): the number-match panel leads. The wallet will refuse to
    // approve without this number, so a user whose phone just buzzed reads this block first;
    // everything below stays rendered as the fallback channels for the same request.
    if let Some(match_code) = w.match_code {
        html.push_str(
            "      <p class=\"wallet-lead\">We sent a sign-in request to your wallet. To approve it, enter this number in Obsign:</p>\n",
        );
        html.push_str("      <div class=\"match-code mono\" id=\"match-code\">");
        html.push_str(&html_escape(match_code));
        html.push_str("</div>\n");
        html.push_str(
            "      <p class=\"wallet-lead wallet-or\">No notification? Scan or type the code below instead — you'll still be asked for the number above.</p>\n",
        );
    }
    // Scan path first: the strongest cross-device channel (start from the page, no transcription).
    // Rendered only when the payload actually fits in a QR — otherwise the typed code below stands
    // in, and nothing about the fallback changes.
    if let Some(qr) = render_qr_svg(&handoff) {
        html.push_str(
            "      <p class=\"wallet-lead\">Scan this with Obsign on your phone to approve this sign-in:</p>\n",
        );
        html.push_str("      <div class=\"qr\">");
        html.push_str(&qr);
        html.push_str("</div>\n");
        html.push_str(
            "      <p class=\"wallet-lead wallet-or\">No camera? Open Obsign and enter this code:</p>\n",
        );
    } else {
        html.push_str(
            "      <p class=\"wallet-lead\">Open Obsign and enter this code to approve this sign-in:</p>\n",
        );
    }
    html.push_str("      <div class=\"user-code mono\">");
    html.push_str(&user_code);
    html.push_str("</div>\n");
    html.push_str("      <a class=\"btn btn-approve wallet-open\" href=\"");
    html.push_str(&html_escape(&handoff));
    html.push_str("\">");
    html.push_str(ICON_SEAL_SM);
    html.push_str("Open in Obsign</a>\n");
    html.push_str(
        "      <p class=\"wallet-status\" id=\"wallet-status\" role=\"status\" aria-live=\"polite\">Waiting for approval in your wallet…</p>\n",
    );
    html.push_str(
        "      <form method=\"POST\" action=\"/oauth/authorize/complete\" id=\"complete-form\">\n",
    );
    html.push_str("        <input type=\"hidden\" name=\"request_id\" value=\"");
    html.push_str(&request_id);
    html.push_str("\" />\n");
    html.push_str(
        "        <button type=\"submit\" class=\"btn btn-deny wallet-continue\">I've approved — continue</button>\n",
    );
    html.push_str("      </form>\n");
    html.push_str("    </div>\n");
    html.push_str(WALLET_POLL_SCRIPT);
    html
}

/// Inline poller for the wallet path. Reads the `request_id` from the block's data attribute, polls
/// the status endpoint on a backoff that widens when it sees the `slow_down` 429, and submits the
/// completion form on approval. If CSP or a JS-off client blocks it, the no-JS continue button is
/// the fallback — the whole flow still completes.
const WALLET_POLL_SCRIPT: &str = r#"    <script>
    (function(){
      var el=document.getElementById('wallet-path');
      if(!el)return;
      var rid=el.getAttribute('data-request-id');
      var status=document.getElementById('wallet-status');
      var form=document.getElementById('complete-form');
      var interval=3000;
      function schedule(){setTimeout(poll,interval);}
      function poll(){
        fetch('/oauth/authorize/status?request_id='+encodeURIComponent(rid),{headers:{'Accept':'application/json'}})
          .then(function(r){
            if(r.status===429){interval=Math.min(interval+2000,15000);schedule();return null;}
            return r.json();
          })
          .then(function(d){
            if(!d)return;
            if(d.status==='approved'){status.textContent='Approved — continuing…';form.submit();return;}
            if(d.status==='denied'){status.textContent='This request was denied in your wallet.';return;}
            if(d.status==='expired'){status.textContent='This request expired. Reload the page to try again.';return;}
            if(d.status==='completed'){return;}
            schedule();
          })
          .catch(function(){schedule();});
      }
      schedule();
    })();
    </script>
"#;

// ── Pure helpers ──────────────────────────────────────────────────────────────

/// Render `data` as an inline, self-contained SVG QR code, or `None` if it does not fit in a QR
/// (the caller then falls back to the typed code, never breaking the page). Dark modules are drawn
/// as one `<path>` on a white ground with a 4-module quiet zone — dark-on-light with a fixed white
/// background so it scans regardless of the viewer's page theme. Pure: no I/O, deterministic.
fn render_qr_svg(data: &str) -> Option<String> {
    // Medium error correction balances density against scan robustness on a phone camera.
    let qr = qrcodegen::QrCode::encode_text(data, qrcodegen::QrCodeEcc::Medium).ok()?;
    const QUIET: i32 = 4;
    let size = qr.size();
    let dim = size + 2 * QUIET;

    // One path of "M{x} {y}h1v1h-1z" per dark module — compact and crisp at any rendered size.
    use std::fmt::Write as _;
    let mut modules = String::new();
    for y in 0..size {
        for x in 0..size {
            if qr.get_module(x, y) {
                let _ = write!(modules, "M{} {}h1v1h-1z", x + QUIET, y + QUIET);
            }
        }
    }

    Some(format!(
        "<svg viewBox=\"0 0 {dim} {dim}\" width=\"196\" height=\"196\" role=\"img\" \
         aria-label=\"QR code to sign in with the Obsign wallet\" \
         xmlns=\"http://www.w3.org/2000/svg\" shape-rendering=\"crispEdges\">\
         <rect width=\"{dim}\" height=\"{dim}\" fill=\"#ffffff\"/>\
         <path d=\"{modules}\" fill=\"#1b1b1f\"/></svg>"
    ))
}

// ── Static HTML fragments ─────────────────────────────────────────────────────

/// Self-hosted brand fonts, served by the PDS at /static/fonts (no third-party CDN).
const FONT_FACES: &str = r#"
    @font-face{font-family:'Public Sans';font-style:normal;font-weight:400;font-display:swap;src:url('/static/fonts/PublicSans-Regular.woff2') format('woff2')}
    @font-face{font-family:'Public Sans';font-style:normal;font-weight:600;font-display:swap;src:url('/static/fonts/PublicSans-SemiBold.woff2') format('woff2')}
    @font-face{font-family:'JetBrains Mono';font-style:normal;font-weight:400;font-display:swap;src:url('/static/fonts/JetBrainsMono-Regular.woff2') format('woff2')}
    @font-face{font-family:'Libre Caslon Display';font-style:normal;font-weight:400;font-display:swap;src:url('/static/fonts/LibreCaslonDisplay-Regular.ttf') format('truetype')}
"#;

const CONSENT_CSS: &str = r#"
    /* Two appearances, one token set (see DESIGN.md §2): `color-scheme: light dark`
       follows the viewer's system setting and every color is a light-dark() pair
       forked verbatim from apps/identity-wallet/src/lib/styles/tokens.css. The wax
       seal is a physical object, so gold (--gold/--gold-deep/--on) is appearance-
       invariant (the Same-Seal Rule); aubergine lifts to lavender so links and the
       focus glow hold AAA on the dark ground; the critical pair inverts. The card
       floats above --ground in both appearances; raised surfaces step lighter in
       dark (the Inverted-Elevation Rule). Every text pairing is verified ≥7:1 body,
       ≥4.5:1 labels in both. The QR stays white regardless of theme (it renders its
       own white ground) so a phone camera scans it in either appearance. */
    :root{
      color-scheme: light dark;
      --serif:'Libre Caslon Display',Georgia,serif;
      --sans:'Public Sans',system-ui,-apple-system,sans-serif;
      --mono:'JetBrains Mono',ui-monospace,monospace;
      --gold:oklch(0.46 0.105 62); --gold-deep:oklch(0.38 0.09 60);
      --on:oklch(0.99 0.005 80);
      --aubergine:light-dark(oklch(0.34 0.10 330), oklch(0.76 0.07 330));
      --aubergine-deep:light-dark(oklch(0.28 0.09 330), oklch(0.68 0.08 330));
      --ink:light-dark(oklch(0.23 0.012 60), oklch(0.96 0.004 75));
      --ink-soft:light-dark(oklch(0.31 0.012 60), oklch(0.85 0.006 70));
      --muted:light-dark(oklch(0.42 0.012 60), oklch(0.70 0.008 65));
      --ground:light-dark(oklch(0.965 0.006 75), oklch(0.16 0.012 60));
      --bg:light-dark(oklch(1 0 0), oklch(0.23 0.012 60));
      --parchment:light-dark(oklch(0.975 0.004 75), oklch(0.205 0.012 60));
      --sunk:light-dark(oklch(0.955 0.005 75), oklch(0.185 0.012 60));
      --line:light-dark(oklch(0.90 0.004 75), oklch(0.32 0.012 60));
      --crit:light-dark(oklch(0.44 0.16 25), oklch(0.82 0.095 25));
      --crit-surface:light-dark(oklch(0.95 0.045 25), oklch(0.26 0.055 25));
      --focus-glow:light-dark(oklch(0.34 0.10 330 / 0.12), oklch(0.76 0.07 330 / 0.28));
    }
    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: var(--sans);
      background: var(--ground);
      color: var(--ink);
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px 16px;
      -webkit-font-smoothing: antialiased;
    }
    .card {
      width: 100%;
      max-width: 420px;
      background: var(--bg);
      border: 1px solid var(--line);
      border-radius: 18px;
      padding: 28px 26px;
      box-shadow: 0 1px 0 var(--line), 0 12px 44px light-dark(oklch(0.23 0.012 60 / 0.09), oklch(0 0 0 / 0.5));
    }
    .top { display: flex; flex-direction: column; align-items: center; text-align: center; gap: 10px; margin-bottom: 20px; }
    .seal {
      width: 56px; height: 56px; border-radius: 9999px;
      background: var(--gold); color: var(--on);
      display: flex; align-items: center; justify-content: center;
      box-shadow: inset 0 0 0 2px oklch(0.99 0.05 80 / 0.35), inset 0 -3px 8px oklch(0.2 0.05 60 / 0.22);
    }
    h1 { font-family: var(--serif); font-weight: 400; font-size: 25px; line-height: 1.12; color: var(--ink); }
    .sub { font-size: 14.5px; line-height: 1.5; color: var(--ink-soft); max-width: 34ch; }
    .rule { height: 1px; background: var(--line); margin: 0 -26px 18px; }
    .section-label { font-size: 12px; font-weight: 600; color: var(--muted); margin-bottom: 8px; }
    .section-label + .section-label { margin-top: 18px; }
    .app { display: flex; align-items: center; gap: 12px; background: var(--parchment); border: 1px solid var(--line); border-radius: 12px; padding: 12px 14px; }
    .app-mark {
      width: 38px; height: 38px; border-radius: 10px; flex-shrink: 0;
      background: var(--aubergine); color: var(--on);
      display: flex; align-items: center; justify-content: center;
      font-family: var(--serif); font-size: 19px;
    }
    .app-text { min-width: 0; }
    .client-name {
      font-size: 15px; font-weight: 600; color: var(--ink); overflow-wrap: anywhere;
      display: -webkit-box; -webkit-box-orient: vertical; -webkit-line-clamp: 2; line-clamp: 2; overflow: hidden;
    }
    .client-host { font-size: 13px; color: var(--muted); overflow-wrap: anywhere; margin-top: 1px; }
    .client-host strong { color: var(--ink); font-weight: 600; }
    .client-id { font-family: var(--mono); font-size: 12px; color: var(--muted); overflow-wrap: anywhere; margin-top: 1px; }
    .scope-note { font-size: 13px; color: var(--muted); line-height: 1.45; margin: 4px 0 16px; }
    .wants { font-size: 14px; font-weight: 600; color: var(--ink); margin: 16px 0 8px; }
    .cards { list-style: none; margin: 0 0 6px; padding: 0; display: flex; flex-direction: column; gap: 8px; }
    .pc { background: var(--parchment); border: 1px solid var(--line); border-radius: 12px; padding: 11px 12px; }
    .pc--caution, .pc--danger { border-color: var(--crit); }
    .pc--danger { border-width: 2px; }
    .pc-row { display: flex; align-items: flex-start; gap: 10px; cursor: pointer; }
    .pc-ic {
      width: 30px; height: 30px; border-radius: 50%; flex-shrink: 0;
      display: flex; align-items: center; justify-content: center;
      background: var(--sunk); color: var(--ink-soft);
    }
    .pc--danger .pc-ic { background: var(--crit-surface); color: var(--crit); }
    .pc-b { display: flex; flex-direction: column; gap: 2px; flex: 1; min-width: 0; }
    .pc-t { font-size: 14px; font-weight: 600; color: var(--ink); overflow-wrap: anywhere; }
    .pc-d { font-size: 13px; color: var(--muted); line-height: 1.4; overflow-wrap: anywhere; }
    .pc-w { display: flex; gap: 6px; align-items: flex-start; font-size: 12.5px; line-height: 1.4; color: var(--crit); margin-top: 3px; }
    .pc-row input[type="checkbox"] { width: 18px; height: 18px; margin-top: 6px; accent-color: var(--aubergine); flex-shrink: 0; }
    .pc-more { margin: 6px 0 0 40px; }
    .pc-more summary { font-size: 12.5px; color: var(--aubergine); cursor: pointer; }
    .pc-lines { margin: 6px 0 0; padding-left: 16px; font-size: 12.5px; color: var(--ink-soft); line-height: 1.45; overflow-wrap: anywhere; }
    .pc-tok-label { font-size: 11.5px; font-weight: 600; color: var(--muted); margin: 8px 0 2px; }
    .pc-tok { display: block; font-family: var(--mono); font-size: 11.5px; color: var(--ink-soft); overflow-wrap: anywhere; margin-top: 2px; }
    .path { border: 1px solid var(--line); border-radius: 12px; padding: 12px 14px; margin-bottom: 10px; }
    .path > summary { font-size: 15px; font-weight: 600; color: var(--ink); cursor: pointer; min-height: 24px; }
    .path[open] > summary { margin-bottom: 12px; }
    form + .path { margin-top: 12px; }
    .ack { display: flex; gap: 9px; align-items: flex-start; font-size: 13.5px; line-height: 1.4; color: var(--ink); margin: 4px 0 12px; cursor: pointer; }
    .ack input { width: 18px; height: 18px; margin-top: 1px; accent-color: var(--aubergine); flex-shrink: 0; }
    .warn-banner {
      display: flex; align-items: flex-start; gap: 8px;
      background: var(--crit-surface); color: var(--crit);
      border: 1px solid var(--crit); border-radius: 10px;
      font-size: 13px; line-height: 1.45; padding: 10px 12px; margin-bottom: 10px;
    }
    .warn-icon { flex-shrink: 0; display: flex; padding-top: 1px; }
    .error-banner {
      display: flex; align-items: center; gap: 8px;
      background: var(--crit-surface); color: var(--crit);
      font-size: 13.5px; font-weight: 500; border-radius: 10px; padding: 10px 12px; margin: 14px 0;
    }
    .field {
      display: block; width: 100%;
      font-family: var(--sans); font-size: 15px; color: var(--ink);
      background: var(--bg); border: 1px solid var(--line); border-radius: 10px;
      padding: 12px 14px; margin-bottom: 10px; outline: none;
    }
    .field.mono { font-family: var(--mono); font-size: 14px; }
    .field::placeholder { color: var(--muted); }
    .field { transition: border-color 120ms cubic-bezier(0.22,1,0.36,1), box-shadow 120ms cubic-bezier(0.22,1,0.36,1); }
    .field:focus-visible { border-color: var(--aubergine); box-shadow: 0 0 0 3px var(--focus-glow); }
    .actions { display: flex; gap: 10px; margin-top: 6px; }
    .btn {
      flex: 1; display: inline-flex; align-items: center; justify-content: center; gap: 8px;
      border-radius: 11px; padding: 14px; border: none; cursor: pointer;
      font-family: var(--sans); font-size: 15px; font-weight: 600;
      transition: background 120ms cubic-bezier(0.22,1,0.36,1);
    }
    .btn-approve { background: var(--gold); color: var(--on); }
    .btn-approve:hover { background: var(--gold-deep); }
    .btn-deny { background: var(--bg); color: var(--ink); border: 1px solid var(--line); }
    .btn-deny:hover { background: var(--sunk); }
    .server-info {
      display: flex; align-items: center; justify-content: center; gap: 6px;
      font-family: var(--mono); font-size: 12px; color: var(--muted);
      margin-top: 18px; padding-top: 14px; border-top: 1px solid var(--line);
    }
    .wallet {
      display: flex; flex-direction: column; align-items: center; text-align: center; gap: 12px;
      background: var(--parchment); border: 1px solid var(--line); border-radius: 12px;
      padding: 16px 14px;
    }
    .wallet-lead { font-size: 13.5px; line-height: 1.5; color: var(--ink-soft); max-width: 34ch; }
    .wallet-or { color: var(--muted); font-size: 12.5px; margin-top: 2px; }
    .qr {
      background: #fff; border: 1px solid var(--line); border-radius: 10px; padding: 12px;
      line-height: 0;
    }
    .qr svg { display: block; width: 196px; height: 196px; }
    .user-code {
      font-family: var(--mono); font-size: 26px; font-weight: 400; letter-spacing: 0.12em;
      color: var(--ink); background: var(--bg); border: 1px solid var(--line); border-radius: 10px;
      padding: 10px 18px; user-select: all;
    }
    .match-code {
      font-family: var(--mono); font-size: 40px; font-weight: 400; letter-spacing: 0.18em;
      color: var(--ink); background: var(--bg); border: 1px solid var(--line); border-radius: 10px;
      padding: 12px 26px; user-select: all;
    }
    .wallet-open { width: 100%; text-decoration: none; }
    .wallet-continue { width: 100%; }
    .wallet-status { font-size: 13px; color: var(--muted); line-height: 1.45; }
    .divider {
      display: flex; align-items: center; gap: 10px;
      color: var(--muted); font-size: 12px; margin: 18px 0;
    }
    .divider::before, .divider::after { content: ""; flex: 1; height: 1px; background: var(--line); }
    @media (prefers-reduced-motion: reduce) { * { transition: none !important; } }
"#;

const CONSENT_PAGE_HEADER: &str = concat!(
    "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n",
    "  <meta charset=\"UTF-8\" />\n",
    "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" />\n",
    "  <meta name=\"color-scheme\" content=\"light dark\" />\n",
    "  <meta name=\"theme-color\" content=\"#f6f3ef\" media=\"(prefers-color-scheme: light)\" />\n",
    "  <meta name=\"theme-color\" content=\"#110c08\" media=\"(prefers-color-scheme: dark)\" />\n",
    "  <title>Authorize access</title>\n",
    "  <style>",
);

const ERROR_CSS: &str = r#"
    /* Same two-appearance token set as the consent page (see DESIGN.md §2): every
       color is a light-dark() pair, the card floats above --ground, and the alarm
       seal's critical pair inverts to a light red on a dim red ground in dark. */
    :root{
      color-scheme: light dark;
      --serif:'Libre Caslon Display',Georgia,serif;
      --sans:'Public Sans',system-ui,-apple-system,sans-serif;
      --ink:light-dark(oklch(0.23 0.012 60), oklch(0.96 0.004 75));
      --ink-soft:light-dark(oklch(0.31 0.012 60), oklch(0.85 0.006 70));
      --ground:light-dark(oklch(0.965 0.006 75), oklch(0.16 0.012 60));
      --bg:light-dark(oklch(1 0 0), oklch(0.23 0.012 60));
      --line:light-dark(oklch(0.90 0.004 75), oklch(0.32 0.012 60));
      --crit:light-dark(oklch(0.44 0.16 25), oklch(0.82 0.095 25));
      --crit-surface:light-dark(oklch(0.95 0.045 25), oklch(0.26 0.055 25));
      --crit-ring:light-dark(oklch(0.44 0.16 25 / 0.18), oklch(0.82 0.095 25 / 0.30));
    }
    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: var(--sans);
      background: var(--ground);
      color: var(--ink);
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px 16px;
      -webkit-font-smoothing: antialiased;
    }
    .card {
      width: 100%; max-width: 420px;
      background: var(--bg); border: 1px solid var(--line); border-radius: 18px;
      padding: 28px 26px;
      box-shadow: 0 1px 0 var(--line), 0 12px 44px light-dark(oklch(0.23 0.012 60 / 0.09), oklch(0 0 0 / 0.5));
    }
    .top { display: flex; flex-direction: column; align-items: center; text-align: center; gap: 12px; }
    .seal { width: 56px; height: 56px; border-radius: 9999px; display: flex; align-items: center; justify-content: center; }
    .seal.alarm { background: var(--crit-surface); color: var(--crit); box-shadow: inset 0 0 0 2px var(--crit-ring); }
    h1 { font-family: var(--serif); font-weight: 400; font-size: 25px; line-height: 1.12; color: var(--ink); }
    .err-msg { font-size: 14.5px; line-height: 1.55; color: var(--ink-soft); max-width: 36ch; }
"#;

const ERROR_PAGE_HEADER: &str = concat!(
    "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n",
    "  <meta charset=\"UTF-8\" />\n",
    "  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" />\n",
    "  <meta name=\"color-scheme\" content=\"light dark\" />\n",
    "  <meta name=\"theme-color\" content=\"#f6f3ef\" media=\"(prefers-color-scheme: light)\" />\n",
    "  <meta name=\"theme-color\" content=\"#110c08\" media=\"(prefers-color-scheme: dark)\" />\n",
    "  <title>",
);

// ── Inline SVG icons (stroke = currentColor; sized per use site) ───────────────

const ICON_SEAL_LG: &str = r#"<svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 11.5 2 2 4-4"/></svg>"#;
const ICON_SEAL_SM: &str = r#"<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 11.5 2 2 4-4"/></svg>"#;
const ICON_LOCK: &str = r#"<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>"#;
const ICON_ALERT: &str = r#"<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M7.86 2h8.28L22 7.86v8.28L16.14 22H7.86L2 16.14V7.86z"/><path d="M12 8v4"/><path d="M12 16h.01"/></svg>"#;
const ICON_ALARM: &str = r#"<svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M7.86 2h8.28L22 7.86v8.28L16.14 22H7.86L2 16.14V7.86z"/><path d="M12 8v4"/><path d="M12 16h.01"/></svg>"#;

// Card glyphs: 24-unit Lucide-style strokes, drawn at 16px.
const ICON_PACKAGE: &str = r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 8 12 3 3 8v8l9 5 9-5z"/><path d="m3 8 9 5 9-5"/><path d="M12 13v8"/></svg>"#;
const ICON_BUTTERFLY: &str = r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 11C10 7 6 4 3 4c0 4 1 8 5 8-3 1-4 4-2 6s5-1 6-5c1 4 4 7 6 5s1-5-2-6c4 0 5-4 5-8-3 0-7 3-9 7z"/></svg>"#;
const ICON_CHAT: &str = r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a8 8 0 0 1-11.6 7.1L4 20l1-4.6A8 8 0 1 1 21 12z"/></svg>"#;
const ICON_BOOK: &str = r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20V3H6.5A2.5 2.5 0 0 0 4 5.5z"/><path d="M4 19.5A2.5 2.5 0 0 0 6.5 22H20v-5"/></svg>"#;
const ICON_PLUG: &str = r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9 2v6"/><path d="M15 2v6"/><path d="M6 8h12v4a6 6 0 0 1-12 0z"/><path d="M12 18v4"/></svg>"#;
const ICON_UPLOAD: &str = r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="m17 8-5-5-5 5"/><path d="M12 3v12"/></svg>"#;
const ICON_DOOR: &str = r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M13 4h3a2 2 0 0 1 2 2v14"/><path d="M2 20h20"/><path d="M13 20V3.5a.5.5 0 0 0-.6-.5L6 4.5V20"/><path d="M10 12h.01"/></svg>"#;
const ICON_USER: &str = r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/></svg>"#;
const ICON_MAIL: &str = r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="4" width="20" height="16" rx="2"/><path d="m22 7-10 6L2 7"/></svg>"#;
const ICON_ID: &str = r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="5" width="20" height="14" rx="2"/><circle cx="8" cy="12" r="2"/><path d="M13 10h5"/><path d="M13 14h3"/></svg>"#;
const ICON_KEY: &str = r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="7.5" cy="15.5" r="5.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/></svg>"#;
const ICON_DOT: &str = r#"<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/></svg>"#;

#[cfg(test)]
mod tests {
    use super::*;
    use axum::response::IntoResponse;
    use custos_core::scope_display::{AuthorityDisplay, SpaceDisplay};

    /// `error_redirect` must emit the RFC 9207 `iss` parameter (the AS metadata advertises
    /// `authorization_response_iss_parameter_supported: true`), alongside the error, its
    /// description, and the round-tripped `state`.
    #[test]
    fn error_redirect_includes_iss_and_error_params() {
        let redirect = error_redirect(
            "https://app.example.com/callback",
            "access_denied",
            "User denied access",
            "teststate",
            "https://pds.example.com",
            ResponseMode::Query,
        );
        let location = redirect
            .into_response()
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(location.contains("error=access_denied"), "{location}");
        assert!(location.contains("state=teststate"), "{location}");
        assert!(
            location.contains("iss=https%3A%2F%2Fpds.example.com"),
            "error redirect must carry the iss parameter: {location}"
        );
    }

    /// Fragment-mode responses put every parameter after `#` — a fragment-mode browser
    /// client (the @atproto/oauth-client-browser default) only ever reads `location.hash`.
    #[test]
    fn fragment_mode_redirects_carry_params_in_the_fragment() {
        let success = build_code_redirect(
            "https://app.example.com/callback",
            "authcode123",
            "teststate",
            "https://pds.example.com",
            ResponseMode::Fragment,
        );
        let location = success
            .into_response()
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(
            location.starts_with("https://app.example.com/callback#code="),
            "fragment mode must deliver the code in the URL fragment: {location}"
        );
        assert!(
            !location.contains('?'),
            "no query-string delivery: {location}"
        );
        assert!(location.contains("&state=teststate"), "{location}");
        assert!(
            location.contains("&iss=https%3A%2F%2Fpds.example.com"),
            "{location}"
        );

        // Error responses use the same mode — a fragment-mode client never reads the query.
        let error = error_redirect(
            "https://app.example.com/callback",
            "access_denied",
            "User denied access",
            "teststate",
            "https://pds.example.com",
            ResponseMode::Fragment,
        );
        let location = error
            .into_response()
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(
            location.starts_with("https://app.example.com/callback#error=access_denied"),
            "{location}"
        );
    }

    /// Query mode keeps the pre-existing behavior, including extending an existing query.
    #[test]
    fn query_mode_extends_an_existing_query_string() {
        let redirect = build_code_redirect(
            "https://app.example.com/callback?app=1",
            "authcode123",
            "teststate",
            "https://pds.example.com",
            ResponseMode::Query,
        );
        let location = redirect
            .into_response()
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(
            location.starts_with("https://app.example.com/callback?app=1&code="),
            "{location}"
        );
    }

    // ── `space:` consent rendering ───────────────────────────────────────────
    /// Render `scope` with `spaces`, holding every other input fixed.
    fn consent_html(scope: &str, spaces: &SpaceDisplayMap) -> String {
        render_consent_page(
            "Test App",
            "https://app.example.com/client-metadata.json",
            "https://app.example.com/callback",
            "challenge",
            "S256",
            "state",
            scope,
            "code",
            ResponseMode::Query,
            None,
            None,
            "https://pds.example.com",
            None,
            None,
            None,
            SignInPaths::Choose,
            spaces,
            &[],
            None,
        )
    }

    /// The verified host leads the line under the app's name; the full client id appears only
    /// when its path is what tells two clients on one host apart.
    #[test]
    fn client_origin_names_the_host_and_hides_a_conventional_client_id() {
        let conventional = render_client_origin("https://plyr.fm/oauth-client-metadata.json");
        assert!(conventional.contains("from <strong>plyr.fm</strong>"));
        assert!(!conventional.contains("class=\"client-id\""));

        let custom = render_client_origin("https://app.example.com/clients/a.json");
        assert!(custom.contains("from <strong>app.example.com</strong>"));
        assert!(custom.contains("https://app.example.com/clients/a.json"));

        let loopback =
            render_client_origin("http://localhost?redirect_uri=http%3A%2F%2F127.0.0.1%2Fcb");
        assert!(loopback.contains("An app on this device"));
        assert!(!loopback.contains("redirect_uri"));
    }

    /// A multi-collection grant (what a permission set expands to) lands on the card for what it
    /// touches.
    #[test]
    fn a_query_form_repo_token_groups_under_repository_writes() {
        let html = consent_html(
            "atproto repo?collection=app.bsky.feed.like&collection=app.bsky.feed.post",
            &SpaceDisplayMap::default(),
        );
        assert!(
            html.contains("<span class=\"pc-t\">Bluesky</span>"),
            "{html}"
        );
        assert!(html.contains(
            "value=\"repo?collection=app.bsky.feed.like&amp;collection=app.bsky.feed.post\""
        ));
    }

    /// A connector request carries the unbound-access notice naming the connector's host; no
    /// other request does.
    #[test]
    fn a_connector_request_renders_the_unbound_access_notice() {
        let render = |connector| {
            render_consent_page(
                "Test App",
                "https://app.example.com/client-metadata.json",
                "https://app.example.com/callback",
                "challenge",
                "S256",
                "state",
                "atproto",
                "code",
                ResponseMode::Query,
                connector,
                connector,
                "https://pds.example.com",
                None,
                None,
                None,
                SignInPaths::Choose,
                &SpaceDisplayMap::default(),
                &[],
                None,
            )
        };
        let html = render(Some("https://mcp.example.com/mcp"));
        assert!(html.contains("This app connects through mcp.example.com."));
        assert!(html.contains("isn't tied to your device"));
        assert!(!render(None).contains("isn't tied to your device"));
    }

    /// The declaration's name replaces the raw NSID as the row's title, and the resolved
    /// collections are stated in words — but the token itself stays on the row, because it is
    /// what the server enforces and the friendly name is only the app authority's own claim.
    #[test]
    fn a_resolved_space_renders_its_declared_name_and_keeps_the_token() {
        let token = "space:com.atmoboards.forum";
        let spaces = SpaceDisplayMap::from([(
            token.to_string(),
            SpaceDisplay {
                type_label: "AtmoBoards Forum".to_string(),
                collections: vec![
                    "com.atmoboards.thread".to_string(),
                    "com.atmoboards.reply".to_string(),
                ],
                ..SpaceDisplay::default()
            },
        )]);

        let html = consent_html(&format!("atproto {token}"), &spaces);
        assert!(html.contains("AtmoBoards Forum"), "{html}");
        assert!(html.contains("In your own spaces"), "{html}");
        assert!(
            html.contains("Can write com.atmoboards.thread, com.atmoboards.reply"),
            "{html}"
        );
        assert!(
            html.contains(&format!("value=\"{token}\"")),
            "the checkbox must still carry the raw token: {html}"
        );
        assert!(
            html.contains("pc-tok\">space:com.atmoboards.forum<"),
            "the raw token must stay visible on the row: {html}"
        );
    }

    /// A named authority is shown as the handle the resolver bidirectionally verified.
    #[test]
    fn a_named_authority_renders_as_its_verified_handle() {
        let token = "space:com.atmoboards.forum?authority=did:plc:abc123";
        let spaces = SpaceDisplayMap::from([(
            token.to_string(),
            SpaceDisplay {
                type_label: "AtmoBoards Forum".to_string(),
                authority: Some(AuthorityDisplay::Verified {
                    handle: "atmoboards.com".to_string(),
                    did: common::Did::parse("did:plc:abc123").unwrap(),
                }),
                ..SpaceDisplay::default()
            },
        )]);

        assert!(consent_html(&format!("atproto {token}"), &spaces)
            .contains("In spaces run by atmoboards.com (did:plc:abc123)"),);
    }

    /// An authority with no verified handle says so in words and shows its DID.
    #[test]
    fn an_unverified_authority_renders_as_unverified_with_its_did() {
        let token = "space:com.atmoboards.forum?authority=did:plc:abc123";
        let spaces = SpaceDisplayMap::from([(
            token.to_string(),
            SpaceDisplay {
                type_label: "AtmoBoards Forum".to_string(),
                authority: Some(AuthorityDisplay::Unverified {
                    did: common::Did::parse("did:plc:abc123").unwrap(),
                }),
                ..SpaceDisplay::default()
            },
        )]);

        let html = consent_html(&format!("atproto {token}"), &spaces);
        assert!(
            html.contains(
                "pc-d\">In spaces run by an account we couldn&#39;t confirm (did:plc:abc123)"
            ),
            "{html}"
        );
    }

    /// Wildcarding both axes must produce a warning the user cannot miss — and one that reads
    /// as a warning in words, not only as a coloured box.
    #[test]
    fn a_broad_grant_renders_a_prominent_warning() {
        let token = "space:*?authority=*";
        let spaces = SpaceDisplayMap::from([(
            token.to_string(),
            SpaceDisplay {
                type_label: custos_core::scope_display::WILDCARD_TYPE_LABEL.to_string(),
                any_authority: true,
                broad: true,
                ..SpaceDisplay::default()
            },
        )]);

        let html = consent_html(&format!("atproto {token}"), &spaces);
        // Anchored to the rendered element: the bare class name also appears in the stylesheet,
        // so `contains("pc--danger")` would pass whether or not the card rendered as one.
        assert!(html.contains("<li class=\"pc pc--danger\">"), "{html}");
        assert!(
            html.contains("Covers every kind of space"),
            "the warning must say so in words, not by colour alone: {html}"
        );
    }

    /// An ordinary space grant is not a broad one, and must not carry the warning — a warning
    /// on the common case trains users to click past the one that matters.
    #[test]
    fn an_ordinary_space_grant_renders_no_warning() {
        let token = "space:com.atmoboards.forum?authority=*";
        let spaces = SpaceDisplayMap::from([(
            token.to_string(),
            SpaceDisplay {
                type_label: "AtmoBoards Forum".to_string(),
                any_authority: true,
                ..SpaceDisplay::default()
            },
        )]);

        let html = consent_html(&format!("atproto {token}"), &spaces);
        assert!(!html.contains("<li class=\"pc pc--danger\">"), "{html}");
        assert!(html.contains("In spaces run by anyone"), "{html}");
    }

    /// With nothing resolved — the password-error re-render — the row falls back to the raw
    /// token rather than disappearing or changing what the checkbox grants.
    #[test]
    fn an_unresolved_space_falls_back_to_the_raw_token() {
        let html = consent_html(
            "atproto space:com.atmoboards.forum",
            &SpaceDisplayMap::new(),
        );
        assert!(
            html.contains("value=\"space:com.atmoboards.forum\""),
            "{html}"
        );
    }

    /// The consent form must round-trip the response mode as a hidden field — the POST
    /// handler rebuilds every redirect from the form, so a dropped mode would silently
    /// answer a fragment-mode client in the query string.
    #[test]
    fn consent_form_round_trips_the_response_mode() {
        let html = render_consent_page(
            "Test App",
            "https://app.example.com/client-metadata.json",
            "https://app.example.com/callback",
            "challenge",
            "S256",
            "state",
            "atproto",
            "code",
            ResponseMode::Fragment,
            None,
            None,
            "https://pds.example.com",
            None,
            None,
            None,
            SignInPaths::Choose,
            &SpaceDisplayMap::new(),
            &[],
            None,
        );
        assert!(
            html.contains("name=\"response_mode\" value=\"fragment\""),
            "the hidden response_mode field must carry the requested mode"
        );
    }

    /// Every `granted_scope` toggle must be a member of the consent <form> — controls outside
    /// it are silently omitted from the POST, which would strip every non-`atproto` grant the
    /// user approved (the consent reduction filter only grants tokens echoed back in
    /// `granted_scope`). The toggles sit above the wallet block, outside the `<form>` element,
    /// so each must name the form; and a danger card must make Approve wait for the
    /// acknowledgment while Deny never does.
    #[test]
    fn granted_scope_toggles_belong_to_the_consent_form() {
        let html = render_consent_page(
            "Test App",
            "https://app.example.com/client-metadata.json",
            "https://app.example.com/callback",
            "challenge",
            "S256",
            "state",
            "atproto transition:generic repo:app.bsky.feed.post",
            "code",
            ResponseMode::Query,
            None,
            None,
            "https://pds.example.com",
            None,
            None,
            None,
            SignInPaths::Choose,
            &SpaceDisplayMap::new(),
            &[],
            None,
        );

        assert!(html.contains(&format!(
            "<form method=\"POST\" action=\"/oauth/authorize\" id=\"{CONSENT_FORM_ID}\">"
        )));
        let toggles: Vec<usize> = html
            .match_indices("name=\"granted_scope\"")
            .map(|(i, _)| i)
            .collect();
        assert!(toggles.len() >= 2, "expected a toggle per card: {html}");
        for idx in toggles {
            let tag_end = idx + html[idx..].find("/>").expect("toggle tag closes");
            assert!(
                html[idx..tag_end].contains(&format!("form=\"{CONSENT_FORM_ID}\"")),
                "granted_scope toggle at byte {idx} names no form and would not be submitted"
            );
        }
        let form_open = html.find("<form").expect("consent form present");
        let form_close = html.find("</form>").expect("consent form closed");
        let ack = html
            .find("id=\"danger-ack\"")
            .expect("full access demands the acknowledgment");
        assert!(ack > form_open && ack < form_close);
        assert!(html.contains("value=\"deny\" class=\"btn btn-deny\" formnovalidate"));
    }

    /// A request with no danger card asks for no acknowledgment.
    #[test]
    fn an_ordinary_request_asks_for_no_acknowledgment() {
        let html = consent_html(
            "atproto repo:app.bsky.feed.post",
            &SpaceDisplayMap::default(),
        );
        assert!(!html.contains("id=\"danger-ack\""));
    }

    /// The identifier field must disable iOS auto-capitalization/autocorrect/spellcheck —
    /// handles and DIDs are case-sensitive lowercase strings, and a capitalized first letter
    /// silently breaks sign-in.
    #[test]
    fn identifier_input_disables_autocapitalization() {
        let html = render_consent_page(
            "Test App",
            "https://app.example.com/client-metadata.json",
            "https://app.example.com/callback",
            "challenge",
            "S256",
            "state",
            "atproto",
            "code",
            ResponseMode::Query,
            None,
            None,
            "https://pds.example.com",
            None,
            None,
            None,
            SignInPaths::Choose,
            &SpaceDisplayMap::new(),
            &[],
            None,
        );

        // Isolate the identifier input so the attribute assertions can't match another element.
        let input = html
            .split("name=\"identifier\"")
            .nth(1)
            .and_then(|rest| rest.split("/>").next())
            .expect("identifier input present");
        assert!(
            input.contains("autocapitalize=\"none\""),
            "identifier input must set autocapitalize=none"
        );
        assert!(
            input.contains("autocorrect=\"off\""),
            "identifier input must set autocorrect=off"
        );
        assert!(
            input.contains("spellcheck=\"false\""),
            "identifier input must set spellcheck=false"
        );
    }

    /// The wallet path renders BOTH the scan QR (an inline SVG) and the typed `user_code` fallback,
    /// so the phone-scan channel and the no-camera / accessibility channel are always present
    /// together — the typed code is never dropped in favor of the QR.
    #[test]
    fn wallet_path_renders_qr_and_the_typed_code_fallback() {
        let wallet = WalletConsentPath {
            user_code: "4QX9-TX7P",
            request_id: "poauth_abcDEF123",
            origin: Some("https://app.example.com"),
            match_code: None,
        };
        let html = render_consent_page(
            "Test App",
            "https://app.example.com/client-metadata.json",
            "https://app.example.com/callback",
            "challenge",
            "S256",
            "state",
            "atproto",
            "code",
            ResponseMode::Query,
            None,
            None,
            "https://pds.example.com",
            None,
            None,
            Some(&wallet),
            SignInPaths::Choose,
            &SpaceDisplayMap::new(),
            &[],
            None,
        );
        // Scan QR present as a self-contained inline SVG.
        assert!(html.contains("<svg"), "the scan QR SVG must render");
        assert!(
            html.contains("aria-label=\"QR code to sign in with the Obsign wallet\""),
            "the QR SVG must carry an accessible label"
        );
        // Typed code fallback present alongside it.
        assert!(
            html.contains("4QX9-TX7P"),
            "the typed user_code fallback must remain rendered"
        );
        // Same-device handoff link carries the request_id.
        assert!(
            html.contains("consent?request_id=poauth_abcDEF123"),
            "the handoff link must carry the request_id"
        );
    }

    /// A push-delivered prompt renders the number-match panel ahead of the fallback channels,
    /// which all stay rendered — push failure degrades to the same pending request's typed code
    /// and QR, with the number still on display for the mandatory match.
    #[test]
    fn wallet_path_renders_the_match_code_panel_when_a_push_was_dispatched() {
        let wallet = WalletConsentPath {
            user_code: "4QX9-TX7P",
            request_id: "poauth_abcDEF123",
            origin: Some("https://app.example.com"),
            match_code: Some("42"),
        };
        let html = render_consent_page(
            "Test App",
            "https://app.example.com/client-metadata.json",
            "https://app.example.com/callback",
            "challenge",
            "S256",
            "state",
            "atproto",
            "code",
            ResponseMode::Query,
            None,
            None,
            "https://pds.example.com",
            None,
            None,
            Some(&wallet),
            SignInPaths::Choose,
            &SpaceDisplayMap::new(),
            &[],
            None,
        );
        assert!(
            html.contains("<div class=\"match-code mono\" id=\"match-code\">42</div>"),
            "the match number must be displayed on the login surface"
        );
        assert!(
            html.contains("enter this number in Obsign"),
            "the panel must say what the number is for"
        );
        // The Phase A/B channels stay rendered as the degradation path.
        assert!(html.contains("4QX9-TX7P"), "typed code stays rendered");
        assert!(html.contains("<svg"), "QR stays rendered");
    }

    /// The handoff URI carries the request_id (and origin when present) under the wallet's
    /// private-use scheme — the payload the QR encodes and the same-device link targets.
    #[test]
    fn wallet_handoff_uri_encodes_request_id_and_origin() {
        let uri = wallet_handoff_uri("poauth_xyz", Some("https://app.example.com"));
        assert!(uri.starts_with("obsign:/consent?request_id=poauth_xyz"));
        assert!(uri.contains("&origin=https%3A%2F%2Fapp.example.com"));
        // Origin is optional — a request created without an Origin/Referer header omits it.
        let bare = wallet_handoff_uri("poauth_xyz", None);
        assert_eq!(bare, "obsign:/consent?request_id=poauth_xyz");
    }

    /// The QR renderer produces a self-contained SVG that scans dark-on-white regardless of page
    /// theme, and reports `None` only when the data cannot fit in a QR at all.
    #[test]
    fn render_qr_svg_produces_a_self_contained_svg() {
        let svg = render_qr_svg("obsign:/consent?request_id=poauth_abc")
            .expect("a short payload always fits in a QR");
        assert!(svg.starts_with("<svg"));
        assert!(svg.contains("viewBox="));
        assert!(
            svg.contains("fill=\"#ffffff\""),
            "white ground for scanning"
        );
        assert!(svg.contains("<path"), "dark modules drawn as a path");
        // No external resource fetches — the SVG must be fully inline (the `xmlns` namespace URI is a
        // declaration, not a fetch); nothing loads over the network, matching the auth page rule.
        assert!(!svg.contains("href") && !svg.contains("<image") && !svg.contains("src="));
    }
}
