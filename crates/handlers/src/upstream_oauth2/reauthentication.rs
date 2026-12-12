// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial
// Please see LICENSE files in the repository root for full details.

use chrono::{DateTime, Duration, Utc};
use mas_axum_utils::cookies::CookieJar;
use mas_data_model::{AuthenticationMethod, BrowserSession, UpstreamOAuthAuthorizationSession};
use mas_router::PostAuthAction;
use mas_storage::{BoxRepository, RepositoryError};
use serde::{Deserialize, Serialize};
use ulid::Ulid;
use url::Url;

const COOKIE: &str = "upstream-reauthentication";

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Request {
    Authorization(Ulid),
    Compat(Ulid),
}

impl Request {
    fn from_action(action: &PostAuthAction) -> Option<Self> {
        match action {
            PostAuthAction::ContinueAuthorizationGrant { id } => Some(Self::Authorization(*id)),
            PostAuthAction::ContinueCompatSsoLogin { id } => Some(Self::Compat(*id)),
            _ => None,
        }
    }
}

/// A pending request is not proof of authentication. The browser session
/// must also have authenticated with this exact transaction in the database.
#[derive(Serialize, Deserialize)]
struct Binding {
    request: Request,
    provider: Ulid,
    transaction: Ulid,
    started_at: DateTime<Utc>,
}

pub(super) fn bind(
    jar: CookieJar,
    provider: Option<Ulid>,
    session: &UpstreamOAuthAuthorizationSession,
    action: Option<&PostAuthAction>,
    url: &mut Url,
) -> CookieJar {
    let Some(request) = action.and_then(Request::from_action) else {
        return jar;
    };
    if provider != Some(session.provider_id) {
        return jar;
    }

    // Replace any templated prompt.
    let pairs: Vec<_> = url
        .query_pairs()
        .into_owned()
        .filter(|(k, _)| k != "prompt")
        .collect();
    url.query_pairs_mut()
        .clear()
        .extend_pairs(pairs)
        .append_pair("prompt", "login");
    jar.save(
        COOKIE,
        &Binding {
            request,
            provider: session.provider_id,
            transaction: session.id,
            started_at: session.created_at,
        },
        false,
    )
}

pub(crate) async fn verified(
    jar: &CookieJar,
    repo: &mut BoxRepository,
    session: &BrowserSession,
    provider: Ulid,
    action: &PostAuthAction,
    now: DateTime<Utc>,
) -> Result<bool, RepositoryError> {
    let Ok(Some(binding)) = jar.load::<Binding>(COOKIE) else {
        return Ok(false);
    };
    if binding.provider != provider
        || Some(binding.request) != Request::from_action(action)
        || now < binding.started_at
        || now - binding.started_at >= Duration::minutes(10)
    {
        return Ok(false);
    }
    let authentication = repo
        .browser_session()
        .get_last_authentication(session)
        .await?;
    Ok(matches!(authentication.map(|a| a.authentication_method),
        Some(AuthenticationMethod::UpstreamOAuth2 { upstream_oauth2_session_id })
            if upstream_oauth2_session_id == binding.transaction))
}
