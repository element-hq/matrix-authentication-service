// Copyright 2025, 2026 Element Creations Ltd.
// Copyright 2024, 2025 New Vector Ltd.
// Copyright 2021-2024 The Matrix.org Foundation C.I.C.
//
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial
// Please see LICENSE files in the repository root for full details.

use std::collections::BTreeMap;

use axum::{
    extract::State,
    response::{IntoResponse, Response},
};
use axum_extra::extract::Query;
use hyper::StatusCode;
use mas_axum_utils::{GenericError, InternalError, SessionInfoExt, cookies::CookieJar};
use mas_data_model::{AuthorizationCode, BoxClock, BoxRng, Pkce};
use mas_router::{LoginMethodHint, PostAuthAction, UrlBuilder};
use mas_storage::{
    BoxRepository,
    oauth2::{OAuth2AuthorizationGrantRepository, OAuth2ClientRepository},
};
use mas_templates::Templates;
use oauth2_types::{
    errors::{ClientError, ClientErrorCode},
    pkce,
    registration::is_allowed_redirect_uri_scheme,
    requests::{AuthorizationRequest, GrantType, Prompt, ResponseMode},
    response_type::ResponseType,
};
use rand::{RngExt, distr::Alphanumeric};
use serde::Deserialize;
use thiserror::Error;

use self::callback::CallbackDestination;
use crate::{BoundActivityTracker, PreferredLanguage, impl_from_error_for_route};

mod callback;
pub(crate) mod consent;

#[derive(Debug, Error)]
pub enum RouteError {
    #[error(transparent)]
    Internal(Box<dyn std::error::Error + Send + Sync + 'static>),

    #[error("could not find client")]
    ClientNotFound,

    #[error("invalid response mode")]
    InvalidResponseMode,

    #[error("invalid parameters")]
    IntoCallbackDestination(#[from] self::callback::IntoCallbackDestinationError),

    #[error("invalid redirect uri")]
    UnknownRedirectUri(#[from] mas_data_model::InvalidRedirectUriError),

    #[error("redirect uri uses a disallowed scheme")]
    DisallowedRedirectUriScheme,
}

impl IntoResponse for RouteError {
    fn into_response(self) -> axum::response::Response {
        match self {
            Self::Internal(e) => InternalError::new(e).into_response(),
            e @ (Self::ClientNotFound
            | Self::InvalidResponseMode
            | Self::IntoCallbackDestination(_)
            | Self::UnknownRedirectUri(_)
            | Self::DisallowedRedirectUriScheme) => {
                GenericError::new(StatusCode::BAD_REQUEST, e).into_response()
            }
        }
    }
}

impl_from_error_for_route!(mas_storage::RepositoryError);
impl_from_error_for_route!(mas_templates::TemplateError);
impl_from_error_for_route!(self::callback::CallbackDestinationError);
impl_from_error_for_route!(mas_policy::LoadError);
impl_from_error_for_route!(mas_policy::EvaluationError);

#[derive(Deserialize)]
pub(crate) struct Params {
    #[serde(flatten)]
    auth: AuthorizationRequest,

    #[serde(flatten)]
    pkce: Option<pkce::AuthorizationRequest>,

    /// Which login method the client would like us to use. MAS-specific, so
    /// not part of the [`AuthorizationRequest`] wire type.
    #[serde(rename = "io.element.login_method")]
    login_method: Option<LoginMethodHint>,
}

/// Given a list of response types and an optional user-defined response mode,
/// figure out what response mode must be used, and emit an error if the
/// suggested response mode isn't allowed for the given response types.
fn resolve_response_mode(
    response_type: &ResponseType,
    suggested_response_mode: Option<ResponseMode>,
) -> Result<ResponseMode, RouteError> {
    use ResponseMode as M;

    // If the response type includes either "token" or "id_token", the default
    // response mode is "fragment" and the response mode "query" must not be
    // used
    if response_type.has_token() || response_type.has_id_token() {
        match suggested_response_mode {
            None => Ok(M::Fragment),
            Some(M::Query) => Err(RouteError::InvalidResponseMode),
            Some(mode) => Ok(mode),
        }
    } else {
        // In other cases, all response modes are allowed, defaulting to "query"
        Ok(suggested_response_mode.unwrap_or(M::Query))
    }
}

#[tracing::instrument(
    name = "handlers.oauth2.authorization.get",
    fields(client.id = %params.auth.client_id),
    skip_all,
)]
pub(crate) async fn get(
    mut rng: BoxRng,
    clock: BoxClock,
    PreferredLanguage(locale): PreferredLanguage,
    State(templates): State<Templates>,
    State(url_builder): State<UrlBuilder>,
    activity_tracker: BoundActivityTracker,
    mut repo: BoxRepository,
    cookie_jar: CookieJar,
    // Extract the query parameters twice: once to get the raw query string,
    // and once to parse it into a structured `Params` object.
    Query(raw_parameters): Query<BTreeMap<String, String>>,
    Query(params): Query<Params>,
) -> Result<Response, RouteError> {
    // First, figure out what client it is
    let client = repo
        .oauth2_client()
        .find_by_client_id(&params.auth.client_id)
        .await?
        .ok_or(RouteError::ClientNotFound)?;

    // And resolve the redirect_uri and response_mode
    let redirect_uri = client
        .resolve_redirect_uri(&params.auth.redirect_uri)?
        .clone();
    if !is_allowed_redirect_uri_scheme(&redirect_uri) {
        return Err(RouteError::DisallowedRedirectUriScheme);
    }
    let response_type = params.auth.response_type;
    let response_mode = resolve_response_mode(&response_type, params.auth.response_mode)?;

    // Now we have a proper callback destination to go to on error
    let callback_destination = CallbackDestination::try_new(
        &response_mode,
        redirect_uri.clone(),
        params.auth.state.clone(),
    )?;

    // Get the session info from the cookie
    let (session_info, cookie_jar) = cookie_jar.session_info();

    // One day, we will have try blocks
    let res: Result<Response, RouteError> = ({
        let templates = templates.clone();
        let callback_destination = callback_destination.clone();
        async move {
            let maybe_session = session_info.load_active_session(&mut repo).await?;
            let prompt = params.auth.prompt.as_deref().unwrap_or_default();

            // Check if the request/request_uri/registration params are used. If so, reply
            // with the right error since we don't support them.
            if params.auth.request.is_some() {
                return Ok(callback_destination.go(
                    &templates,
                    &locale,
                    ClientError::from(ClientErrorCode::RequestNotSupported),
                )?);
            }

            if params.auth.request_uri.is_some() {
                return Ok(callback_destination.go(
                    &templates,
                    &locale,
                    ClientError::from(ClientErrorCode::RequestUriNotSupported),
                )?);
            }

            // Check if the client asked for a `token` response type, and bail out if it's
            // the case, since we don't support them
            if response_type.has_token() {
                return Ok(callback_destination.go(
                    &templates,
                    &locale,
                    ClientError::from(ClientErrorCode::UnsupportedResponseType),
                )?);
            }

            // If the client asked for a `id_token` response type, we must check if it can
            // use the `implicit` grant type
            if response_type.has_id_token() && !client.grant_types.contains(&GrantType::Implicit) {
                return Ok(callback_destination.go(
                    &templates,
                    &locale,
                    ClientError::from(ClientErrorCode::UnauthorizedClient),
                )?);
            }

            if params.auth.registration.is_some() {
                return Ok(callback_destination.go(
                    &templates,
                    &locale,
                    ClientError::from(ClientErrorCode::RegistrationNotSupported),
                )?);
            }

            // Fail early if prompt=none; we never let it go through
            if prompt.contains(&Prompt::None) {
                return Ok(callback_destination.go(
                    &templates,
                    &locale,
                    ClientError::from(ClientErrorCode::LoginRequired),
                )?);
            }

            let code: Option<AuthorizationCode> = if response_type.has_code() {
                // Check if it is allowed to use this grant type
                if !client.grant_types.contains(&GrantType::AuthorizationCode) {
                    return Ok(callback_destination.go(
                        &templates,
                        &locale,
                        ClientError::from(ClientErrorCode::UnauthorizedClient),
                    )?);
                }

                // 32 random alphanumeric characters, about 190bit of entropy
                let code: String = (&mut rng)
                    .sample_iter(&Alphanumeric)
                    .take(32)
                    .map(char::from)
                    .collect();

                let pkce = params.pkce.map(|p| Pkce {
                    challenge: p.code_challenge,
                    challenge_method: p.code_challenge_method,
                });

                Some(AuthorizationCode { code, pkce })
            } else {
                // If the request had PKCE params but no code asked, it should get back with an
                // error
                if params.pkce.is_some() {
                    return Ok(callback_destination.go(
                        &templates,
                        &locale,
                        ClientError::from(ClientErrorCode::InvalidRequest),
                    )?);
                }

                None
            };

            let grant = repo
                .oauth2_authorization_grant()
                .add(
                    &mut rng,
                    &clock,
                    &client,
                    redirect_uri.clone(),
                    params.auth.scope,
                    code,
                    params.auth.state.clone(),
                    params.auth.nonce,
                    response_mode,
                    response_type.has_id_token(),
                    params.auth.login_hint,
                    Some(locale.to_string()),
                    raw_parameters,
                )
                .await?;
            let continue_grant = PostAuthAction::continue_grant(grant.id);

            let res = match maybe_session {
                None if prompt.contains(&Prompt::Create) => {
                    // Client asked for a registration, show the registration prompt
                    repo.save().await?;

                    // TODO: forward `login_method` once the registration page honours it
                    url_builder
                        .redirect(&mas_router::Register::and_then(continue_grant))
                        .into_response()
                }

                None => {
                    // Other cases where we don't have a session, ask for a login
                    repo.save().await?;

                    let mut url = mas_router::Login::and_then(continue_grant);

                    url = if let Some(login_hint) = grant.login_hint {
                        url.with_login_hint(login_hint)
                    } else {
                        url
                    };

                    if let Some(login_method) = params.login_method {
                        url = url.with_login_method(login_method);
                    }

                    url_builder.redirect(&url).into_response()
                }

                Some(user_session) => {
                    // TODO: better support for prompt=create when we have a session
                    repo.save().await?;

                    activity_tracker
                        .record_browser_session(&clock, &user_session)
                        .await;
                    url_builder
                        .redirect(&mas_router::Consent(grant.id))
                        .into_response()
                }
            };

            Ok(res)
        }
    })
    .await;

    let response = match res {
        Ok(r) => r,
        Err(err) => {
            tracing::error!(message = &err as &dyn std::error::Error);
            callback_destination.go(
                &templates,
                &locale,
                ClientError::from(ClientErrorCode::ServerError),
            )?
        }
    };

    Ok((cookie_jar, response).into_response())
}

#[cfg(test)]
mod test {
    use hyper::{Request, StatusCode, header::LOCATION};
    use mas_axum_utils::SessionInfoExt as _;
    use mas_data_model::{AuthorizationGrant, SiteConfig};
    use mas_router::{LoginMethodHint, Route, SimpleRoute};
    use mas_storage::{
        RepositoryAccess,
        oauth2::OAuth2AuthorizationGrantRepository,
        user::{BrowserSessionRepository, UserRepository},
    };
    use oauth2_types::{registration::ClientRegistrationResponse, requests::GrantType};
    use sqlx::PgPool;
    use ulid::Ulid;

    use crate::test_utils::{
        CookieHelper, RequestBuilderExt, ResponseExt, TestState, setup, test_site_config,
    };

    const PROVIDER_ID: &str = "01HFRQFT5QFMJFGF01P7JAV2ME";

    #[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
    async fn test_consent_reauthentication(pool: PgPool) {
        use mas_axum_utils::{SessionInfoExt, csrf::CsrfExt};

        use crate::test_utils::{CookieHelper, test_site_config};

        let provider = Ulid::from_string(PROVIDER_ID).unwrap();
        let mut config = test_site_config();
        config.reauthentication_provider = Some(provider);
        let state = TestState::from_pool_with_site_config(pool, config)
            .await
            .unwrap();
        let client_id = client(&state).await;
        let mut rng = state.rng();
        let mut repo = state.repository().await.unwrap();
        let user = repo
            .user()
            .add(&mut rng, &state.clock, "alice".to_owned())
            .await
            .unwrap();
        let session = repo
            .browser_session()
            .add(&mut rng, &state.clock, &user, None)
            .await
            .unwrap();
        repo.save().await.unwrap();
        let cookies = CookieHelper::new();
        let (csrf, jar) = state
            .cookie_jar()
            .set_session(&session)
            .csrf_token(&state.clock, &mut rng);
        cookies.import(jar);
        let response = state
            .request(cookies.with_cookies(Request::get(authorize_url(&client_id, "")).empty()))
            .await;
        response.assert_status(StatusCode::SEE_OTHER);
        let consent = location(&response);
        let redirect = state
            .request(cookies.with_cookies(Request::get(consent).empty()))
            .await;
        redirect.assert_status(StatusCode::SEE_OTHER);
        let grant = grant_from_redirect(&state, location(&redirect)).await;
        let expected = mas_router::UpstreamOAuth2Authorize::new(provider)
            .and_then(mas_router::PostAuthAction::continue_grant(grant.id));
        assert_eq!(location(&redirect), expected.path_and_query());
        let submit = Request::post(consent).form(serde_json::json!({"csrf":csrf.form_value()}));
        state
            .request(cookies.with_cookies(submit))
            .await
            .assert_status(StatusCode::FORBIDDEN);
    }

    /// Register a client which can do the authorization code flow, and return
    /// its client id.
    async fn client(state: &TestState) -> String {
        let request =
            Request::post(mas_router::OAuth2RegistrationEndpoint::PATH).json(serde_json::json!({
                "client_uri": "https://example.com/",
                "logo_uri": "https://example.com/logo.png",
                "redirect_uris": ["https://example.com/callback"],
                "token_endpoint_auth_method": "none",
                "response_types": ["code"],
                "grant_types": ["authorization_code"],
            }));

        let response = state.request(request).await;
        response.assert_status(StatusCode::CREATED);
        let registration: ClientRegistrationResponse = response.json();
        registration.client_id
    }

    fn authorize_url(client_id: &str, extra: &str) -> String {
        format!(
            "/authorize?response_type=code&client_id={client_id}\
             &redirect_uri=https%3A%2F%2Fexample.com%2Fcallback&scope=openid&state=state{extra}"
        )
    }

    fn location(response: &hyper::Response<String>) -> &str {
        response
            .headers()
            .get(LOCATION)
            .expect("missing Location header")
            .to_str()
            .unwrap()
    }

    /// Load the grant the `/login` or `/register` redirect continues.
    async fn grant_from_redirect(state: &TestState, location: &str) -> AuthorizationGrant {
        let id: Ulid = location
            .split("id=")
            .nth(1)
            .expect("no grant id in the redirect")
            .split('&')
            .next()
            .unwrap()
            .parse()
            .unwrap();

        let mut repo = state.repository().await.unwrap();
        repo.oauth2_authorization_grant()
            .lookup(id)
            .await
            .unwrap()
            .unwrap()
    }

    #[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
    async fn test_login_method_hint_forwarded_to_login(pool: PgPool) {
        setup();
        let state = TestState::from_pool(pool).await.unwrap();
        let client_id = client(&state).await;

        let request = Request::get(authorize_url(
            &client_id,
            &format!("&io.element.login_method=upstream-oauth2:{PROVIDER_ID}"),
        ))
        .empty();
        let response = state.request(request).await;
        response.assert_status(StatusCode::SEE_OTHER);

        let location = location(&response).to_owned();
        assert!(location.starts_with("/login?"), "location: {location}");
        let grant = grant_from_redirect(&state, &location).await;
        assert_eq!(
            location,
            mas_router::Login::and_continue_grant(grant.id)
                .with_login_method(LoginMethodHint::UpstreamOAuth2(
                    Ulid::from_string(PROVIDER_ID).unwrap()
                ))
                .path_and_query()
        );
    }

    /// The logo `client` advertises, as the templates escape it in a page.
    const LOGO_IN_PAGE: &str = "https:&#x2f;&#x2f;example.com&#x2f;logo.png";

    /// Render the consent page of the client registered by `client`.
    async fn consent_page(state: &TestState) -> hyper::Response<String> {
        let client_id = client(state).await;

        let mut rng = state.rng();
        let mut repo = state.repository().await.unwrap();
        let user = repo
            .user()
            .add(&mut rng, &state.clock, "alice".to_owned())
            .await
            .unwrap();
        let browser_session = repo
            .browser_session()
            .add(&mut rng, &state.clock, &user, None)
            .await
            .unwrap();
        repo.save().await.unwrap();

        let cookies = CookieHelper::new();
        cookies.import(state.cookie_jar().set_session(&browser_session));

        let request = cookies.with_cookies(Request::get(authorize_url(&client_id, "")).empty());
        let response = state.request(request).await;
        response.assert_status(StatusCode::SEE_OTHER);
        let location = location(&response).to_owned();

        let request = cookies.with_cookies(Request::get(location).empty());
        let response = state.request(request).await;
        response.assert_status(StatusCode::OK);
        response
    }

    #[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
    async fn test_consent_client_logo(pool: PgPool) {
        setup();
        let state = TestState::from_pool(pool).await.unwrap();

        let response = consent_page(&state).await;
        assert!(
            response.body().contains(LOGO_IN_PAGE),
            "{}",
            response.body()
        );
    }

    #[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
    async fn test_consent_without_client_logos(pool: PgPool) {
        setup();
        let state = TestState::from_pool_with_site_config(
            pool,
            SiteConfig {
                show_client_logos: false,
                ..test_site_config()
            },
        )
        .await
        .unwrap();

        let response = consent_page(&state).await;
        assert!(!response.body().contains("logo.png"), "{}", response.body());
    }

    #[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
    async fn test_reject_existing_client_with_disallowed_redirect_uri_scheme(pool: PgPool) {
        setup();
        let state = TestState::from_pool(pool).await.unwrap();

        let redirect_uri = "javascript:/callback";

        let mut repo = state.repository().await.unwrap();
        let (client, _) = repo
            .oauth2_client()
            .add_or_reuse(
                &mut state.rng(),
                &state.clock,
                vec![redirect_uri.parse().unwrap()],
                None,
                None,
                None,
                vec![GrantType::AuthorizationCode],
                None,
                None,
                Some("https://javascript/".parse().unwrap()),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap();
        repo.save().await.unwrap();

        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("response_type", "code")
            .append_pair("client_id", &client.client_id)
            .append_pair("redirect_uri", redirect_uri)
            .append_pair("scope", "openid")
            .append_pair("state", "some-state")
            .append_pair("response_mode", "form_post")
            .append_pair("prompt", "none")
            .finish();

        let response = state
            .request(Request::get(format!("https://example.com/authorize?{query}")).empty())
            .await;

        response.assert_status(StatusCode::BAD_REQUEST);
        assert!(!response.body().contains("javascript:"));
    }
}
