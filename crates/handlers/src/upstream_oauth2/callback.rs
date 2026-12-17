// Copyright 2025, 2026 Element Creations Ltd.
// Copyright 2024, 2025 New Vector Ltd.
// Copyright 2022-2024 The Matrix.org Foundation C.I.C.
//
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial
// Please see LICENSE files in the repository root for full details.

use std::sync::LazyLock;

use axum::{
    Form,
    extract::{Path, State},
    http::Method,
    response::{Html, IntoResponse, Response},
};
use hyper::StatusCode;
use mas_axum_utils::{GenericError, InternalError, cookies::CookieJar};
use mas_data_model::{
    BoxClock, BoxRng, Clock, UpstreamOAuthProvider, UpstreamOAuthProviderResponseMode,
};
use mas_jose::claims::TokenHash;
use mas_keystore::{Encrypter, Keystore};
use mas_oidc_client::requests::jose::JwtVerificationData;
use mas_router::UrlBuilder;
use mas_storage::{
    BoxRepository,
    upstream_oauth2::{
        UpstreamOAuthLinkRepository, UpstreamOAuthProviderRepository,
        UpstreamOAuthSessionRepository,
    },
};
use mas_templates::{FormPostContext, Templates};
use oauth2_types::{errors::ClientErrorCode, requests::AccessTokenRequest};
use opentelemetry::{Key, KeyValue, metrics::Counter};
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;
use ulid::Ulid;

use super::{
    UpstreamSessionsCookie,
    cache::LazyProviderInfos,
    client_credentials_for_provider,
    template::{AttributeMappingContext, environment},
};
use crate::{
    METER, PreferredLanguage, impl_from_error_for_route, upstream_oauth2::cache::MetadataCache,
};

static CALLBACK_COUNTER: LazyLock<Counter<u64>> = LazyLock::new(|| {
    METER
        .u64_counter("mas.upstream_oauth2.callback")
        .with_description("Number of requests to the upstream OAuth2 callback endpoint")
        .build()
});
const PROVIDER: Key = Key::from_static_str("provider");
const RESULT: Key = Key::from_static_str("result");

#[derive(Serialize, Deserialize)]
pub struct Params {
    #[serde(skip_serializing_if = "Option::is_none")]
    state: Option<String>,

    /// An extra parameter to track whether the POST request was re-made by us
    /// to the same URL to escape Same-Site cookies restrictions
    #[serde(default, with = "string_bool")]
    did_mas_repost_to_itself: bool,

    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<ClientErrorCode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_uri: Option<String>,

    #[serde(flatten)]
    extra_callback_parameters: Option<serde_json::Value>,
}

/// A serializer/deserializer which represents booleans as `"true"`/`"false"`
/// strings, parsed case-insensitively.
///
/// The template engine renders booleans as `True`/`False`, so if we just used
/// the default serializer for booleans, the `form_post.html` template would
/// render the `did_mas_repost_to_itself` in `Params` as
/// `<input type="hidden" name="did_mas_repost_to_itself" value="True" />`
/// which would then not get deserialized back as booleans correctly.
mod string_bool {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    #[expect(clippy::trivially_copy_pass_by_ref, reason = "serde's signature")]
    pub fn serialize<S: Serializer>(value: &bool, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(if *value { "true" } else { "false" })
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
        let value = String::deserialize(deserializer)?;
        if value.eq_ignore_ascii_case("true") {
            Ok(true)
        } else if value.eq_ignore_ascii_case("false") {
            Ok(false)
        } else {
            Err(D::Error::custom("expected `true` or `false`"))
        }
    }
}

impl Params {
    /// Returns true if none of the fields are set
    pub fn is_empty(&self) -> bool {
        self.state.is_none()
            && self.code.is_none()
            && self.error.is_none()
            && self.error_description.is_none()
            && self.error_uri.is_none()
    }
}

#[derive(Debug, Error)]
pub(crate) enum RouteError {
    #[error("Session not found")]
    SessionNotFound,

    #[error("Provider not found")]
    ProviderNotFound,

    #[error("Provider mismatch")]
    ProviderMismatch,

    #[error("Session already completed")]
    AlreadyCompleted,

    #[error("State parameter mismatch")]
    StateMismatch,

    #[error("Missing state parameter")]
    MissingState,

    #[error("Missing code parameter")]
    MissingCode,

    #[error("Could not extract subject from ID token")]
    ExtractSubject(#[source] minijinja::Error),

    #[error("Subject is empty")]
    EmptySubject,

    #[error("You are not authorised to log in with this provider")]
    AttributeRequirementsNotMet,

    #[error("Error from the provider: {error}")]
    ClientError {
        error: ClientErrorCode,
        error_description: Option<String>,
    },

    #[error("Missing session cookie")]
    MissingCookie,

    #[error("Missing query parameters")]
    MissingQueryParams,

    #[error("Missing form parameters")]
    MissingFormParams,

    #[error("Invalid response mode, expected '{expected}'")]
    InvalidResponseMode {
        expected: UpstreamOAuthProviderResponseMode,
    },

    #[error(transparent)]
    Internal(Box<dyn std::error::Error + Send + Sync + 'static>),
}

impl_from_error_for_route!(mas_templates::TemplateError);
impl_from_error_for_route!(mas_storage::RepositoryError);
impl_from_error_for_route!(mas_oidc_client::error::DiscoveryError);
impl_from_error_for_route!(mas_oidc_client::error::JwksError);
impl_from_error_for_route!(mas_oidc_client::error::TokenRequestError);
impl_from_error_for_route!(mas_oidc_client::error::IdTokenError);
impl_from_error_for_route!(mas_oidc_client::error::UserInfoError);
impl_from_error_for_route!(super::ProviderCredentialsError);
impl_from_error_for_route!(super::cookie::UpstreamSessionNotFound);

impl IntoResponse for RouteError {
    fn into_response(self) -> axum::response::Response {
        match self {
            Self::Internal(e) => InternalError::new(e).into_response(),
            Self::AttributeRequirementsNotMet => {
                GenericError::new(StatusCode::FORBIDDEN, self).into_response()
            }
            e @ (Self::ProviderNotFound | Self::SessionNotFound) => {
                GenericError::new(StatusCode::NOT_FOUND, e).into_response()
            }
            e => GenericError::new(StatusCode::BAD_REQUEST, e).into_response(),
        }
    }
}

#[tracing::instrument(
    name = "handlers.upstream_oauth2.callback.handler",
    fields(upstream_oauth_provider.id = %provider_id),
    skip_all,
)]
#[expect(clippy::too_many_arguments)]
pub(crate) async fn handler(
    mut rng: BoxRng,
    clock: BoxClock,
    State(metadata_cache): State<MetadataCache>,
    mut repo: BoxRepository,
    State(url_builder): State<UrlBuilder>,
    State(encrypter): State<Encrypter>,
    State(keystore): State<Keystore>,
    State(client): State<reqwest::Client>,
    State(templates): State<Templates>,
    method: Method,
    PreferredLanguage(locale): PreferredLanguage,
    cookie_jar: CookieJar,
    Path(provider_id): Path<Ulid>,
    Form(params): Form<Params>,
) -> Result<Response, RouteError> {
    let provider = repo
        .upstream_oauth_provider()
        .lookup(provider_id)
        .await?
        .filter(UpstreamOAuthProvider::enabled)
        .ok_or(RouteError::ProviderNotFound)?;

    let sessions_cookie = UpstreamSessionsCookie::load(&cookie_jar);

    if params.is_empty() {
        if let Method::GET = method {
            return Err(RouteError::MissingQueryParams);
        }

        return Err(RouteError::MissingFormParams);
    }

    // The `Form` extractor will use the body of the request for POST requests and
    // the query parameters for GET requests. We need to then look at the method do
    // make sure it matches the expected `response_mode`
    match (provider.response_mode, method) {
        (Some(UpstreamOAuthProviderResponseMode::FormPost) | None, Method::POST) => {
            // We set the cookies with a `Same-Site` policy set to `Lax`, so because this is
            // usually a cross-site form POST, we need to render a form with the
            // same values, which posts back to the same URL. However, there are
            // other valid reasons for the cookie to be missing, so to track whether we did
            // this POST ourselves, we set a flag.
            if sessions_cookie.is_empty() && !params.did_mas_repost_to_itself {
                let params = Params {
                    did_mas_repost_to_itself: true,
                    ..params
                };
                let context = FormPostContext::new_for_current_url(params).with_language(&locale);
                let html = templates.render_form_post(&context)?;
                return Ok(Html(html).into_response());
            }
        }
        (None, _) | (Some(UpstreamOAuthProviderResponseMode::Query), Method::GET) => {}
        (Some(expected), _) => return Err(RouteError::InvalidResponseMode { expected }),
    }

    if let Some(error) = params.error {
        CALLBACK_COUNTER.add(
            1,
            &[
                KeyValue::new(PROVIDER, provider_id.to_string()),
                KeyValue::new(RESULT, "error"),
            ],
        );

        return Err(RouteError::ClientError {
            error,
            error_description: params.error_description.clone(),
        });
    }

    let Some(state) = params.state else {
        return Err(RouteError::MissingState);
    };

    let (session_id, _post_auth_action) = sessions_cookie
        .find_session(provider_id, &state)
        .map_err(|_| RouteError::MissingCookie)?;

    let session = repo
        .upstream_oauth_session()
        .lookup(session_id)
        .await?
        .ok_or(RouteError::SessionNotFound)?;

    if provider.id != session.provider_id {
        // The provider in the session cookie should match the one from the URL
        return Err(RouteError::ProviderMismatch);
    }

    if state != session.state_str {
        // The state in the session cookie should match the one from the params
        return Err(RouteError::StateMismatch);
    }

    if !session.is_pending() {
        // The session was already completed
        return Err(RouteError::AlreadyCompleted);
    }

    // Let's extract the code from the params, and return if there was an error
    let Some(code) = params.code else {
        return Err(RouteError::MissingCode);
    };

    CALLBACK_COUNTER.add(
        1,
        &[
            KeyValue::new(PROVIDER, provider_id.to_string()),
            KeyValue::new(RESULT, "success"),
        ],
    );

    let mut lazy_metadata = LazyProviderInfos::new(&metadata_cache, &provider, &client);

    // Figure out the client credentials
    let client_credentials = client_credentials_for_provider(
        &provider,
        lazy_metadata.token_endpoint().await?,
        &keystore,
        &encrypter,
    )?;

    let redirect_uri = url_builder.upstream_oauth_callback(provider.id);

    let token_response = mas_oidc_client::requests::token::request_access_token(
        &client,
        client_credentials,
        lazy_metadata.token_endpoint().await?,
        AccessTokenRequest::AuthorizationCode(oauth2_types::requests::AuthorizationCodeGrant {
            code: code.clone(),
            redirect_uri: Some(redirect_uri),
            code_verifier: session.code_challenge_verifier.clone(),
        }),
        clock.now(),
        &mut rng,
    )
    .await?;

    let mut jwks = None;
    let mut id_token_claims = None;

    let mut context = AttributeMappingContext::new();
    if let Some(id_token) = token_response.id_token.as_ref() {
        jwks = Some(
            mas_oidc_client::requests::jose::fetch_jwks(&client, lazy_metadata.jwks_uri().await?)
                .await?,
        );

        let id_token_verification_data = JwtVerificationData {
            issuer: provider.issuer.as_deref(),
            jwks: jwks.as_ref().unwrap(),
            signing_algorithm: &provider.id_token_signed_response_alg,
            client_id: &provider.client_id,
        };

        // Decode and verify the ID token
        let id_token = mas_oidc_client::requests::jose::verify_id_token(
            id_token,
            id_token_verification_data,
            None,
            clock.now(),
        )?;

        let (_headers, mut claims) = id_token.into_parts();

        // Save a copy of the claims for later; the claims extract methods
        // remove them from the map, and we want to store the original claims.
        // We anyway need this to be a serde_json::Value
        id_token_claims = Some(
            serde_json::to_value(&claims)
                .expect("serializing a HashMap<String, Value> into a Value should never fail"),
        );

        // Access token hash must match.
        mas_jose::claims::AT_HASH
            .extract_optional_with_options(
                &mut claims,
                TokenHash::new(
                    id_token_verification_data.signing_algorithm,
                    &token_response.access_token,
                ),
            )
            .map_err(mas_oidc_client::error::IdTokenError::from)?;

        // Code hash must match.
        mas_jose::claims::C_HASH
            .extract_optional_with_options(
                &mut claims,
                TokenHash::new(id_token_verification_data.signing_algorithm, &code),
            )
            .map_err(mas_oidc_client::error::IdTokenError::from)?;

        // Nonce must match if present.
        if let Some(nonce) = session.nonce.as_deref() {
            mas_jose::claims::NONCE
                .extract_required_with_options(&mut claims, nonce)
                .map_err(mas_oidc_client::error::IdTokenError::from)?;
        }

        context = context.with_id_token_claims(claims);
    }

    if let Some(extra_callback_parameters) = params.extra_callback_parameters.clone() {
        context = context.with_extra_callback_parameters(extra_callback_parameters);
    }

    let userinfo = if provider.fetch_userinfo {
        Some(json!(match &provider.userinfo_signed_response_alg {
            Some(signing_algorithm) => {
                let jwks = match jwks {
                    Some(jwks) => jwks,
                    None => {
                        mas_oidc_client::requests::jose::fetch_jwks(
                            &client,
                            lazy_metadata.jwks_uri().await?,
                        )
                        .await?
                    }
                };

                mas_oidc_client::requests::userinfo::fetch_userinfo(
                    &client,
                    lazy_metadata.userinfo_endpoint().await?,
                    token_response.access_token.as_str(),
                    Some(JwtVerificationData {
                        issuer: provider.issuer.as_deref(),
                        jwks: &jwks,
                        signing_algorithm,
                        client_id: &provider.client_id,
                    }),
                )
                .await?
            }
            None => {
                mas_oidc_client::requests::userinfo::fetch_userinfo(
                    &client,
                    lazy_metadata.userinfo_endpoint().await?,
                    token_response.access_token.as_str(),
                    None,
                )
                .await?
            }
        }))
    } else {
        None
    };

    // Match Synapse's claim source selection: UserInfo when enabled, otherwise
    // verified ID-token claims. Do not use the merged template context or
    // untrusted callback parameters for access control.
    let requirement_claims = if provider.fetch_userinfo {
        userinfo.as_ref()
    } else {
        id_token_claims.as_ref()
    };
    if !provider
        .attribute_requirements
        .iter()
        .all(|requirement| requirement_claims.is_some_and(|claims| requirement.matches(claims)))
    {
        return Err(RouteError::AttributeRequirementsNotMet);
    }

    if let Some(userinfo) = userinfo.clone() {
        context = context.with_userinfo_claims(userinfo);
    }

    let context = context.build();

    let env = environment();

    let template = provider
        .claims_imports
        .subject
        .template
        .as_deref()
        .unwrap_or("{{ user.sub }}");
    let subject = env
        .render_str(template, context.clone())
        .map_err(RouteError::ExtractSubject)?;

    if subject.is_empty() {
        return Err(RouteError::EmptySubject);
    }

    // Look for an existing link
    let maybe_link = repo
        .upstream_oauth_link()
        .find_by_subject(&provider, &subject)
        .await?;

    let link = if let Some(link) = maybe_link {
        link
    } else {
        // Try to render the human account name if we have one,
        // but just log if it fails
        let human_account_name = provider
            .claims_imports
            .account_name
            .template
            .as_deref()
            .and_then(|template| match env.render_str(template, context) {
                Ok(name) => Some(name),
                Err(e) => {
                    tracing::warn!(
                        error = &e as &dyn std::error::Error,
                        "Failed to render account name"
                    );
                    None
                }
            });

        repo.upstream_oauth_link()
            .add(&mut rng, &clock, &provider, subject, human_account_name)
            .await?
    };

    let session = repo
        .upstream_oauth_session()
        .complete_with_link(
            &clock,
            session,
            &link,
            token_response.id_token,
            id_token_claims,
            params.extra_callback_parameters,
            userinfo,
        )
        .await?;

    let cookie_jar = sessions_cookie
        .add_link_to_session(session.id, link.id)?
        .save(cookie_jar, &clock);

    repo.save().await?;

    Ok((
        cookie_jar,
        url_builder.redirect(&mas_router::UpstreamOAuth2Link::new(link.id)),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use chrono::Duration;
    use hyper::{Request, StatusCode, header::LOCATION};
    use mas_data_model::{
        Clock, UlidExt, UpstreamOAuthProviderAttributeRequirement,
        UpstreamOAuthProviderClaimsImports, UpstreamOAuthProviderDiscoveryMode,
        UpstreamOAuthProviderOnBackchannelLogout, UpstreamOAuthProviderPkceMode,
        UpstreamOAuthProviderResponseMode, UpstreamOAuthProviderTokenAuthMethod,
    };
    use mas_iana::jose::JsonWebSignatureAlg;
    use mas_jose::{
        claims,
        constraints::Constrainable,
        jwt::{JsonWebSignatureHeader, Jwt},
    };
    use mas_router::Route;
    use mas_storage::{
        RepositoryAccess,
        upstream_oauth2::{UpstreamOAuthLinkRepository, UpstreamOAuthProviderParams},
        user::UserRepository,
    };
    use oauth2_types::scope::{OPENID, Scope};
    use serde_json::{Value, json};
    use sqlx::PgPool;
    use ulid::Ulid;
    use url::Url;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    use crate::test_utils::{CookieHelper, RequestBuilderExt, ResponseExt, TestState, setup};

    /// Extract the `name`/`value` pairs of the hidden inputs of a rendered
    /// form, like a browser would submit them
    fn hidden_inputs(body: &str) -> Vec<(String, String)> {
        body.split("<input type=\"hidden\" name=\"")
            .skip(1)
            .map(|rest| {
                let (name, rest) = rest.split_once('"').unwrap();
                let value = rest
                    .split_once("value=\"")
                    .unwrap()
                    .1
                    .split_once('"')
                    .unwrap()
                    .0;
                (name.to_owned(), value.to_owned())
            })
            .collect()
    }

    fn location(response: &hyper::Response<String>) -> Url {
        let location = response
            .headers()
            .get(LOCATION)
            .expect("missing Location header")
            .to_str()
            .unwrap();
        Url::options()
            .base_url(Some(&"https://example.com/".parse().unwrap()))
            .parse(location)
            .unwrap()
    }

    /// Sign in through an upstream provider using the `form_post` response
    /// mode. The provider's POST to the callback is cross-site, so the browser
    /// doesn't send the session cookie with it.
    #[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
    async fn test_form_post_sign_in(pool: PgPool) {
        check_attributes(
            pool,
            vec![],
            json!({}),
            None,
            false,
            UpstreamOAuthProviderResponseMode::FormPost,
            StatusCode::SEE_OTHER,
        )
        .await;
    }

    fn group_requirement() -> Vec<UpstreamOAuthProviderAttributeRequirement> {
        vec![UpstreamOAuthProviderAttributeRequirement {
            attribute: "groups".to_owned(),
            value: Some("admin".to_owned()),
            one_of: None,
        }]
    }

    #[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
    async fn test_attribute_requirements_reject_registration(pool: PgPool) {
        check_attributes(
            pool,
            group_requirement(),
            json!({"groups": "user"}),
            None,
            false,
            UpstreamOAuthProviderResponseMode::Query,
            StatusCode::FORBIDDEN,
        )
        .await;
    }

    #[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
    async fn test_attribute_requirements_reject_existing_user(pool: PgPool) {
        check_attributes(
            pool,
            group_requirement(),
            json!({"groups": "user"}),
            None,
            true,
            UpstreamOAuthProviderResponseMode::FormPost,
            StatusCode::FORBIDDEN,
        )
        .await;
    }

    #[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
    async fn test_attribute_requirements_accept_id_token(pool: PgPool) {
        check_attributes(
            pool,
            group_requirement(),
            json!({"groups": "admin"}),
            None,
            true,
            UpstreamOAuthProviderResponseMode::Query,
            StatusCode::SEE_OTHER,
        )
        .await;
    }

    #[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
    async fn test_attribute_requirements_accept_userinfo(pool: PgPool) {
        let requirements = vec![
            UpstreamOAuthProviderAttributeRequirement {
                attribute: "groups".to_owned(),
                value: None,
                one_of: Some(vec!["admin".to_owned(), "staff".to_owned()]),
            },
            UpstreamOAuthProviderAttributeRequirement {
                attribute: "picture".to_owned(),
                value: None,
                one_of: None,
            },
        ];
        check_attributes(
            pool,
            requirements,
            json!({"groups": "user"}),
            Some(json!({"sub": "upstream-subject", "groups": ["user", "staff"], "picture": null})),
            false,
            UpstreamOAuthProviderResponseMode::FormPost,
            StatusCode::SEE_OTHER,
        )
        .await;
    }

    #[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
    async fn test_attribute_requirements_do_not_fall_back_to_id_token(pool: PgPool) {
        check_attributes(
            pool,
            group_requirement(),
            json!({"groups": "admin"}),
            Some(json!({"sub": "upstream-subject"})),
            false,
            UpstreamOAuthProviderResponseMode::Query,
            StatusCode::FORBIDDEN,
        )
        .await;
    }

    #[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
    async fn test_attribute_requirements_ignore_callback_parameters(pool: PgPool) {
        check_attributes(
            pool,
            group_requirement(),
            json!({}),
            None,
            false,
            UpstreamOAuthProviderResponseMode::Query,
            StatusCode::FORBIDDEN,
        )
        .await;
    }

    #[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
    async fn test_attribute_requirements_must_all_match(pool: PgPool) {
        let mut requirements = group_requirement();
        requirements.push(UpstreamOAuthProviderAttributeRequirement {
            attribute: "department".to_owned(),
            value: Some("engineering".to_owned()),
            one_of: None,
        });
        check_attributes(
            pool,
            requirements,
            json!({"groups": "admin", "department": "sales"}),
            None,
            false,
            UpstreamOAuthProviderResponseMode::Query,
            StatusCode::FORBIDDEN,
        )
        .await;
    }

    async fn check_attributes(
        pool: PgPool,
        requirements: Vec<UpstreamOAuthProviderAttributeRequirement>,
        extra_claims: Value,
        userinfo: Option<Value>,
        existing_user: bool,
        response_mode: UpstreamOAuthProviderResponseMode,
        expected_status: StatusCode,
    ) {
        setup();
        let state = TestState::from_pool(pool.clone()).await.unwrap();
        let upstream = MockServer::start().await;
        let issuer = format!("{}/", upstream.uri());

        let mut rng = state.rng();
        let mut repo = state.repository().await.unwrap();
        let provider = repo
            .upstream_oauth_provider()
            .upsert(
                &state.clock,
                Ulid::from_datetime_with_rng(state.clock.now(), &mut rng),
                UpstreamOAuthProviderParams {
                    issuer: Some(issuer.clone()),
                    human_name: Some("Upstream Ltd.".to_owned()),
                    brand_name: None,
                    scope: Scope::from_iter([OPENID]),
                    token_endpoint_auth_method: UpstreamOAuthProviderTokenAuthMethod::None,
                    token_endpoint_signing_alg: None,
                    id_token_signed_response_alg: JsonWebSignatureAlg::Rs256,
                    client_id: "client".to_owned(),
                    encrypted_client_secret: None,
                    claims_imports: UpstreamOAuthProviderClaimsImports::default(),
                    authorization_endpoint_override: Some(
                        format!("{issuer}authorize").parse().unwrap(),
                    ),
                    token_endpoint_override: Some(format!("{issuer}token").parse().unwrap()),
                    userinfo_endpoint_override: Some(format!("{issuer}userinfo").parse().unwrap()),
                    attribute_requirements: requirements,
                    fetch_userinfo: userinfo.is_some(),
                    userinfo_signed_response_alg: None,
                    jwks_uri_override: Some(format!("{issuer}jwks").parse().unwrap()),
                    discovery_mode: UpstreamOAuthProviderDiscoveryMode::Disabled,
                    pkce_mode: UpstreamOAuthProviderPkceMode::Disabled,
                    response_mode: Some(response_mode),
                    additional_authorization_parameters: Vec::new(),
                    forward_login_hint: false,
                    ui_order: 0,
                    on_backchannel_logout: UpstreamOAuthProviderOnBackchannelLogout::DoNothing,
                    registration_token_required: false,
                },
            )
            .await
            .unwrap();
        if existing_user {
            let user = repo
                .user()
                .add(&mut rng, &state.clock, "alice".to_owned())
                .await
                .unwrap();
            let link = repo
                .upstream_oauth_link()
                .add(
                    &mut rng,
                    &state.clock,
                    &provider,
                    "upstream-subject".to_owned(),
                    None,
                )
                .await
                .unwrap();
            repo.upstream_oauth_link()
                .associate_to_user(&link, &user)
                .await
                .unwrap();
        }
        repo.save().await.unwrap();

        let cookies = CookieHelper::new();

        // Start the authorization flow, which redirects to the provider
        let authorize = mas_router::UpstreamOAuth2Authorize::new(provider.id)
            .path_and_query()
            .into_owned();
        let request = cookies.with_cookies(Request::get(authorize.as_str()).empty());
        let response = state.request(request).await;
        cookies.save_cookies(&response);
        response.assert_status(StatusCode::TEMPORARY_REDIRECT);
        let query: HashMap<String, String> =
            location(&response).query_pairs().into_owned().collect();
        let upstream_state = query["state"].clone();
        let nonce = query["nonce"].clone();

        // The provider issues an ID token for that flow
        let alg = JsonWebSignatureAlg::Rs256;
        let key = state.key_store.signing_key_for_algorithm(&alg).unwrap();
        let signer = key.params().signing_key_for_alg(&alg).unwrap();
        let header = JsonWebSignatureHeader::new(alg).with_kid(key.kid().unwrap());
        let now = state.clock.now();
        let mut id_token_claims: HashMap<String, Value> =
            serde_json::from_value(extra_claims).unwrap();
        claims::ISS
            .insert(&mut id_token_claims, issuer.clone())
            .unwrap();
        claims::SUB
            .insert(&mut id_token_claims, "upstream-subject")
            .unwrap();
        claims::AUD
            .insert(&mut id_token_claims, "client".to_owned())
            .unwrap();
        claims::IAT.insert(&mut id_token_claims, now).unwrap();
        claims::EXP
            .insert(&mut id_token_claims, now + Duration::hours(1))
            .unwrap();
        claims::NONCE.insert(&mut id_token_claims, nonce).unwrap();
        let id_token = Jwt::sign_with_rng(&mut rng, header, id_token_claims, &signer).unwrap();

        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "upstream-access-token",
                "token_type": "Bearer",
                "expires_in": 3600,
                "id_token": id_token.as_str(),
            })))
            .expect(1)
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path("/jwks"))
            .respond_with(ResponseTemplate::new(200).set_body_json(state.key_store.public_jwks()))
            .mount(&upstream)
            .await;

        if let Some(userinfo) = userinfo {
            Mock::given(method("GET"))
                .and(path("/userinfo"))
                .respond_with(ResponseTemplate::new(200).set_body_json(userinfo))
                .expect(1)
                .mount(&upstream)
                .await;
        }
        let callback = mas_router::UpstreamOAuth2Callback::new(provider.id)
            .path_and_query()
            .into_owned();
        let params = json!({
            "state": upstream_state,
            "code": "upstream-code",
            // Untrusted callback parameters must never satisfy requirements.
            "groups": "admin",
        });
        let request = if response_mode == UpstreamOAuthProviderResponseMode::FormPost {
            let response = state
                .request(Request::post(callback.as_str()).form(&params))
                .await;
            response.assert_status(StatusCode::OK);
            cookies
                .with_cookies(Request::post(callback.as_str()).form(hidden_inputs(response.body())))
        } else {
            let query = serde_urlencoded::to_string(&params).unwrap();
            cookies.with_cookies(Request::get(format!("{callback}?{query}")).empty())
        };
        let response = state.request(request).await;
        cookies.save_cookies(&response);
        response.assert_status(expected_status);
        if expected_status == StatusCode::SEE_OTHER {
            assert!(location(&response).path().starts_with("/upstream/link/"));
        } else {
            assert!(
                response
                    .body()
                    .contains("You are not authorised to log in with this provider")
            );
            let mut repo = state.repository().await.unwrap();
            let link = repo
                .upstream_oauth_link()
                .find_by_subject(&provider, "upstream-subject")
                .await
                .unwrap();
            assert_eq!(link.is_some(), existing_user);
            let completed: bool = sqlx::query_scalar(
                "SELECT completed_at IS NOT NULL FROM upstream_oauth_authorization_sessions WHERE state = $1",
            ).bind(&upstream_state).fetch_one(&pool).await.unwrap();
            assert!(!completed);
        }
    }
}
