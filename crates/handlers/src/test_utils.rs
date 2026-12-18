// Copyright 2025, 2026 Element Creations Ltd.
// Copyright 2024, 2025 New Vector Ltd.
// Copyright 2023, 2024 The Matrix.org Foundation C.I.C.
//
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial
// Please see LICENSE files in the repository root for full details.

use std::{
    convert::Infallible,
    future::ready,
    net::IpAddr,
    sync::{Arc, Mutex, RwLock},
    task::{Context, Poll},
};

use axum::{
    body::{Bytes, HttpBody},
    extract::{FromRef, FromRequestParts},
    response::{IntoResponse, IntoResponseParts},
};
use chrono::Duration;
use cookie_store::{CookieStore, RawCookie};
use futures_util::future::BoxFuture;
use headers::{Authorization, ContentType, HeaderMapExt, HeaderName, HeaderValue};
use hyper::{
    Request, Response, StatusCode,
    header::{CONTENT_TYPE, COOKIE, SET_COOKIE},
};
use mas_axum_utils::{
    ErrorWrapper,
    cookies::{CookieJar, CookieManager},
};
use mas_config::RateLimitingConfig;
use mas_context::LogContext;
use mas_data_model::{
    AppVersion, BoxClock, BoxRng, SiteConfig, UpstreamOAuthProvider,
    UpstreamOAuthProviderClaimsImports, UpstreamOAuthProviderDiscoveryMode,
    UpstreamOAuthProviderOnBackchannelLogout, UpstreamOAuthProviderPkceMode,
    UpstreamOAuthProviderTokenAuthMethod, clock::MockClock,
};
use mas_email::{MailTransport, Mailer};
use mas_i18n::Translator;
use mas_iana::jose::JsonWebSignatureAlg;
use mas_keystore::{Encrypter, JsonWebKey, JsonWebKeySet, Keystore, PrivateKey};
use mas_matrix::{HomeserverConnection, MockHomeserverConnection};
use mas_policy::{InstantiateError, Policy, PolicyFactory};
use mas_router::{SimpleRoute, UrlBuilder};
use mas_storage::{
    BoxRepository, BoxRepositoryFactory, RepositoryError, RepositoryFactory,
    upstream_oauth2::{UpstreamOAuthProviderParams, UpstreamOAuthProviderRepository},
};
use mas_storage_pg::PgRepositoryFactory;
use mas_tasks::QueueWorker;
use mas_templates::{SiteConfigExt, Templates};
use oauth2_types::{
    registration::ClientRegistrationResponse, requests::AccessTokenResponse, scope::OPENID,
};
use rand::SeedableRng;
use rand_chacha::ChaChaRng;
use serde::{Serialize, de::DeserializeOwned};
use sqlx::PgPool;
use tokio_util::{
    sync::{CancellationToken, DropGuard},
    task::TaskTracker,
};
use tower::{Layer, Service, ServiceExt};
use url::Url;

use crate::{
    ActivityTracker, ClientIp, Limiter, graphql,
    passwords::{Hasher, PasswordManager},
    upstream_oauth2::cache::MetadataCache,
};

/// Setup rustcrypto and tracing for tests.
#[expect(unused_must_use)]
pub(crate) fn setup() {
    rustls::crypto::aws_lc_rs::default_provider().install_default();

    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_test_writer()
        .try_init();
}

pub(crate) async fn policy_factory(
    base_data: mas_policy::BaseData,
    data: serde_json::Value,
) -> Result<Arc<PolicyFactory>, anyhow::Error> {
    let workspace_root = camino::Utf8Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..");

    let file = tokio::fs::File::open(workspace_root.join("policies").join("policy.wasm")).await?;

    let entrypoints = mas_policy::Entrypoints {
        register: "register/violation".to_owned(),
        client_registration: "client_registration/violation".to_owned(),
        authorization_grant: "authorization_grant/violation".to_owned(),
        compat_login: "compat_login/violation".to_owned(),
        email: "email/violation".to_owned(),
        skip_consent: "authorization_grant/skip_consent".to_owned(),
    };

    let data = mas_policy::Data::new(base_data).with_rest(data);

    let policy_factory = PolicyFactory::load(file, data, entrypoints).await?;
    let policy_factory = Arc::new(policy_factory);
    Ok(policy_factory)
}

#[derive(Clone)]
pub(crate) struct TestState {
    pub repository_factory: PgRepositoryFactory,
    pub templates: Templates,
    pub key_store: Keystore,
    pub cookie_manager: CookieManager,
    pub metadata_cache: MetadataCache,
    pub encrypter: Encrypter,
    pub url_builder: UrlBuilder,
    pub homeserver_connection: Arc<MockHomeserverConnection>,
    pub policy_factory: Arc<PolicyFactory>,
    pub graphql_schema: graphql::Schema,
    pub password_manager: PasswordManager,
    pub site_config: SiteConfig,
    pub activity_tracker: ActivityTracker,
    pub limiter: Limiter,
    pub clock: Arc<MockClock>,
    pub rng: Arc<Mutex<ChaChaRng>>,
    pub http_client: reqwest::Client,
    pub task_tracker: TaskTracker,
    queue_worker: Arc<tokio::sync::Mutex<QueueWorker>>,

    #[expect(dead_code)] // It is used, as it will cancel the CancellationToken when dropped
    cancellation_drop_guard: Arc<DropGuard>,
}

fn workspace_root() -> camino::Utf8PathBuf {
    camino::Utf8Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .canonicalize_utf8()
        .unwrap()
}

pub fn test_site_config() -> SiteConfig {
    SiteConfig {
        access_token_ttl: Duration::try_minutes(5).unwrap(),
        compat_token_ttl: Duration::try_minutes(5).unwrap(),
        server_name: "example.com".to_owned(),
        service_name: "example.com".to_owned(),
        policy_uri: Some("https://example.com/policy".parse().unwrap()),
        tos_uri: Some("https://example.com/tos".parse().unwrap()),
        imprint: None,
        password_login_enabled: true,
        password_registration_enabled: true,
        password_registration_token_required: false,
        registration_token_required: false,
        email_change_allowed: true,
        displayname_change_allowed: true,
        password_change_allowed: true,
        password_registration_email_required: true,
        account_recovery_allowed: true,
        account_deactivation_allowed: true,
        captcha: None,
        minimum_password_complexity: 1,
        session_expiration: None,
        login_with_email_allowed: true,
        plan_management_iframe_uri: None,
        session_limit: None,
        device_code_grant_enabled: true,
        device_code_user_code_auto_fill_enabled: true,
        show_client_logos: true,
    }
}

/// Add an enabled upstream provider on the given issuer host, with discovery
/// disabled and the authorization endpoint overridden, so that redirects to it
/// make no network call.
pub(crate) async fn add_upstream_oauth_provider(
    state: &TestState,
    issuer: &str,
    human_name: &str,
    ui_order: i32,
) -> UpstreamOAuthProvider {
    let mut rng = state.rng();
    let mut repo = state.repository().await.unwrap();
    let provider = repo
        .upstream_oauth_provider()
        .add(
            &mut rng,
            &state.clock,
            UpstreamOAuthProviderParams {
                issuer: Some(format!("https://{issuer}/")),
                human_name: Some(human_name.to_owned()),
                brand_name: None,
                scope: [OPENID].into_iter().collect(),
                token_endpoint_auth_method: UpstreamOAuthProviderTokenAuthMethod::None,
                token_endpoint_signing_alg: None,
                id_token_signed_response_alg: JsonWebSignatureAlg::Rs256,
                fetch_userinfo: false,
                userinfo_signed_response_alg: None,
                client_id: "client".to_owned(),
                encrypted_client_secret: None,
                claims_imports: UpstreamOAuthProviderClaimsImports::default(),
                authorization_endpoint_override: Some(
                    format!("https://{issuer}/authorize").parse().unwrap(),
                ),
                token_endpoint_override: None,
                userinfo_endpoint_override: None,
                jwks_uri_override: None,
                discovery_mode: UpstreamOAuthProviderDiscoveryMode::Disabled,
                pkce_mode: UpstreamOAuthProviderPkceMode::Disabled,
                response_mode: None,
                additional_authorization_parameters: Vec::new(),
                forward_login_hint: false,
                ui_order,
                on_backchannel_logout: UpstreamOAuthProviderOnBackchannelLogout::DoNothing,
                registration_token_required: false,
            },
        )
        .await
        .unwrap();
    repo.save().await.unwrap();
    provider
}

impl TestState {
    /// Create a new test state from the given database pool
    pub async fn from_pool(pool: PgPool) -> Result<Self, anyhow::Error> {
        Self::from_pool_with_site_config(pool, test_site_config()).await
    }

    /// Create a new test state from the given database pool and site config
    pub async fn from_pool_with_site_config(
        pool: PgPool,
        site_config: SiteConfig,
    ) -> Result<Self, anyhow::Error> {
        Self::from_pool_with_site_config_and_policy_data(pool, site_config, serde_json::json!({}))
            .await
    }

    /// Create a new test state from the given database pool, site config and
    /// policy data
    pub async fn from_pool_with_site_config_and_policy_data(
        pool: PgPool,
        site_config: SiteConfig,
        policy_data: serde_json::Value,
    ) -> Result<Self, anyhow::Error> {
        // Make sure the rustls crypto provider and tracing are set up, as
        // building the HTTP client below requires a process-level provider to
        // be installed.
        setup();

        let workspace_root = workspace_root();

        let task_tracker = TaskTracker::new();
        let shutdown_token = CancellationToken::new();

        let url_builder = UrlBuilder::new("https://example.com/".parse()?, None, None);

        let templates = Templates::load(
            workspace_root.join("templates"),
            url_builder.clone(),
            Some(workspace_root.join("frontend/dist/manifest.json")),
            workspace_root.join("translations"),
            site_config.templates_branding(),
            site_config.templates_features(),
            // Strict mode in testing
            true,
        )
        .await?;

        let http_client = mas_http::reqwest_client();

        // TODO: add more test keys to the store
        let rsa =
            PrivateKey::load_pem(include_str!("../../keystore/tests/keys/rsa.pkcs1.pem")).unwrap();
        let rsa = JsonWebKey::new(rsa).with_kid("test-rsa");

        let jwks = JsonWebKeySet::new(vec![rsa]);
        let key_store = Keystore::new(jwks);

        let encrypter = Encrypter::new(&[0x42; 32]);
        let cookie_manager = CookieManager::derive_from(url_builder.http_base(), &[0x42; 32]);

        let metadata_cache = MetadataCache::new();

        let password_manager = if site_config.password_login_enabled {
            PasswordManager::new(
                site_config.minimum_password_complexity,
                [(1, Hasher::argon2id(None, false))],
            )?
        } else {
            PasswordManager::disabled()
        };

        let policy_factory = policy_factory(
            mas_policy::BaseData {
                server_name: site_config.server_name.clone(),
                session_limit: site_config.session_limit.clone(),
            },
            policy_data,
        )
        .await?;

        let homeserver_connection =
            Arc::new(MockHomeserverConnection::new(&site_config.server_name));

        let clock = Arc::new(MockClock::default());
        let rng = Arc::new(Mutex::new(ChaChaRng::seed_from_u64(42)));

        let limiter = Limiter::new(&RateLimitingConfig::default()).unwrap();

        let graphql_state = TestGraphQLState {
            repository_factory: PgRepositoryFactory::new(pool.clone()).boxed(),
            policy_factory: Arc::clone(&policy_factory),
            homeserver_connection: Arc::clone(&homeserver_connection),
            site_config: site_config.clone(),
            rng: Arc::clone(&rng),
            clock: Arc::clone(&clock),
            password_manager: password_manager.clone(),
            url_builder: url_builder.clone(),
            limiter: limiter.clone(),
        };
        let state: crate::graphql::BoxState = Box::new(graphql_state);

        let graphql_schema = graphql::schema_builder().data(state).finish();

        let activity_tracker = ActivityTracker::new(
            PgRepositoryFactory::new(pool.clone()).boxed(),
            std::time::Duration::from_mins(1),
            &task_tracker,
            shutdown_token.child_token(),
        );

        let mailer = Mailer::new(
            templates.clone(),
            MailTransport::blackhole(),
            "hello@example.com".parse().unwrap(),
            "hello@example.com".parse().unwrap(),
        );

        let queue_worker = mas_tasks::init(
            PgRepositoryFactory::new(pool.clone()),
            Arc::clone(&clock),
            &mailer,
            homeserver_connection.clone(),
            url_builder.clone(),
            &site_config,
            shutdown_token.child_token(),
        )
        .await
        .unwrap();

        let queue_worker = Arc::new(tokio::sync::Mutex::new(queue_worker));

        Ok(Self {
            repository_factory: PgRepositoryFactory::new(pool),
            templates,
            key_store,
            cookie_manager,
            metadata_cache,
            encrypter,
            url_builder,
            homeserver_connection,
            policy_factory,
            graphql_schema,
            password_manager,
            site_config,
            activity_tracker,
            limiter,
            clock,
            rng,
            http_client,
            task_tracker,
            queue_worker,
            cancellation_drop_guard: Arc::new(shutdown_token.drop_guard()),
        })
    }

    /// Run all the available jobs in the queue.
    ///
    /// Panics if it fails to run the jobs (but not on job failures!)
    pub async fn run_jobs_in_queue(&self) {
        let mut queue = self.queue_worker.lock().await;
        queue.process_all_jobs_in_tests().await.unwrap();
    }

    /// Restart the app with the same configuration.
    ///
    /// To change the config, mutate `TestState.site_config` before calling this
    /// function.
    pub async fn restart(self) -> Self {
        let site_config = self.site_config.clone();
        let pool = self.repository_factory.pool();
        let task_tracker = self.task_tracker.clone();

        // Retain the homeserver connection so we keep the in-memory state
        let homeserver_connection = self.homeserver_connection.clone();

        // This should trigger the cancellation drop guard
        drop(self);

        // Wait for tasks to complete
        task_tracker.close();
        task_tracker.wait().await;

        let mut state = Self::from_pool_with_site_config(pool, site_config)
            .await
            .unwrap();
        // Restore the homeserver connection so we keep the in-memory state
        state.homeserver_connection = homeserver_connection;
        state
    }

    /// Dispatch a request through the router, without setting up a log context.
    /// Use [`TestState::request`] instead — it mirrors production by running
    /// inside a [`LogContext`].
    async fn dispatch<B>(&self, request: Request<B>) -> Response<String>
    where
        B: HttpBody<Data = Bytes> + Send + 'static,
        <B as HttpBody>::Error: std::error::Error + Send + Sync,
        B::Error: std::error::Error + Send + Sync,
        B::Data: Send,
    {
        let app = crate::healthcheck_router()
            .merge(crate::discovery_router())
            .merge(crate::api_router())
            .merge(crate::compat_router(self.templates.clone()))
            .merge(crate::human_router(self.templates.clone()))
            // We enable undocumented_oauth2_access for the tests, as it is easier to query the API
            // with it
            .merge(crate::graphql_router(true))
            .merge(crate::admin_api_router().1);

        let app = crate::finish_router(app, self)
            .with_state(self.clone())
            .into_service();

        let Ok(mut service) = app.ready_oneshot().await;
        let Ok(response) = service.call(request).await;

        let (parts, body) = response.into_parts();

        // This could actually fail, but do we really care about that?
        let body = axum::body::to_bytes(body, usize::MAX)
            .await
            .expect("Failed to read response body");
        let body = std::str::from_utf8(&body)
            .expect("Response body is not valid UTF-8")
            .to_owned();

        Response::from_parts(parts, body)
    }

    pub async fn request<B>(&self, request: Request<B>) -> Response<String>
    where
        B: HttpBody<Data = Bytes> + Send + 'static,
        <B as HttpBody>::Error: std::error::Error + Send + Sync,
        B::Error: std::error::Error + Send + Sync,
        B::Data: Send,
    {
        // Mirror production: every request is served inside a `LogContext`
        // (set up by the `LogContextLayer` in the real server).
        LogContext::new("test-request")
            .run(|| self.dispatch(request))
            .await
    }

    /// Like [`TestState::request`], but additionally returns the requester that
    /// the handlers recorded on the request's [`LogContext`] (formatted via its
    /// `Display`), so tests can assert how a request was attributed. `None`
    /// means no requester was recorded.
    pub async fn request_capturing_requester<B>(
        &self,
        request: Request<B>,
    ) -> (Response<String>, Option<String>)
    where
        B: HttpBody<Data = Bytes> + Send + 'static,
        <B as HttpBody>::Error: std::error::Error + Send + Sync,
        B::Error: std::error::Error + Send + Sync,
        B::Data: Send,
    {
        let log_context = LogContext::new("test-request");
        let response = log_context.run(|| self.dispatch(request)).await;
        let requester = log_context.requester().map(ToString::to_string);
        (response, requester)
    }

    /// Get a token with the given scope
    pub async fn token_with_scope(&mut self, scope: &str) -> String {
        // Provision a client
        let request =
            Request::post(mas_router::OAuth2RegistrationEndpoint::PATH).json(serde_json::json!({
                "client_uri": "https://example.com/",
                "token_endpoint_auth_method": "client_secret_post",
                "grant_types": ["client_credentials"],
            }));
        let response = self.request(request).await;
        response.assert_status(StatusCode::CREATED);
        let response: ClientRegistrationResponse = response.json();
        let client_id = response.client_id;
        let client_secret = response.client_secret.expect("to have a client secret");

        // Make the client admin
        let state = {
            let mut state = self.clone();
            state.policy_factory = policy_factory(
                mas_policy::BaseData {
                    server_name: "example.com".to_owned(),
                    session_limit: None,
                },
                serde_json::json!({
                    "admin_clients": [client_id],
                }),
            )
            .await
            .unwrap();
            state
        };

        // Ask for a token with the admin scope
        let request =
            Request::post(mas_router::OAuth2TokenEndpoint::PATH).form(serde_json::json!({
                "grant_type": "client_credentials",
                "client_id": client_id,
                "client_secret": client_secret,
                "scope": scope,
            }));

        let response = state.request(request).await;
        response.assert_status(StatusCode::OK);
        let AccessTokenResponse { access_token, .. } = response.json();

        access_token
    }

    pub async fn repository(&self) -> Result<BoxRepository, RepositoryError> {
        self.repository_factory.create().await
    }

    /// Returns a new random number generator.
    ///
    /// # Panics
    ///
    /// Panics if the RNG is already locked.
    pub fn rng(&self) -> ChaChaRng {
        let mut parent_rng = self.rng.try_lock().expect("Failed to lock RNG");
        ChaChaRng::from_rng(&mut *parent_rng)
    }

    /// Do a call to the userinfo endpoint to check if the given token is valid.
    /// Returns true if the token is valid.
    ///
    /// # Panics
    ///
    /// Panics if the response status code is not 200 or 401.
    pub async fn is_access_token_valid(&self, token: &str) -> bool {
        let request = Request::get(mas_router::OidcUserinfo::PATH)
            .bearer(token)
            .empty();

        let response = self.request(request).await;

        match response.status() {
            StatusCode::OK => true,
            StatusCode::UNAUTHORIZED => false,
            _ => panic!("Unexpected status code: {}", response.status()),
        }
    }

    /// Get an empty cookie jar
    pub fn cookie_jar(&self) -> CookieJar {
        self.cookie_manager.cookie_jar()
    }
}

struct TestGraphQLState {
    repository_factory: BoxRepositoryFactory,
    homeserver_connection: Arc<MockHomeserverConnection>,
    site_config: SiteConfig,
    policy_factory: Arc<PolicyFactory>,
    clock: Arc<MockClock>,
    rng: Arc<Mutex<ChaChaRng>>,
    password_manager: PasswordManager,
    url_builder: UrlBuilder,
    limiter: Limiter,
}

#[async_trait::async_trait]
impl graphql::State for TestGraphQLState {
    async fn repository(&self) -> Result<BoxRepository, mas_storage::RepositoryError> {
        self.repository_factory.create().await
    }

    async fn policy(&self) -> Result<Policy, InstantiateError> {
        self.policy_factory.instantiate().await
    }

    fn password_manager(&self) -> PasswordManager {
        self.password_manager.clone()
    }

    fn homeserver_connection(&self) -> &dyn HomeserverConnection {
        &self.homeserver_connection
    }

    fn url_builder(&self) -> &UrlBuilder {
        &self.url_builder
    }

    fn clock(&self) -> BoxClock {
        Box::new(self.clock.clone())
    }

    fn site_config(&self) -> &SiteConfig {
        &self.site_config
    }

    fn limiter(&self) -> &Limiter {
        &self.limiter
    }

    fn rng(&self) -> BoxRng {
        let mut parent_rng = self.rng.lock().expect("Failed to lock RNG");
        let rng = ChaChaRng::from_rng(&mut *parent_rng);
        Box::new(rng)
    }
}

impl FromRef<TestState> for PgPool {
    fn from_ref(input: &TestState) -> Self {
        input.repository_factory.pool()
    }
}

impl FromRef<TestState> for BoxRepositoryFactory {
    fn from_ref(input: &TestState) -> Self {
        input.repository_factory.clone().boxed()
    }
}

impl FromRef<TestState> for graphql::Schema {
    fn from_ref(input: &TestState) -> Self {
        input.graphql_schema.clone()
    }
}

impl FromRef<TestState> for Templates {
    fn from_ref(input: &TestState) -> Self {
        input.templates.clone()
    }
}

impl FromRef<TestState> for Arc<Translator> {
    fn from_ref(input: &TestState) -> Self {
        input.templates.translator()
    }
}

impl FromRef<TestState> for Keystore {
    fn from_ref(input: &TestState) -> Self {
        input.key_store.clone()
    }
}

impl FromRef<TestState> for Encrypter {
    fn from_ref(input: &TestState) -> Self {
        input.encrypter.clone()
    }
}

impl FromRef<TestState> for UrlBuilder {
    fn from_ref(input: &TestState) -> Self {
        input.url_builder.clone()
    }
}

impl FromRef<TestState> for PasswordManager {
    fn from_ref(input: &TestState) -> Self {
        input.password_manager.clone()
    }
}

impl FromRef<TestState> for CookieManager {
    fn from_ref(input: &TestState) -> Self {
        input.cookie_manager.clone()
    }
}

impl FromRef<TestState> for MetadataCache {
    fn from_ref(input: &TestState) -> Self {
        input.metadata_cache.clone()
    }
}

impl FromRef<TestState> for SiteConfig {
    fn from_ref(input: &TestState) -> Self {
        input.site_config.clone()
    }
}

impl FromRef<TestState> for Arc<PolicyFactory> {
    fn from_ref(input: &TestState) -> Self {
        input.policy_factory.clone()
    }
}

impl FromRef<TestState> for Arc<dyn HomeserverConnection> {
    fn from_ref(input: &TestState) -> Self {
        input.homeserver_connection.clone()
    }
}

impl FromRef<TestState> for Limiter {
    fn from_ref(input: &TestState) -> Self {
        input.limiter.clone()
    }
}

impl FromRef<TestState> for reqwest::Client {
    fn from_ref(input: &TestState) -> Self {
        input.http_client.clone()
    }
}

impl FromRef<TestState> for AppVersion {
    fn from_ref(_input: &TestState) -> Self {
        AppVersion("v0.0.0-test")
    }
}

impl FromRequestParts<TestState> for ActivityTracker {
    type Rejection = Infallible;

    fn from_request_parts(
        _parts: &mut axum::http::request::Parts,
        state: &TestState,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        ready(Ok(state.activity_tracker.clone()))
    }
}

impl FromRequestParts<TestState> for BoxClock {
    type Rejection = Infallible;

    fn from_request_parts(
        _parts: &mut axum::http::request::Parts,
        state: &TestState,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        let clock: Self = Box::new(state.clock.clone());
        ready(Ok(clock))
    }
}

impl FromRequestParts<TestState> for BoxRng {
    type Rejection = Infallible;

    fn from_request_parts(
        _parts: &mut axum::http::request::Parts,
        state: &TestState,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        let mut parent_rng = state.rng.lock().expect("Failed to lock RNG");
        let rng = ChaChaRng::from_rng(&mut *parent_rng);
        let rng: Self = Box::new(rng);
        ready(Ok(rng))
    }
}

impl FromRequestParts<TestState> for BoxRepository {
    type Rejection = ErrorWrapper<RepositoryError>;

    async fn from_request_parts(
        _parts: &mut axum::http::request::Parts,
        state: &TestState,
    ) -> Result<Self, Self::Rejection> {
        let repo = state.repository_factory.create().await?;
        Ok(repo)
    }
}

impl FromRequestParts<TestState> for Policy {
    type Rejection = ErrorWrapper<mas_policy::InstantiateError>;

    async fn from_request_parts(
        _parts: &mut axum::http::request::Parts,
        state: &TestState,
    ) -> Result<Self, Self::Rejection> {
        let policy = state.policy_factory.instantiate().await?;
        Ok(policy)
    }
}

pub(crate) trait RequestBuilderExt {
    /// Builds the request with the given JSON value as body.
    fn json<T: Serialize>(self, body: T) -> hyper::Request<String>;

    /// Builds the request with the given form value as body.
    fn form<T: Serialize>(self, body: T) -> hyper::Request<String>;

    /// Sets the request Authorization header to the given bearer token.
    fn bearer(self, token: &str) -> Self;

    /// Sets the request Authorization header to the given basic auth
    /// credentials.
    fn basic_auth(self, username: &str, password: &str) -> Self;

    /// Sets the client IP address that the extractors will see for this
    /// request.
    ///
    /// This mirrors what the IP-detection middleware does in production: it
    /// stores a [`ClientIp`] in the request extensions, which is then read by
    /// the `BoundActivityTracker` and `RequesterFingerprint` extractors.
    fn client_ip(self, ip: IpAddr) -> Self;

    /// Builds the request with an empty body.
    fn empty(self) -> hyper::Request<String>;
}

impl RequestBuilderExt for hyper::http::request::Builder {
    fn json<T: Serialize>(mut self, body: T) -> hyper::Request<String> {
        self.headers_mut()
            .unwrap()
            .typed_insert(ContentType::json());

        self.body(serde_json::to_string(&body).unwrap()).unwrap()
    }

    fn form<T: Serialize>(mut self, body: T) -> hyper::Request<String> {
        self.headers_mut()
            .unwrap()
            .typed_insert(ContentType::form_url_encoded());

        self.body(serde_urlencoded::to_string(&body).unwrap())
            .unwrap()
    }

    fn bearer(mut self, token: &str) -> Self {
        self.headers_mut()
            .unwrap()
            .typed_insert(Authorization::bearer(token).unwrap());
        self
    }

    fn basic_auth(mut self, username: &str, password: &str) -> Self {
        self.headers_mut()
            .unwrap()
            .typed_insert(Authorization::basic(username, password));
        self
    }

    fn client_ip(self, ip: IpAddr) -> Self {
        self.extension(ClientIp(Some(ip)))
    }

    fn empty(self) -> hyper::Request<String> {
        self.body(String::new()).unwrap()
    }
}

pub(crate) trait ResponseExt {
    /// Asserts that the response has the given status code.
    ///
    /// # Panics
    ///
    /// Panics if the response has a different status code.
    fn assert_status(&self, status: StatusCode);

    /// Asserts that the response has the given header value.
    ///
    /// # Panics
    ///
    /// Panics if the response does not have the given header or if the header
    /// value does not match.
    fn assert_header_value(&self, header: HeaderName, value: &str);

    /// Get the response body as JSON.
    ///
    /// # Panics
    ///
    /// Panics if the response is missing the `Content-Type: application/json`,
    /// or if the body is not valid JSON.
    fn json<T: DeserializeOwned>(&self) -> T;
}

impl ResponseExt for Response<String> {
    #[track_caller]
    fn assert_status(&self, status: StatusCode) {
        assert_eq!(
            self.status(),
            status,
            "HTTP status code mismatch: got {}, expected {}. Body: {}",
            self.status(),
            status,
            self.body()
        );
    }

    #[track_caller]
    fn assert_header_value(&self, header: HeaderName, value: &str) {
        let actual_value = self
            .headers()
            .get(&header)
            .unwrap_or_else(|| panic!("Missing header {header}"));

        assert_eq!(
            actual_value,
            value,
            "Header mismatch: got {:?}, expected {:?}",
            self.headers().get(header),
            value
        );
    }

    #[track_caller]
    fn json<T: DeserializeOwned>(&self) -> T {
        self.assert_header_value(CONTENT_TYPE, "application/json");
        serde_json::from_str(self.body()).expect("JSON deserialization failed")
    }
}

/// The value of the `name` directive in a `Content-Security-Policy`, if set.
pub(crate) fn csp_directive<'a>(policy: &'a HeaderValue, name: &str) -> Option<&'a str> {
    policy
        .to_str()
        .unwrap()
        .split("; ")
        .find_map(|directive| directive.strip_prefix(name)?.strip_prefix(' '))
}

/// A helper for storing and retrieving cookies in tests.
#[derive(Clone, Debug, Default)]
pub struct CookieHelper {
    store: Arc<RwLock<CookieStore>>,
}

impl CookieHelper {
    pub fn new() -> Self {
        Self::default()
    }

    /// Inject the cookies from the store into the request.
    pub fn with_cookies<B>(&self, mut request: Request<B>) -> Request<B> {
        let url = Url::options()
            .base_url(Some(&"https://example.com/".parse().unwrap()))
            .parse(&request.uri().to_string())
            .expect("Failed to parse URL");

        let store = self.store.read().unwrap();
        let value = store
            .get_request_values(&url)
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("; ");

        request.headers_mut().insert(
            COOKIE,
            HeaderValue::from_str(&value).expect("Invalid cookie value"),
        );
        request
    }

    /// Save the cookies from the response into the store.
    pub fn save_cookies<B>(&self, response: &Response<B>) {
        let url = "https://example.com/".parse().unwrap();
        let mut store = self.store.write().unwrap();
        store.store_response_cookies(
            response
                .headers()
                .get_all(SET_COOKIE)
                .iter()
                .map(|set_cookie| {
                    RawCookie::parse(
                        set_cookie
                            .to_str()
                            .expect("Invalid set-cookie header")
                            .to_owned(),
                    )
                    .expect("Invalid set-cookie header")
                }),
            &url,
        );
    }

    pub fn import(&self, res: impl IntoResponseParts) {
        let response = (res, "").into_response();
        self.save_cookies(&response);
    }
}

impl<S> Layer<S> for CookieHelper {
    type Service = CookieStoreService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        CookieStoreService {
            helper: self.clone(),
            inner,
        }
    }
}

/// A middleware that stores and retrieves cookies.
pub struct CookieStoreService<S> {
    helper: CookieHelper,
    inner: S,
}

impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for CookieStoreService<S>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>> + Send,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<S::Response, S::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Request<ReqBody>) -> Self::Future {
        let req = self.helper.with_cookies(request);
        let inner = self.inner.call(req);
        let helper = self.helper.clone();
        Box::pin(async move {
            let response: Response<_> = inner.await?;
            helper.save_cookies(&response);
            Ok(response)
        })
    }
}
