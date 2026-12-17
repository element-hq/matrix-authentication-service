// Copyright 2025, 2026 Element Creations Ltd.
// Copyright 2024, 2025 New Vector Ltd.
// Copyright 2023, 2024 The Matrix.org Foundation C.I.C.
//
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Element-Commercial
// Please see LICENSE files in the repository root for full details.

use axum::http::Request;
use hyper::StatusCode;
use mas_axum_utils::SessionInfoExt;
use mas_data_model::{AccessToken, BrowserSession, Client, TokenType, User};
use mas_matrix::{HomeserverConnection, ProvisionRequest};
use mas_router::SimpleRoute;
use mas_storage::{
    RepositoryAccess,
    oauth2::{OAuth2AccessTokenRepository, OAuth2ClientRepository},
};
use oauth2_types::{
    registration::ClientRegistrationResponse,
    requests::AccessTokenResponse,
    scope::{OPENID, Scope, ScopeToken},
};
use sqlx::PgPool;
use zeroize::Zeroizing;

use crate::{
    SiteConfig,
    test_utils::{
        self, CookieHelper, RequestBuilderExt, ResponseExt, TestState, setup, test_site_config,
    },
};

async fn create_test_client(state: &TestState) -> Client {
    let mut repo = state.repository().await.unwrap();
    let mut rng = state.rng();

    let (client, _) = repo
        .oauth2_client()
        .add_or_reuse(
            &mut rng,
            &state.clock,
            vec![],
            None,
            None,
            None,
            vec![],
            None,
            None,
            None,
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

    client
}

async fn create_test_user<U: Into<String> + Send>(state: &TestState, username: U) -> User {
    let username = username.into();
    let mut repo = state.repository().await.unwrap();
    let mut rng = state.rng();

    let user = repo
        .user()
        .add(&mut rng, &state.clock, username)
        .await
        .unwrap();

    repo.save().await.unwrap();

    user
}

async fn start_oauth_session(
    state: &TestState,
    client: &Client,
    user: &User,
    scope: Scope,
) -> AccessToken {
    let mut repo = state.repository().await.unwrap();
    let mut rng = state.rng();

    let browser_session = repo
        .browser_session()
        .add(&mut rng, &state.clock, user, None)
        .await
        .unwrap();

    let session = repo
        .oauth2_session()
        .add_from_browser_session(&mut rng, &state.clock, client, &browser_session, scope)
        .await
        .unwrap();

    let access_token_str = TokenType::AccessToken.generate(&mut rng);

    let access_token = repo
        .oauth2_access_token()
        .add(&mut rng, &state.clock, &session, access_token_str, None)
        .await
        .unwrap();

    repo.save().await.unwrap();

    access_token
}

const GRAPHQL: ScopeToken = ScopeToken::from_static("urn:mas:graphql:*");
const ADMIN: ScopeToken = ScopeToken::from_static("urn:mas:admin");

#[derive(serde::Deserialize)]
struct GraphQLResponse {
    #[serde(default)]
    data: serde_json::Value,
    #[serde(default)]
    errors: Vec<serde_json::Value>,
}

/// Test that the GraphQL endpoint rejects GET requests.
#[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
async fn test_get_rejected(pool: PgPool) {
    setup();
    let state = TestState::from_pool(pool).await.unwrap();

    let request = Request::get("/graphql?query={viewer{__typename}}").empty();

    let response = state.request(request).await;
    response.assert_status(StatusCode::METHOD_NOT_ALLOWED);
    response.assert_header_value(hyper::header::ALLOW, "POST");
}

/// Test that the GraphQL endpoint can be queried with a POST request
/// anonymously.
#[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
async fn test_anonymous_viewer(pool: PgPool) {
    setup();
    let state = TestState::from_pool(pool).await.unwrap();

    let req = Request::post("/graphql")
        .header("sec-fetch-site", "same-origin")
        .json(serde_json::json!({
            "query": r"
                query {
                    viewer {
                        __typename
                    }
                }
            ",
        }));

    let response = state.request(req).await;
    response.assert_status(StatusCode::OK);
    let response: GraphQLResponse = response.json();

    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data,
        serde_json::json!({
            "viewer": {
                "__typename": "Anonymous",
            },
        })
    );
}

/// Test that the GraphQL endpoint can be authenticated with a bearer token.
#[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
async fn test_oauth2_viewer(pool: PgPool) {
    setup();
    let state = TestState::from_pool(pool).await.unwrap();

    // Start by creating a user, a client and a token
    let client = create_test_client(&state).await;
    let user = create_test_user(&state, "alice").await;
    let access_token =
        start_oauth_session(&state, &client, &user, Scope::from_iter([GRAPHQL])).await;
    let access_token = access_token.access_token;

    let req = Request::post("/graphql")
        .bearer(&access_token)
        .json(serde_json::json!({
            "query": r"
                query {
                    viewer {
                        __typename

                        ... on User {
                            id
                            username
                        }
                    }
                }
            ",
        }));

    let response = state.request(req).await;
    response.assert_status(StatusCode::OK);
    let response: GraphQLResponse = response.json();

    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data,
        serde_json::json!({
            "viewer": {
                "__typename": "User",
                "id": format!("user:{id}", id = user.id),
                "username": "alice",
            },
        })
    );
}

/// Test that the GraphQL endpoint requires the GraphQL scope.
#[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
async fn test_oauth2_no_scope(pool: PgPool) {
    setup();
    let state = TestState::from_pool(pool).await.unwrap();

    // Start by creating a user, a client and a token
    let client = create_test_client(&state).await;
    let user = create_test_user(&state, "alice").await;
    let access_token =
        start_oauth_session(&state, &client, &user, Scope::from_iter([OPENID])).await;
    let access_token = access_token.access_token;

    let req = Request::post("/graphql")
        .bearer(&access_token)
        .json(serde_json::json!({
            "query": r"
                query {
                    viewer {
                        __typename
                    }
                }
            ",
        }));

    let response = state.request(req).await;
    response.assert_status(StatusCode::UNAUTHORIZED);
    let response: GraphQLResponse = response.json();

    assert_eq!(
        response.errors,
        vec![serde_json::json!({
            "message": "Missing urn:mas:graphql:* scope",
        })]
    );
    assert_eq!(response.data, serde_json::json!(null));
}

/// Test the admin scope on the GraphQL endpoint.
#[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
async fn test_oauth2_admin(pool: PgPool) {
    setup();
    let state = TestState::from_pool(pool).await.unwrap();

    // Start by creating a user, a client and two tokens
    let client = create_test_client(&state).await;
    let user = create_test_user(&state, "alice").await;

    // Regular access token
    let access_token =
        start_oauth_session(&state, &client, &user, Scope::from_iter([GRAPHQL])).await;
    let access_token = access_token.access_token;

    // Admin access token
    let access_token_admin =
        start_oauth_session(&state, &client, &user, Scope::from_iter([GRAPHQL, ADMIN])).await;
    let access_token_admin = access_token_admin.access_token;

    // Create a second user and try to query stuff about it
    let user2 = create_test_user(&state, "bob").await;

    let request = Request::post("/graphql")
        .bearer(&access_token)
        .json(serde_json::json!({
            "query": r"
                query UserQuery($id: ID) {
                    user(id: $id) {
                        id
                        username
                    }
                }
            ",
            "variables": {
                "id": format!("user:{id}", id = user2.id),
            },
        }));

    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let response: GraphQLResponse = response.json();

    // It should not find the user, because it's not the owner and not an admin
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data,
        serde_json::json!({
            "user": null,
        })
    );

    // Do the same request with the admin token
    let request = Request::post("/graphql")
        .bearer(&access_token_admin)
        .json(serde_json::json!({
            "query": r"
                query UserQuery($id: ID) {
                    user(id: $id) {
                        id
                        username
                    }
                }
            ",
            "variables": {
                "id": format!("user:{id}", id = user2.id),
            },
        }));

    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let response: GraphQLResponse = response.json();

    // It should find the user, because the token has the admin scope
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data,
        serde_json::json!({
            "user": {
                "id": format!("user:{id}", id = user2.id),
                "username": "bob",
            },
        })
    );
}

/// Query the `logoUri` of a client advertising a logo, through a
/// `client_credentials` session of that client.
async fn query_client_logo_uri(state: &TestState) -> serde_json::Value {
    let request =
        Request::post(mas_router::OAuth2RegistrationEndpoint::PATH).json(serde_json::json!({
            "client_uri": "https://example.com/",
            "logo_uri": "https://example.com/logo.png",
            "token_endpoint_auth_method": "client_secret_post",
            "grant_types": ["client_credentials"],
        }));
    let response = state.request(request).await;
    response.assert_status(StatusCode::CREATED);
    let response: ClientRegistrationResponse = response.json();

    let request = Request::post(mas_router::OAuth2TokenEndpoint::PATH).form(serde_json::json!({
        "grant_type": "client_credentials",
        "client_id": response.client_id,
        "client_secret": response.client_secret,
        "scope": "urn:mas:graphql:*",
    }));
    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let AccessTokenResponse { access_token, .. } = response.json();

    let request = Request::post("/graphql")
        .bearer(&access_token)
        .json(serde_json::json!({
            "query": r"
                query {
                    viewerSession {
                        ... on Oauth2Session {
                            client { logoUri }
                        }
                    }
                }
            ",
        }));
    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let response: GraphQLResponse = response.json();
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    response.data["viewerSession"]["client"]["logoUri"].clone()
}

#[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
async fn test_client_logo_uri(pool: PgPool) {
    setup();
    let state = TestState::from_pool(pool).await.unwrap();

    assert_eq!(
        query_client_logo_uri(&state).await,
        serde_json::json!("https://example.com/logo.png")
    );
}

#[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
async fn test_client_logo_uri_hidden(pool: PgPool) {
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

    assert_eq!(query_client_logo_uri(&state).await, serde_json::Value::Null);
}

/// Test that we can query the GraphQL endpoint with a token from a
/// `client_credentials` grant.
#[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
async fn test_oauth2_client_credentials(pool: PgPool) {
    setup();
    let state = TestState::from_pool(pool).await.unwrap();

    // Provision a client
    let request =
        Request::post(mas_router::OAuth2RegistrationEndpoint::PATH).json(serde_json::json!({
            "client_uri": "https://example.com/",
            "token_endpoint_auth_method": "client_secret_post",
            "grant_types": ["client_credentials"],
        }));

    let response = state.request(request).await;
    response.assert_status(StatusCode::CREATED);

    let response: ClientRegistrationResponse = response.json();
    let client_id = response.client_id;
    let client_secret = response.client_secret.expect("to have a client secret");

    // Call the token endpoint with the graphql scope
    let request = Request::post(mas_router::OAuth2TokenEndpoint::PATH).form(serde_json::json!({
        "grant_type": "client_credentials",
        "client_id": client_id,
        "client_secret": client_secret,
        "scope": "urn:mas:graphql:*",
    }));

    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let AccessTokenResponse { access_token, .. } = response.json();

    let request = Request::post("/graphql")
        .bearer(&access_token)
        .json(serde_json::json!({
            "query": r"
                query {
                    viewer {
                        __typename
                    }

                    viewerSession {
                        __typename
                    }
                }
            ",
        }));

    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let response: GraphQLResponse = response.json();
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data,
        serde_json::json!({
            "viewer": {
                // There is no user associated with the client credentials grant
                "__typename": "Anonymous",
            },
            "viewerSession": {
                // But there is a session
                "__typename": "Oauth2Session",
            },
        })
    );

    // We shouldn't be able to call the addUser mutation
    let request = Request::post("/graphql")
        .bearer(&access_token)
        .json(serde_json::json!({
            "query": r#"
                mutation {
                    addUser(input: {username: "alice"}) {
                        user {
                            id
                            username
                        }
                    }
                }
            "#,
        }));
    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let response: GraphQLResponse = response.json();
    // There should be an error
    assert_eq!(response.errors.len(), 1);
    assert!(response.data.is_null());

    // Check that we can't do a query once the token is revoked
    let request = Request::post(mas_router::OAuth2Revocation::PATH).form(serde_json::json!({
        "token": access_token,
        "client_id": client_id,
        "client_secret": client_secret,
    }));

    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);

    // Do the same request again
    let request = Request::post("/graphql")
        .bearer(&access_token)
        .json(serde_json::json!({
            "query": r"
                query {
                    viewer {
                        __typename
                    }

                    viewerSession {
                        __typename
                    }
                }
            ",
        }));

    let response = state.request(request).await;
    response.assert_status(StatusCode::UNAUTHORIZED);

    // Now make the client admin and try again
    let state = {
        let mut state = state;
        state.policy_factory = test_utils::policy_factory(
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

    // Ask for a token again, with the admin scope
    let request = Request::post(mas_router::OAuth2TokenEndpoint::PATH).form(serde_json::json!({
        "grant_type": "client_credentials",
        "client_id": client_id,
        "client_secret": client_secret,
        "scope": "urn:mas:graphql:* urn:mas:admin",
    }));

    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let AccessTokenResponse { access_token, .. } = response.json();

    // We should now be able to call the addUser mutation
    let request = Request::post("/graphql")
        .bearer(&access_token)
        .json(serde_json::json!({
            "query": r#"
                mutation {
                    addUser(input: {username: "alice"}) {
                        user {
                            id
                            username
                        }
                    }
                }
            "#,
        }));
    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let response: GraphQLResponse = response.json();
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    let user_id = response.data["addUser"]["user"]["id"].as_str().unwrap();

    assert_eq!(
        response.data,
        serde_json::json!({
            "addUser": {
                "user": {
                    "id": user_id,
                    "username": "alice"
                }
            }
        })
    );

    // XXX: we don't run the task worker here, so even though the addUser mutation
    // should have scheduled a job to provision the user, it won't run in the test,
    // so we need to do it manually
    state
        .homeserver_connection
        .provision_user(&ProvisionRequest::new("alice", user_id, false))
        .await
        .unwrap();

    // We should now be able to create an arbitrary access token for the user
    let request = Request::post("/graphql")
        .bearer(&access_token)
        .json(serde_json::json!({
            "query": r"
                mutation CreateSession($userId: String!, $scope: String!) {
                    createOauth2Session(input: {userId: $userId, permanent: true, scope: $scope}) {
                        accessToken
                        refreshToken
                    }
                }
            ",
            "variables": {
                "userId": user_id,
                "scope": "urn:matrix:org.matrix.msc2967.client:device:AABBCCDDEE urn:matrix:org.matrix.msc2967.client:api:* urn:synapse:admin:*"
            },
        }));
    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let response: GraphQLResponse = response.json();
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert!(response.data["createOauth2Session"]["refreshToken"].is_null());
    assert!(response.data["createOauth2Session"]["accessToken"].is_string());

    let token = response.data["createOauth2Session"]["accessToken"]
        .as_str()
        .unwrap();

    // We should find this token in the database
    let mut repo = state.repository().await.unwrap();
    let token = repo
        .oauth2_access_token()
        .find_by_token(token)
        .await
        .unwrap();
    assert!(token.is_some());
}

/// Test the addUser mutation
#[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
async fn test_add_user(pool: PgPool) {
    setup();
    let state = TestState::from_pool(pool).await.unwrap();

    // Provision a client
    let request =
        Request::post(mas_router::OAuth2RegistrationEndpoint::PATH).json(serde_json::json!({
            "client_uri": "https://example.com/",
            "token_endpoint_auth_method": "client_secret_post",
            "grant_types": ["client_credentials"],
        }));
    let response = state.request(request).await;
    response.assert_status(StatusCode::CREATED);

    let response: ClientRegistrationResponse = response.json();
    let client_id = response.client_id;
    let client_secret = response.client_secret.expect("to have a client secret");

    // Make the client admin
    let state = {
        let mut state = state;
        state.policy_factory = test_utils::policy_factory(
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
    let request = Request::post(mas_router::OAuth2TokenEndpoint::PATH).form(serde_json::json!({
        "grant_type": "client_credentials",
        "client_id": client_id,
        "client_secret": client_secret,
        "scope": "urn:mas:graphql:* urn:mas:admin",
    }));

    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let AccessTokenResponse { access_token, .. } = response.json();

    // We should now be able to call the addUser mutation
    let request = Request::post("/graphql")
        .bearer(&access_token)
        .json(serde_json::json!({
            "query": r#"
                mutation {
                    addUser(input: {username: "alice"}) {
                        status
                        user {
                            id
                            username
                        }
                    }
                }
            "#,
        }));
    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let response: GraphQLResponse = response.json();
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    let user_id = &response.data["addUser"]["user"]["id"];

    assert_eq!(
        response.data,
        serde_json::json!({
            "addUser": {
                "status": "ADDED",
                "user": {
                    "id": user_id,
                    "username": "alice"
                }
            }
        })
    );

    // If we add again, it should return the user with a status of "EXISTS"
    let request = Request::post("/graphql")
        .bearer(&access_token)
        .json(serde_json::json!({
            "query": r#"
                mutation {
                    addUser(input: {username: "alice"}) {
                        status
                        user {
                            id
                            username
                        }
                    }
                }
            "#,
        }));
    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let response: GraphQLResponse = response.json();
    assert!(response.errors.is_empty(), "{:?}", response.errors);

    assert_eq!(
        response.data,
        serde_json::json!({
            "addUser": {
                "status": "EXISTS",
                "user": {
                    "id": user_id,
                    "username": "alice"
                }
            }
        })
    );

    // Reserve a username on the homeserver and try to add it
    state.homeserver_connection.reserve_localpart("bob").await;
    let request = Request::post("/graphql")
        .bearer(&access_token)
        .json(serde_json::json!({
            "query": r#"
                mutation {
                    addUser(input: {username: "bob"}) {
                        status
                        user {
                            username
                        }
                    }
                }
            "#,
        }));
    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let response: GraphQLResponse = response.json();
    assert!(response.errors.is_empty(), "{:?}", response.errors);

    assert_eq!(
        response.data,
        serde_json::json!({
            "addUser": {
                "status": "RESERVED",
                "user": null,
            }
        })
    );

    // But we can force it with the skipHomeserverCheck flag
    let request = Request::post("/graphql")
        .bearer(&access_token)
        .json(serde_json::json!({
            "query": r#"
                mutation {
                    addUser(input: {username: "bob", skipHomeserverCheck: true}) {
                        status
                        user {
                            username
                        }
                    }
                }
            "#,
        }));
    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let response: GraphQLResponse = response.json();
    assert!(response.errors.is_empty(), "{:?}", response.errors);

    assert_eq!(
        response.data,
        serde_json::json!({
            "addUser": {
                "status": "ADDED",
                "user": {
                    "username": "bob",
                },
            }
        })
    );

    // This mutation shouldn't accept an invalid username
    let request = Request::post("/graphql")
        .bearer(&access_token)
        .json(serde_json::json!({
            "query": r#"
                mutation {
                    addUser(input: {username: "this is invalid"}) {
                        status
                        user {
                            username
                        }
                    }
                }
            "#,
        }));
    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let response: GraphQLResponse = response.json();
    assert!(response.errors.is_empty(), "{:?}", response.errors);

    assert_eq!(
        response.data,
        serde_json::json!({
            "addUser": {
                "status": "INVALID",
                "user": null,
            }
        })
    );
}

/// Test the setPassword mutation where the current password provided is
/// wrong.
#[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
async fn test_set_password_rejected_wrong_password(pool: PgPool) {
    setup();
    let state = TestState::from_pool(pool).await.unwrap();

    let mut rng = state.rng();
    let mut repo = state.repository().await.unwrap();
    let user = repo
        .user()
        .add(&mut rng, &state.clock, "alice".to_owned())
        .await
        .unwrap();
    let password = Zeroizing::new("current.password.123".to_owned());
    let (version, hashed_password) = state
        .password_manager
        .hash(&mut rng, password)
        .await
        .unwrap();

    repo.user_password()
        .add(
            &mut rng,
            &state.clock,
            &user,
            version,
            hashed_password,
            None,
        )
        .await
        .unwrap();
    let browser_session = repo
        .browser_session()
        .add(&mut rng, &state.clock, &user, None)
        .await
        .unwrap();
    repo.save().await.unwrap();

    let cookie_jar = state.cookie_jar();
    let cookie_jar = cookie_jar.set_session(&browser_session);

    let user_id = user.id;

    let request = Request::post("/graphql")
        .header("sec-fetch-site", "same-origin")
        .json(serde_json::json!({
            "query": format!(r#"
                    mutation {{
                        setPassword(input: {{
                            userId: "user:{user_id}",
                            currentPassword: "wrong.password.123",
                            newPassword: "new.password.123"
                        }}) {{
                            status
                        }}
                    }}
                "#),
        }));

    let cookies = CookieHelper::new();
    cookies.import(cookie_jar);
    let request = cookies.with_cookies(request);

    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let response: GraphQLResponse = response.json();
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data["setPassword"]["status"].as_str(),
        Some("WRONG_PASSWORD"),
        "{:?}",
        response.data
    );
}

/// Test the startEmailAuthentication mutation where the current password
/// provided is invalid.
#[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
async fn test_start_email_authentication_rejected_wrong_password(pool: PgPool) {
    setup();
    let state = TestState::from_pool(pool).await.unwrap();

    let mut rng = state.rng();
    let mut repo = state.repository().await.unwrap();
    let user = repo
        .user()
        .add(&mut rng, &state.clock, "alice".to_owned())
        .await
        .unwrap();
    let password = Zeroizing::new("current.password.123".to_owned());
    let (version, hashed_password) = state
        .password_manager
        .hash(&mut rng, password)
        .await
        .unwrap();

    repo.user_password()
        .add(
            &mut rng,
            &state.clock,
            &user,
            version,
            hashed_password,
            None,
        )
        .await
        .unwrap();
    let browser_session = repo
        .browser_session()
        .add(&mut rng, &state.clock, &user, None)
        .await
        .unwrap();
    repo.save().await.unwrap();

    let cookie_jar = state.cookie_jar();
    let cookie_jar = cookie_jar.set_session(&browser_session);

    let request = Request::post("/graphql")
        .header("sec-fetch-site", "same-origin")
        .json(serde_json::json!({
            "query": r#"
                mutation {
                    startEmailAuthentication(input: {
                        email: "alice@example.org",
                        password: "wrong.password.123"
                    }) {
                        status
                    }
                }
            "#,
        }));

    let cookies = CookieHelper::new();
    cookies.import(cookie_jar);
    let request = cookies.with_cookies(request);

    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let response: GraphQLResponse = response.json();
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data["startEmailAuthentication"]["status"].as_str(),
        Some("INCORRECT_PASSWORD"),
        "{:?}",
        response.data
    );
}

/// Test the removeEmail mutation where the current password
/// provided is invalid.
#[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
async fn test_remove_email_rejected_wrong_password(pool: PgPool) {
    setup();
    let state = TestState::from_pool(pool).await.unwrap();

    let mut rng = state.rng();
    let mut repo = state.repository().await.unwrap();
    let user = repo
        .user()
        .add(&mut rng, &state.clock, "alice".to_owned())
        .await
        .unwrap();
    let password = Zeroizing::new("current.password.123".to_owned());
    let (version, hashed_password) = state
        .password_manager
        .hash(&mut rng, password)
        .await
        .unwrap();

    repo.user_password()
        .add(
            &mut rng,
            &state.clock,
            &user,
            version,
            hashed_password,
            None,
        )
        .await
        .unwrap();
    let user_email_id = repo
        .user_email()
        .add(
            &mut rng,
            &state.clock,
            &user,
            "alice@example.org".to_owned(),
        )
        .await
        .unwrap()
        .id;
    let browser_session = repo
        .browser_session()
        .add(&mut rng, &state.clock, &user, None)
        .await
        .unwrap();
    repo.save().await.unwrap();

    let cookie_jar = state.cookie_jar();
    let cookie_jar = cookie_jar.set_session(&browser_session);

    let request = Request::post("/graphql")
        .header("sec-fetch-site", "same-origin")
        .json(serde_json::json!({
            "query": format!(r#"
                mutation {{
                    removeEmail(input: {{
                        userEmailId: "user_email:{user_email_id}",
                        password: "wrong.password.123"
                    }}) {{
                        status
                    }}
                }}
            "#),
        }));

    let cookies = CookieHelper::new();
    cookies.import(cookie_jar);
    let request = cookies.with_cookies(request);

    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let response: GraphQLResponse = response.json();
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data["removeEmail"]["status"].as_str(),
        Some("INCORRECT_PASSWORD"),
        "{:?}",
        response.data
    );
}

/// Test the deactivateUser mutation where the current password
/// provided is invalid.
#[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
async fn test_deactivate_user_rejected_wrong_password(pool: PgPool) {
    setup();
    let state = TestState::from_pool(pool).await.unwrap();

    let mut rng = state.rng();
    let mut repo = state.repository().await.unwrap();
    let user = repo
        .user()
        .add(&mut rng, &state.clock, "alice".to_owned())
        .await
        .unwrap();
    let password = Zeroizing::new("current.password.123".to_owned());
    let (version, hashed_password) = state
        .password_manager
        .hash(&mut rng, password)
        .await
        .unwrap();

    repo.user_password()
        .add(
            &mut rng,
            &state.clock,
            &user,
            version,
            hashed_password,
            None,
        )
        .await
        .unwrap();
    let browser_session = repo
        .browser_session()
        .add(&mut rng, &state.clock, &user, None)
        .await
        .unwrap();
    repo.save().await.unwrap();

    let cookie_jar = state.cookie_jar();
    let cookie_jar = cookie_jar.set_session(&browser_session);

    let request = Request::post("/graphql")
        .header("sec-fetch-site", "same-origin")
        .json(serde_json::json!({
            "query": r#"
                mutation {
                    deactivateUser(input: {
                        hsErase: true,
                        password: "wrong.password.123"
                    }) {
                        status
                    }
                }
            "#,
        }));

    let cookies = CookieHelper::new();
    cookies.import(cookie_jar);
    let request = cookies.with_cookies(request);

    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let response: GraphQLResponse = response.json();
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data["deactivateUser"]["status"].as_str(),
        Some("INCORRECT_PASSWORD"),
        "{:?}",
        response.data
    );
}

const USERNAME_AVAILABLE_QUERY: &str = r"
    query($username: String!) {
        usernameAvailable(username: $username) {
            available
            reason
            violationCodes
        }
    }
";

/// Test that the `usernameAvailable` query reports an available username.
#[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
async fn test_username_available(pool: PgPool) {
    setup();
    let state = TestState::from_pool(pool).await.unwrap();

    let request = Request::post("/graphql")
        .header("sec-fetch-site", "same-origin")
        .json(serde_json::json!({
            "query": USERNAME_AVAILABLE_QUERY,
            "variables": { "username": "carol" },
        }));

    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let response: GraphQLResponse = response.json();
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data["usernameAvailable"],
        serde_json::json!({
            "available": true,
            "reason": null,
            "violationCodes": null,
        })
    );
}

/// Test that the `usernameAvailable` query reports a username already taken
/// by an existing MAS user.
#[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
async fn test_username_available_taken(pool: PgPool) {
    setup();
    let state = TestState::from_pool(pool).await.unwrap();
    create_test_user(&state, "alice").await;

    let request = Request::post("/graphql")
        .header("sec-fetch-site", "same-origin")
        .json(serde_json::json!({
            "query": USERNAME_AVAILABLE_QUERY,
            "variables": { "username": "alice" },
        }));

    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let response: GraphQLResponse = response.json();
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data["usernameAvailable"],
        serde_json::json!({
            "available": false,
            "reason": "TAKEN",
            "violationCodes": null,
        })
    );
}

/// Test that the `usernameAvailable` query matches existing MAS users
/// case-insensitively.
///
/// The MAS-side existence check is a `LOWER(username) = LOWER($1)` match and
/// runs before the registration policy, so a differently-cased spelling of an
/// existing username reports `TAKEN` rather than the `username-invalid-chars`
/// violation the policy would raise for the uppercase letter.
#[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
async fn test_username_available_different_case(pool: PgPool) {
    setup();
    let state = TestState::from_pool(pool).await.unwrap();
    create_test_user(&state, "alice").await;

    let request = Request::post("/graphql")
        .header("sec-fetch-site", "same-origin")
        .json(serde_json::json!({
            "query": USERNAME_AVAILABLE_QUERY,
            "variables": { "username": "Alice" },
        }));

    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let response: GraphQLResponse = response.json();
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data["usernameAvailable"],
        serde_json::json!({
            "available": false,
            "reason": "TAKEN",
            "violationCodes": null,
        })
    );
}

/// Test that the `usernameAvailable` query rejects an empty username.
#[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
async fn test_username_available_empty(pool: PgPool) {
    setup();
    let state = TestState::from_pool(pool).await.unwrap();

    let request = Request::post("/graphql")
        .header("sec-fetch-site", "same-origin")
        .json(serde_json::json!({
            "query": USERNAME_AVAILABLE_QUERY,
            "variables": { "username": "" },
        }));

    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let response: GraphQLResponse = response.json();
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data["usernameAvailable"]["available"],
        serde_json::json!(false)
    );
    assert_eq!(
        response.data["usernameAvailable"]["reason"].as_str(),
        Some("INVALID")
    );
}

/// Test that the `usernameAvailable` query reports a username reserved on
/// the homeserver as `TAKEN`, like an existing MAS user.
#[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
async fn test_username_available_reserved(pool: PgPool) {
    setup();
    let state = TestState::from_pool(pool).await.unwrap();
    state.homeserver_connection.reserve_localpart("bob").await;

    let request = Request::post("/graphql")
        .header("sec-fetch-site", "same-origin")
        .json(serde_json::json!({
            "query": USERNAME_AVAILABLE_QUERY,
            "variables": { "username": "bob" },
        }));

    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let response: GraphQLResponse = response.json();
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data["usernameAvailable"],
        serde_json::json!({
            "available": false,
            "reason": "TAKEN",
            "violationCodes": null,
        })
    );
}

/// Test that the `usernameAvailable` query runs the registration policy and
/// reports the violation codes for an all-numeric username.
#[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
async fn test_username_available_invalid_all_numeric(pool: PgPool) {
    setup();
    let state = TestState::from_pool(pool).await.unwrap();

    let request = Request::post("/graphql")
        .header("sec-fetch-site", "same-origin")
        .json(serde_json::json!({
            "query": USERNAME_AVAILABLE_QUERY,
            "variables": { "username": "1234567" },
        }));

    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let response: GraphQLResponse = response.json();
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data["usernameAvailable"]["reason"].as_str(),
        Some("INVALID")
    );
    let codes = response.data["usernameAvailable"]["violationCodes"]
        .as_array()
        .expect("violationCodes to be an array");
    assert!(
        codes
            .iter()
            .any(|c| c.as_str() == Some("username-all-numeric")),
        "{:?}",
        codes
    );
}

/// Test that the `usernameAvailable` query reports a username as unavailable
/// when the registration policy rejects the registration for a reason that
/// isn't about the username, and therefore has no violation code.
#[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
async fn test_username_available_banned_requester(pool: PgPool) {
    setup();
    let state = TestState::from_pool_with_site_config_and_policy_data(
        pool,
        test_site_config(),
        serde_json::json!({
            "requester": {
                "banned_ips": ["1.2.3.4"],
            },
        }),
    )
    .await
    .unwrap();

    // The policy crashes on a null user agent when formatting the requester,
    // so make sure we send one
    let request = Request::post("/graphql")
        .header("sec-fetch-site", "same-origin")
        .client_ip([1, 2, 3, 4].into())
        .header("user-agent", "Test/1.0")
        .json(serde_json::json!({
            "query": USERNAME_AVAILABLE_QUERY,
            "variables": { "username": "frank" },
        }));

    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let response: GraphQLResponse = response.json();
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data["usernameAvailable"],
        serde_json::json!({
            "available": false,
            "reason": "INVALID",
            "violationCodes": [],
        })
    );
}

/// Test that the `usernameAvailable` query reports an overly long username as
/// invalid, with the violation code the registration policy raises.
#[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
async fn test_username_available_too_long(pool: PgPool) {
    setup();
    let state = TestState::from_pool(pool).await.unwrap();

    let username = "a".repeat(300);
    let request = Request::post("/graphql")
        .header("sec-fetch-site", "same-origin")
        .json(serde_json::json!({
            "query": USERNAME_AVAILABLE_QUERY,
            "variables": { "username": username },
        }));

    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let response: GraphQLResponse = response.json();
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data["usernameAvailable"]["reason"].as_str(),
        Some("INVALID")
    );
    assert_eq!(
        response.data["usernameAvailable"]["violationCodes"],
        serde_json::json!(["username-too-long"])
    );
}

/// Test that the `usernameAvailable` query errors out when password
/// registration is disabled on the server.
#[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
async fn test_username_available_registration_disabled(pool: PgPool) {
    setup();
    let state = TestState::from_pool_with_site_config(
        pool,
        SiteConfig {
            password_registration_enabled: false,
            ..test_site_config()
        },
    )
    .await
    .unwrap();

    let request = Request::post("/graphql")
        .header("sec-fetch-site", "same-origin")
        .json(serde_json::json!({
            "query": USERNAME_AVAILABLE_QUERY,
            "variables": { "username": "dave" },
        }));

    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let response: GraphQLResponse = response.json();
    assert_eq!(
        response.errors[0]["message"].as_str(),
        Some("Password registration is disabled on this server"),
        "{:?}",
        response.errors
    );
    assert!(response.data["usernameAvailable"].is_null());
}

/// Test that the `usernameAvailable` query errors out when the homeserver call
/// fails, rather than reporting the username as available.
#[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
async fn test_username_available_homeserver_failure(pool: PgPool) {
    setup();
    let state = TestState::from_pool(pool).await.unwrap();
    state.homeserver_connection.fail_localpart_availability();

    let request = Request::post("/graphql")
        .header("sec-fetch-site", "same-origin")
        .json(serde_json::json!({
            "query": USERNAME_AVAILABLE_QUERY,
            "variables": { "username": "grace" },
        }));

    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let response: GraphQLResponse = response.json();
    assert!(!response.errors.is_empty(), "{:?}", response.data);
    assert!(response.data["usernameAvailable"].is_null());
}

/// Test that the `usernameAvailable` query is rate-limited per requester.
#[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
async fn test_username_available_rate_limited(pool: PgPool) {
    setup();
    let state = TestState::from_pool(pool).await.unwrap();

    // The default configuration allows a burst of 5 requests.
    for _ in 0..5 {
        let request = Request::post("/graphql")
            .header("sec-fetch-site", "same-origin")
            .json(serde_json::json!({
                "query": USERNAME_AVAILABLE_QUERY,
                "variables": { "username": "eve" },
            }));
        let response = state.request(request).await;
        response.assert_status(StatusCode::OK);
        let response: GraphQLResponse = response.json();
        assert!(response.errors.is_empty(), "{:?}", response.errors);
    }

    // The next one should be rate limited.
    let request = Request::post("/graphql")
        .header("sec-fetch-site", "same-origin")
        .json(serde_json::json!({
            "query": USERNAME_AVAILABLE_QUERY,
            "variables": { "username": "eve" },
        }));
    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let response: GraphQLResponse = response.json();
    assert_eq!(
        response.errors[0]["message"].as_str(),
        Some("Too many requests"),
        "{:?}",
        response.errors
    );
}

/// Test that the `usernameAvailable` rate limit is keyed on the client IP, so
/// that one client can't exhaust another client's budget.
#[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
async fn test_username_available_rate_limited_per_ip(pool: PgPool) {
    setup();
    let state = TestState::from_pool(pool).await.unwrap();

    // Exhaust the burst of 5 requests for the first client
    for _ in 0..5 {
        let request = Request::post("/graphql")
            .header("sec-fetch-site", "same-origin")
            .client_ip([1, 2, 3, 4].into())
            .json(serde_json::json!({
                "query": USERNAME_AVAILABLE_QUERY,
                "variables": { "username": "eve" },
            }));
        let response = state.request(request).await;
        response.assert_status(StatusCode::OK);
        let response: GraphQLResponse = response.json();
        assert!(response.errors.is_empty(), "{:?}", response.errors);
    }

    let request = Request::post("/graphql")
        .header("sec-fetch-site", "same-origin")
        .client_ip([1, 2, 3, 4].into())
        .json(serde_json::json!({
            "query": USERNAME_AVAILABLE_QUERY,
            "variables": { "username": "eve" },
        }));
    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let response: GraphQLResponse = response.json();
    assert_eq!(
        response.errors[0]["message"].as_str(),
        Some("Too many requests"),
        "{:?}",
        response.errors
    );

    // The second client still has its own budget
    let request = Request::post("/graphql")
        .header("sec-fetch-site", "same-origin")
        .client_ip([5, 6, 7, 8].into())
        .json(serde_json::json!({
            "query": USERNAME_AVAILABLE_QUERY,
            "variables": { "username": "eve" },
        }));
    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let response: GraphQLResponse = response.json();
    assert!(response.errors.is_empty(), "{:?}", response.errors);
}

async fn start_browser_session(state: &TestState) -> (BrowserSession, CookieHelper) {
    let user = create_test_user(state, "alice").await;

    let mut repo = state.repository().await.unwrap();
    let mut rng = state.rng();
    let browser_session = repo
        .browser_session()
        .add(&mut rng, &state.clock, &user, None)
        .await
        .unwrap();
    repo.save().await.unwrap();

    let cookies = CookieHelper::new();
    cookies.import(state.cookie_jar().set_session(&browser_session));

    (browser_session, cookies)
}

fn end_browser_session_query(browser_session: &BrowserSession) -> String {
    format!(
        r#"mutation {{ endBrowserSession(input: {{ browserSessionId: "browser_session:{}" }}) {{ status }} }}"#,
        browser_session.id
    )
}

async fn assert_browser_session_active(state: &TestState, browser_session: &BrowserSession) {
    let mut repo = state.repository().await.unwrap();
    let browser_session = repo
        .browser_session()
        .lookup(browser_session.id)
        .await
        .unwrap()
        .unwrap();
    assert!(browser_session.finished_at.is_none());
}

/// Test that a cookie-authenticated GET mutation is rejected and leaves the
/// session active.
#[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
async fn test_get_mutation_rejected(pool: PgPool) {
    setup();
    let state = TestState::from_pool(pool).await.unwrap();
    let (browser_session, cookies) = start_browser_session(&state).await;

    let query: String = url::form_urlencoded::byte_serialize(
        end_browser_session_query(&browser_session).as_bytes(),
    )
    .collect();
    let request = Request::get(format!("/graphql?query={query}")).empty();
    let request = cookies.with_cookies(request);

    let response = state.request(request).await;
    response.assert_status(StatusCode::METHOD_NOT_ALLOWED);
    response.assert_header_value(hyper::header::ALLOW, "POST");

    assert_browser_session_active(&state, &browser_session).await;
}

/// Test that cookie-authenticated POST requests require
/// `Content-Type: application/json`.
#[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
async fn test_cookie_post_requires_json_content_type(pool: PgPool) {
    setup();
    let state = TestState::from_pool(pool).await.unwrap();
    let (browser_session, cookies) = start_browser_session(&state).await;

    let body =
        serde_json::json!({ "query": end_browser_session_query(&browser_session) }).to_string();

    for content_type in [
        Some("text/plain"),
        Some("application/x-www-form-urlencoded"),
        Some("multipart/form-data; boundary=foo"),
        None,
    ] {
        let mut request = Request::post("/graphql").header("sec-fetch-site", "same-origin");
        if let Some(content_type) = content_type {
            request = request.header(hyper::header::CONTENT_TYPE, content_type);
        }
        let request = cookies.with_cookies(request.body(body.clone()).unwrap());

        let response = state.request(request).await;
        response.assert_status(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }

    assert_browser_session_active(&state, &browser_session).await;
}

/// Test that cookie-authenticated POST requests require
/// `Sec-Fetch-Site: same-origin`.
#[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
async fn test_cookie_post_rejects_cross_origin(pool: PgPool) {
    setup();
    let state = TestState::from_pool(pool).await.unwrap();
    let (browser_session, cookies) = start_browser_session(&state).await;

    for sec_fetch_site in [None, Some("same-site"), Some("cross-site"), Some("none")] {
        let mut request = Request::post("/graphql");
        if let Some(sec_fetch_site) = sec_fetch_site {
            request = request.header("sec-fetch-site", sec_fetch_site);
        }
        let request = cookies.with_cookies(
            request
                .json(serde_json::json!({ "query": end_browser_session_query(&browser_session) })),
        );

        let response = state.request(request).await;
        response.assert_status(StatusCode::FORBIDDEN);
    }

    assert_browser_session_active(&state, &browser_session).await;
}

/// Test that same-origin cookie-authenticated POST requests are allowed.
#[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
async fn test_cookie_post_same_origin(pool: PgPool) {
    setup();
    let state = TestState::from_pool(pool).await.unwrap();
    let (browser_session, cookies) = start_browser_session(&state).await;

    let request = Request::post("/graphql")
        .header("sec-fetch-site", "same-origin")
        .header(
            hyper::header::CONTENT_TYPE,
            "application/json; charset=utf-8",
        )
        .body(
            serde_json::json!({ "query": end_browser_session_query(&browser_session) }).to_string(),
        )
        .unwrap();
    let request = cookies.with_cookies(request);

    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let response: GraphQLResponse = response.json();
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data["endBrowserSession"]["status"].as_str(),
        Some("ENDED")
    );
}

/// Test that CSRF checks apply to unauthenticated POST requests.
#[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
async fn test_anonymous_post_csrf_checks(pool: PgPool) {
    setup();
    let state = TestState::from_pool(pool).await.unwrap();

    let request = Request::post("/graphql")
        .header("sec-fetch-site", "same-origin")
        .header(hyper::header::CONTENT_TYPE, "text/plain")
        .body(serde_json::json!({ "query": "{ viewer { __typename } }" }).to_string())
        .unwrap();
    let response = state.request(request).await;
    response.assert_status(StatusCode::UNSUPPORTED_MEDIA_TYPE);

    for sec_fetch_site in [None, Some("cross-site")] {
        let mut request = Request::post("/graphql");
        if let Some(sec_fetch_site) = sec_fetch_site {
            request = request.header("sec-fetch-site", sec_fetch_site);
        }
        let request = request.json(serde_json::json!({ "query": "{ viewer { __typename } }" }));
        let response = state.request(request).await;
        response.assert_status(StatusCode::FORBIDDEN);
    }
}

/// Test that an invalid `Bearer` token with a session cookie returns 401
/// without executing the mutation.
#[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
async fn test_invalid_bearer_with_cookie_cannot_bypass_csrf(pool: PgPool) {
    setup();
    let state = TestState::from_pool(pool).await.unwrap();
    let (browser_session, cookies) = start_browser_session(&state).await;

    let request = Request::post("/graphql")
        .bearer("invalid-token")
        .header(hyper::header::CONTENT_TYPE, "text/plain")
        .header("sec-fetch-site", "cross-site")
        .body(
            serde_json::json!({ "query": end_browser_session_query(&browser_session) }).to_string(),
        )
        .unwrap();
    let request = cookies.with_cookies(request);

    let response = state.request(request).await;
    response.assert_status(StatusCode::UNAUTHORIZED);
    assert_browser_session_active(&state, &browser_session).await;
}

/// Test that CSRF checks are skipped for `Bearer`-authenticated requests.
#[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
async fn test_bearer_post_without_json_content_type(pool: PgPool) {
    setup();
    let state = TestState::from_pool(pool).await.unwrap();
    let client = create_test_client(&state).await;
    let user = create_test_user(&state, "alice").await;
    let token = start_oauth_session(&state, &client, &user, Scope::from_iter([GRAPHQL])).await;

    let request = Request::post("/graphql")
        .bearer(token.access_token.as_str())
        .header(hyper::header::CONTENT_TYPE, "text/plain")
        .header("sec-fetch-site", "cross-site")
        .body(serde_json::json!({ "query": "{ viewer { __typename } }" }).to_string())
        .unwrap();

    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let response: GraphQLResponse = response.json();
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(response.data["viewer"]["__typename"], "User");
}

const DEACTIVATE_USER_QUERY: &str =
    "mutation { deactivateUser(input: { hsErase: true }) { status } }";

async fn assert_user_active(state: &TestState, browser_session: &BrowserSession) {
    let mut repo = state.repository().await.unwrap();
    let user = repo
        .user()
        .lookup(browser_session.user.id)
        .await
        .unwrap()
        .unwrap();
    assert!(user.deactivated_at.is_none(), "the account was deactivated");
}

/// Test that a passwordless user cannot be deactivated via GET.
#[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
async fn test_get_deactivate_user_rejected(pool: PgPool) {
    setup();
    let state = TestState::from_pool(pool).await.unwrap();
    let (browser_session, cookies) = start_browser_session(&state).await;

    let query: String =
        url::form_urlencoded::byte_serialize(DEACTIVATE_USER_QUERY.as_bytes()).collect();
    let request = Request::get(format!("/graphql?query={query}")).empty();
    let request = cookies.with_cookies(request);

    let response = state.request(request).await;
    assert_user_active(&state, &browser_session).await;
    response.assert_status(StatusCode::METHOD_NOT_ALLOWED);
}

/// Test that a passwordless user can deactivate their account via POST.
#[sqlx::test(migrator = "mas_storage_pg::MIGRATOR")]
async fn test_deactivate_user_without_password(pool: PgPool) {
    setup();
    let state = TestState::from_pool(pool).await.unwrap();
    let (browser_session, cookies) = start_browser_session(&state).await;

    let request = Request::post("/graphql")
        .header("sec-fetch-site", "same-origin")
        .json(serde_json::json!({ "query": DEACTIVATE_USER_QUERY }));
    let request = cookies.with_cookies(request);

    let response = state.request(request).await;
    response.assert_status(StatusCode::OK);
    let response: GraphQLResponse = response.json();
    assert!(response.errors.is_empty(), "{:?}", response.errors);
    assert_eq!(
        response.data["deactivateUser"]["status"].as_str(),
        Some("DEACTIVATED")
    );

    let mut repo = state.repository().await.unwrap();
    let user = repo
        .user()
        .lookup(browser_session.user.id)
        .await
        .unwrap()
        .unwrap();
    assert!(user.deactivated_at.is_some());
}
