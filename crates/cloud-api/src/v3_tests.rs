//! Real PostgreSQL and WebSocket coverage for the v3 product surface: catalog
//! projection, device proof, invitations, grants and the relay lifecycle.
use super::*;
use crate::remote::proof_message;
use axum::{
    body::Body,
    http::{header, HeaderMap, Request},
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use better_auth::email_password::{EmailPasswordService, SignUpInput};
use ed25519_dalek::{Signer, SigningKey};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::time::Duration;
use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};
use tower::ServiceExt;

const ORIGIN: &str = "https://cloud.example.test";
const PASSWORD: &str = "test password with enough characters";

#[cfg(feature = "native-peer-acceptance")]
#[path = "remote/native_peer_acceptance.rs"]
mod native_peer_acceptance;
#[path = "remote/peer_tests.rs"]
mod peer_tests;

struct User {
    id: String,
    cookie: String,
}

struct Fixture {
    router: Router,
    pool: PgPool,
    context: AuthContext,
    users: Vec<User>,
    ws_url: String,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn fixture(users_wanted: usize) -> Fixture {
    fixture_with_peer(users_wanted, crate::remote::peers::PeerConfig::default()).await
}
async fn fixture_with_peer(users_wanted: usize, peer: crate::remote::peers::PeerConfig) -> Fixture {
    let database = crate::test_support::migrated_url();
    let adapter = Arc::new(SqlxDbAdapter::postgres(&database).await.unwrap());
    let secondary = Arc::new(SqlxSecondaryStorage::postgres(&database).await.unwrap());
    let context = AuthContext::new(
        AuthOptions {
            password_hash: crate::test_support::password_hash(),
            secret: "test-only-secret-32-bytes-long!!".into(),
            base_url: Some(BaseUrl::Static(ORIGIN.into())),
            trusted_origins: vec![ORIGIN.into()],
            ..Default::default()
        },
        adapter.clone(),
        Some(secondary.clone()),
        vec![Arc::new(better_auth::UsernamePlugin)],
    )
    .unwrap();
    adapter
        .apply_migrations(&context.migration_plan(), SqlDialect::Postgres)
        .await
        .unwrap();
    secondary.migrate().await.unwrap();
    let pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&database)
        .await
        .unwrap();
    readiness::MIGRATOR.run(&pool).await.unwrap();
    let mut users = Vec::new();
    for _ in 0..users_wanted {
        let user = EmailPasswordService::new(context.clone())
            .unwrap()
            .sign_up(
                SignUpInput {
                    email: format!("{}@example.test", uuid::Uuid::new_v4()),
                    name: "V3 Test".into(),
                    password: PASSWORD.into(),
                },
                true,
            )
            .await
            .unwrap();
        users.push(User {
            id: user.user.id,
            cookie: format!("{}={}", user.cookie.name, user.cookie.value),
        });
    }
    let router = crate::app_with_peer(
        context.clone(),
        pool.clone(),
        AuthRouter::new(context.clone()).unwrap(),
        peer,
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_url = format!(
        "ws://{}/api/v3/remote/socket",
        listener.local_addr().unwrap()
    );
    let served = router.clone();
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            served.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });
    Fixture {
        router,
        pool,
        context,
        users,
        ws_url,
        server,
    }
}

async fn call(
    f: &Fixture,
    user: Option<usize>,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, HeaderMap, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::CONTENT_TYPE, "application/json")
        .extension(axum::extract::ConnectInfo(
            "127.0.0.1:43210".parse::<std::net::SocketAddr>().unwrap(),
        ));
    if let Some(user) = user {
        request = request
            .header(header::COOKIE, &f.users[user].cookie)
            .header(header::ORIGIN, ORIGIN);
    }
    let body = body.map(|b| b.to_string()).unwrap_or_default();
    let response = f
        .router
        .clone()
        .oneshot(request.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, headers, value)
}

fn key() -> SigningKey {
    SigningKey::from_bytes(&rand::random::<[u8; 32]>())
}

fn public(key: &SigningKey) -> String {
    URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes())
}

fn sign(key: &SigningKey, purpose: &str, challenge: &Value) -> String {
    let nonce = URL_SAFE_NO_PAD
        .decode(challenge["nonce"].as_str().unwrap())
        .unwrap();
    let digest = challenge["bindingSha256"].as_str().unwrap();
    let message = proof_message(purpose, &nonce, digest);
    URL_SAFE_NO_PAD.encode(key.sign(&message).to_bytes())
}

/// Enrolls a device after the caller proves possession of its key.
async fn enroll(
    f: &Fixture,
    user: usize,
    label: &str,
    kind: &str,
    host: Option<&str>,
    key: &SigningKey,
) -> Value {
    let mut binding = json!({"label": label, "kind": kind, "publicKey": public(key)});
    if let Some(host) = host {
        binding["hostId"] = json!(host);
    }
    let (status, _, challenge) = call(
        f,
        Some(user),
        "POST",
        "/api/v3/remote/challenges",
        Some(json!({"purpose": "enroll", "binding": binding.clone()})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{challenge}");
    let signature = sign(key, "enroll", &challenge);
    let (status, _, device) = call(
        f,
        Some(user),
        "POST",
        "/api/v3/remote/devices",
        Some(json!({"challengeId": challenge["id"], "binding": binding, "signature": signature})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{device}");
    device
}

/// Obtains a connection ticket for one exact (host, device, role) binding.
async fn ticket(
    f: &Fixture,
    user: usize,
    host: &str,
    device: &str,
    role: &str,
    key: &SigningKey,
) -> (StatusCode, Value) {
    let binding = json!({"hostId": host, "deviceId": device, "role": role});
    let (status, _, challenge) = call(
        f,
        Some(user),
        "POST",
        "/api/v3/remote/challenges",
        Some(json!({"purpose": "ticket", "binding": binding.clone()})),
    )
    .await;
    if status != StatusCode::CREATED {
        return (status, challenge);
    }
    let signature = sign(key, "ticket", &challenge);
    let (status, _, body) = call(
        f,
        Some(user),
        "POST",
        "/api/v3/remote/tickets",
        Some(json!({"challengeId": challenge["id"], "binding": binding, "signature": signature})),
    )
    .await;
    (status, body)
}

async fn seed_published(pool: &PgPool, owner: &str, kind: &str, title: &str) -> uuid::Uuid {
    let id = uuid::Uuid::new_v4();
    let slug = format!("s{}", id.simple());
    sqlx::query(
        "INSERT INTO cloud_library_documents(id,owner_user_id,kind,slug) VALUES($1,$2,$3,$4)",
    )
    .bind(id)
    .bind(owner)
    .bind(kind)
    .bind(&slug)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO cloud_library_versions(document_id,revision,title,document,sha256,status) VALUES($1,1,$2,$3,$4,'published')")
        .bind(id)
        .bind(title)
        .bind(json!({"title": title, "description": format!("About {title}")}))
        .bind("a".repeat(64))
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("UPDATE cloud_library_documents SET published_revision=1 WHERE id=$1")
        .bind(id)
        .execute(pool)
        .await
        .unwrap();
    id
}

async fn next_frame(ws: &mut WsStream, kind: &str) -> Value {
    let mut skipped = Vec::new();
    loop {
        let message = tokio::time::timeout(Duration::from_secs(10), ws.next())
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for {kind}; skipped frames: {skipped:?}"))
            .expect("socket closed")
            .expect("socket error");
        if let Message::Text(text) = message {
            let value: Value = serde_json::from_str(text.as_str()).unwrap();
            if value["type"] == kind {
                return value;
            }
            skipped.push(text.to_string());
        }
    }
}

type WsStream =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn connect(f: &Fixture, ticket: &str) -> (WsStream, Value) {
    let (mut ws, _) = tokio_tungstenite::connect_async(&f.ws_url).await.unwrap();
    ws.send(Message::Text(
        json!({"type": "auth", "ticket": ticket}).to_string().into(),
    ))
    .await
    .unwrap();
    let ready = next_frame(&mut ws, "ready").await;
    (ws, ready)
}

async fn send(ws: &mut WsStream, value: Value) {
    ws.send(Message::Text(value.to_string().into()))
        .await
        .unwrap();
}

fn millis_from_now(ms: i64) -> i64 {
    chrono::Utc::now().timestamp_millis() + ms
}

#[tokio::test]
#[ignore = "requires a dedicated PostgreSQL database in CLOUD_TEST_DATABASE_URL"]
async fn errors_use_the_envelope_and_capabilities_stay_additive() {
    let _env = crate::test_support::integration_env().await;
    let f = fixture(1).await;
    let (status, headers, capabilities) = call(&f, None, "GET", "/api/v2/capabilities", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        capabilities["apiVersion"], 2,
        "v2 fields keep their meaning"
    );
    assert_eq!(capabilities["presentationCatalog"]["apiVersion"], 3);
    assert_eq!(capabilities["remoteControl"]["supported"], true);
    assert_eq!(
        capabilities["remoteControl"]["rtcSignaling"]["supported"],
        true
    );
    assert_eq!(
        capabilities["remoteControl"]["rtcSignaling"]["negotiationSeconds"],
        60
    );
    assert_eq!(
        capabilities["remoteControl"]["rtcSignaling"]["applicationRelay"]["supported"],
        true
    );
    assert_eq!(
        capabilities["remoteControl"]["rtcSignaling"]["applicationRelay"]["encryption"],
        "mutual-tls-1.3"
    );
    assert_eq!(capabilities["integrations"]["providers"], 0);
    assert!(
        headers.get("x-request-id").is_none(),
        "v2 responses are unchanged"
    );

    let (status, headers, body) = call(
        &f,
        None,
        "GET",
        "/api/v3/catalog/items/plugin/absent.plugin",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["code"], "notFound");
    assert_eq!(body["retryable"], false);
    let request_id = headers.get("x-request-id").unwrap().to_str().unwrap();
    assert_eq!(
        body["requestId"], request_id,
        "the header and envelope share one id"
    );

    let (status, _, body) = call(&f, None, "GET", "/api/v3/library/items", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["code"], "unauthorized");
    assert!(body["requestId"].as_str().is_some_and(|id| !id.is_empty()));
}

#[tokio::test]
#[ignore = "requires a dedicated PostgreSQL database in CLOUD_TEST_DATABASE_URL"]
async fn catalog_lists_published_documents_with_cursors_bound_to_their_query() {
    let f = fixture(1).await;
    let owner = f.users[0].id.clone();
    // A per-run token isolates this test from documents other tests leave in the shared database.
    let token = uuid::Uuid::new_v4().simple().to_string();
    let alpha = seed_published(
        &f.pool,
        &owner,
        "template",
        &format!("{token} alpha gift rule"),
    )
    .await;
    let beta = seed_published(
        &f.pool,
        &owner,
        "template",
        &format!("{token} beta gift rule"),
    )
    .await;
    let profile = seed_published(
        &f.pool,
        &owner,
        "profile",
        &format!("{token} gamma profile"),
    )
    .await;
    // Unpublished revisions never appear in the public catalog.
    let draft = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO cloud_library_documents(id,owner_user_id,kind,slug) VALUES($1,$2,'template',$3)")
        .bind(draft)
        .bind(&owner)
        .bind(format!("d{}", draft.simple()))
        .execute(&f.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO cloud_library_versions(document_id,revision,title,document,sha256,status) VALUES($1,1,$2,'{}'::jsonb,$3,'draft')")
        .bind(draft)
        .bind(format!("{token} draft rule"))
        .bind("b".repeat(64))
        .execute(&f.pool)
        .await
        .unwrap();

    let search = format!("/api/v3/catalog/items?kind=template&q={token}&limit=1");
    let (status, _, first) = call(&f, None, "GET", &search, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(first["items"].as_array().unwrap().len(), 1);
    let cursor = first["nextCursor"]
        .as_str()
        .expect("a second page exists")
        .to_owned();
    let (status, _, second) =
        call(&f, None, "GET", &format!("{search}&cursor={cursor}"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(second["items"].as_array().unwrap().len(), 1);
    assert!(
        second["nextCursor"].is_null(),
        "exactly two published templates match this token"
    );

    let mut seen: Vec<String> = Vec::new();
    for item in first["items"]
        .as_array()
        .unwrap()
        .iter()
        .chain(second["items"].as_array().unwrap())
    {
        seen.push(item["identity"]["id"].as_str().unwrap().to_owned());
    }
    seen.sort();
    let mut expected = vec![alpha.to_string(), beta.to_string()];
    expected.sort();
    assert_eq!(
        seen, expected,
        "the draft never appears and both published templates do"
    );

    let (status, _, body) = call(
        &f,
        None,
        "GET",
        &format!("/api/v3/catalog/items?kind=template&q=beta&limit=1&cursor={cursor}"),
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a cursor cannot be reused for another query: {body}"
    );
    assert_eq!(body["code"], "invalidRequest");

    let (_, _, profiles) = call(
        &f,
        None,
        "GET",
        &format!("/api/v3/catalog/items?kind=profile&q={token}"),
        None,
    )
    .await;
    assert_eq!(profiles["items"].as_array().unwrap().len(), 1);
    assert_eq!(profiles["items"][0]["identity"]["id"], profile.to_string());
    assert_eq!(
        profiles["items"][0]["presentation"]["summary"],
        format!("About {token} gamma profile")
    );

    let (status, _, _) = call(&f, None, "GET", "/api/v3/catalog/items?bogus=1", None).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "unknown query keys are refused"
    );

    let (_, _, owned) = call(&f, Some(0), "GET", "/api/v3/library/items?limit=50", None).await;
    assert_eq!(
        owned["items"].as_array().unwrap().len(),
        4,
        "owners see drafts too"
    );
}

#[tokio::test]
#[ignore = "requires a dedicated PostgreSQL database in CLOUD_TEST_DATABASE_URL"]
async fn device_proof_and_invitations_are_single_use_and_bound() {
    let f = fixture(2).await;
    let host_owner = 0;
    let guest = 1;
    let (status, _, host) = call(
        &f,
        Some(host_owner),
        "POST",
        "/api/v3/remote/hosts",
        Some(json!({"name": "Desk PC", "protocolVersion": 1})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{host}");
    let host_id = host["id"].as_str().unwrap().to_owned();
    assert_eq!(
        call(
            &f,
            Some(host_owner),
            "POST",
            "/api/v3/remote/hosts",
            Some(json!({"name": "X", "protocolVersion": 9}))
        )
        .await
        .0,
        StatusCode::NOT_IMPLEMENTED
    );

    // A signature from a different key must not enroll the device.
    let real = key();
    let forged = key();
    let binding = json!({"label": "Controller", "kind": "controller", "publicKey": public(&real)});
    let (_, _, challenge) = call(
        &f,
        Some(guest),
        "POST",
        "/api/v3/remote/challenges",
        Some(json!({"purpose": "enroll", "binding": binding.clone()})),
    )
    .await;
    let bad = sign(&forged, "enroll", &challenge);
    let (status, _, body) = call(
        &f,
        Some(guest),
        "POST",
        "/api/v3/remote/devices",
        Some(json!({"challengeId": challenge["id"], "binding": binding.clone(), "signature": bad})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    // A failed proof rolls back and leaves the challenge unconsumed, so the right key still enrolls once.
    let good = sign(&real, "enroll", &challenge);
    let (status, _, _) = call(&f, Some(guest), "POST", "/api/v3/remote/devices", Some(json!({"challengeId": challenge["id"], "binding": binding.clone(), "signature": good.clone()}))).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _, _) = call(
        &f,
        Some(guest),
        "POST",
        "/api/v3/remote/devices",
        Some(json!({"challengeId": challenge["id"], "binding": binding, "signature": good})),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::GONE,
        "a spent challenge cannot enroll twice"
    );

    let controller = enroll(&f, guest, "Phone", "controller", None, &key()).await;
    let host_key = key();
    let host_device = enroll(
        &f,
        host_owner,
        "Desk host",
        "host",
        Some(&host_id),
        &host_key,
    )
    .await;
    assert_eq!(host_device["kind"], "host");

    // Invitation: the secret is returned once, and only one redemption can consume it.
    let (status, _, invitation) = call(
        &f,
        Some(host_owner),
        "POST",
        &format!("/api/v3/remote/hosts/{host_id}/invitations"),
        Some(json!({"requestedRole": "moderator", "ttlSeconds": 600})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{invitation}");
    let token = invitation["token"].as_str().unwrap().to_owned();
    let (_, _, listed) = call(
        &f,
        Some(host_owner),
        "GET",
        &format!("/api/v3/remote/hosts/{host_id}/invitations"),
        None,
    )
    .await;
    assert!(
        listed["items"][0].get("token").is_none(),
        "listing never reveals secrets"
    );
    let (status, _, redeemed) = call(
        &f,
        Some(guest),
        "POST",
        "/api/v3/remote/invitations/redeem",
        Some(json!({"token": token, "deviceId": controller["id"]})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{redeemed}");
    assert_eq!(redeemed["status"], "pending", "redeeming never approves");
    let (status, _, _) = call(
        &f,
        Some(guest),
        "POST",
        "/api/v3/remote/invitations/redeem",
        Some(json!({"token": token, "deviceId": controller["id"]})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "single use");

    // Unknown tokens are reported as not found, never as a different state.
    let (status, _, _) = call(
        &f,
        Some(host_owner),
        "POST",
        &format!("/api/v3/remote/hosts/{host_id}/invitations"),
        Some(json!({"requestedRole": "observer"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _, body) = call(
        &f,
        Some(guest),
        "POST",
        "/api/v3/remote/invitations/redeem",
        Some(json!({"token": "not-a-token", "deviceId": controller["id"]})),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");

    // Another account cannot read this team's requests or grants.
    let (status, _, _) = call(
        &f,
        Some(guest),
        "GET",
        &format!("/api/v3/remote/hosts/{host_id}/grants"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Approving creates a grant that is not operational until the host confirms it.
    let (_, _, requests) = call(
        &f,
        Some(host_owner),
        "GET",
        &format!("/api/v3/remote/hosts/{host_id}/requests"),
        None,
    )
    .await;
    let request_id = requests["items"][0]["id"].as_str().unwrap().to_owned();
    let (status, _, decided) = call(
        &f,
        Some(host_owner),
        "POST",
        &format!("/api/v3/remote/hosts/{host_id}/requests/{request_id}/decision"),
        Some(json!({"decision": "approve"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{decided}");
    assert_eq!(decided["grant"]["status"], "pendingHost");
    let (status, _, body) = call(&f, Some(guest), "POST", "/api/v3/remote/tickets", None).await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "tickets need a proof, not an empty body: {body}"
    );
    let (status, body) = ticket(
        &f,
        guest,
        &host_id,
        controller["id"].as_str().unwrap(),
        "controller",
        &key(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a controller ticket needs an active grant and the matching key: {body}"
    );
}

#[tokio::test]
#[ignore = "requires a dedicated PostgreSQL database in CLOUD_TEST_DATABASE_URL"]
async fn relay_routes_commands_through_confirmed_grants_and_closes_on_revocation() {
    let f = fixture(2).await;
    let (host_owner, guest) = (0, 1);
    let (_, _, host) = call(
        &f,
        Some(host_owner),
        "POST",
        "/api/v3/remote/hosts",
        Some(json!({"name": "Desk PC", "protocolVersion": 1})),
    )
    .await;
    let host_id = host["id"].as_str().unwrap().to_owned();
    let host_key = key();
    let host_device = enroll(
        &f,
        host_owner,
        "Desk host",
        "host",
        Some(&host_id),
        &host_key,
    )
    .await;
    let host_device_id = host_device["id"].as_str().unwrap().to_owned();
    let controller_key = key();
    let controller = enroll(&f, guest, "Phone", "controller", None, &controller_key).await;
    let controller_id = controller["id"].as_str().unwrap().to_owned();

    let (_, _, invitation) = call(
        &f,
        Some(host_owner),
        "POST",
        &format!("/api/v3/remote/hosts/{host_id}/invitations"),
        Some(json!({"requestedRole": "moderator"})),
    )
    .await;
    let token = invitation["token"].as_str().unwrap().to_owned();
    call(
        &f,
        Some(guest),
        "POST",
        "/api/v3/remote/invitations/redeem",
        Some(json!({"token": token, "deviceId": controller_id})),
    )
    .await;
    let (_, _, requests) = call(
        &f,
        Some(host_owner),
        "GET",
        &format!("/api/v3/remote/hosts/{host_id}/requests"),
        None,
    )
    .await;
    let request_id = requests["items"][0]["id"].as_str().unwrap().to_owned();
    let (_, _, decided) = call(
        &f,
        Some(host_owner),
        "POST",
        &format!("/api/v3/remote/hosts/{host_id}/requests/{request_id}/decision"),
        Some(json!({"decision": "approve"})),
    )
    .await;
    let grant_id = decided["grant"]["id"].as_str().unwrap().to_owned();

    // The host connects with its own ticket and confirms the exact revision it persisted.
    let (status, host_ticket) =
        ticket(&f, host_owner, &host_id, &host_device_id, "host", &host_key).await;
    assert_eq!(status, StatusCode::CREATED, "{host_ticket}");
    let (mut host_ws, ready) = connect(&f, host_ticket["ticket"].as_str().unwrap()).await;
    assert_eq!(ready["role"], "host");
    let (mut replay_ws, _) = tokio_tungstenite::connect_async(&f.ws_url).await.unwrap();
    replay_ws
        .send(Message::Text(
            json!({"type": "auth", "ticket": host_ticket["ticket"]})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    let refused = next_frame(&mut replay_ws, "error").await;
    assert_eq!(
        refused["code"], "ticketInvalid",
        "a spent ticket never reaches ready"
    );
    send(
        &mut host_ws,
        json!({"type": "grant.confirmed", "grantId": grant_id, "revision": 1}),
    )
    .await;
    next_frame(&mut host_ws, "ack").await;

    // The approved controller now opens a session and sends an admitted command.
    let (status, control_ticket) = ticket(
        &f,
        guest,
        &host_id,
        &controller_id,
        "controller",
        &controller_key,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{control_ticket}");
    let (mut control_ws, ready) = connect(&f, control_ticket["ticket"].as_str().unwrap()).await;
    assert_eq!(ready["role"], "controller");
    assert_eq!(ready["grantRevision"], 1);
    let command = json!({"type": "command", "commandId": "cmd-00000001", "operation": "points.adjust", "args": {"viewer": "v1", "delta": 5}, "policyRevision": 1, "expiresAt": millis_from_now(30_000)});
    send(&mut control_ws, command.clone()).await;
    assert_eq!(
        next_frame(&mut control_ws, "command.accepted").await["commandId"],
        "cmd-00000001"
    );
    let forwarded = next_frame(&mut host_ws, "command").await;
    assert_eq!(forwarded["operation"], "points.adjust");
    assert_eq!(forwarded["args"]["delta"], 5);
    send(
        &mut host_ws,
        json!({"type": "result", "commandId": "cmd-00000001", "status": "running"}),
    )
    .await;
    assert_eq!(
        next_frame(&mut control_ws, "result").await["status"],
        "running"
    );
    send(&mut host_ws, json!({"type": "result", "commandId": "cmd-00000001", "status": "completed", "result": {"ok": true}})).await;
    let done = next_frame(&mut control_ws, "result").await;
    assert_eq!(done["status"], "completed");
    assert_eq!(done["result"]["ok"], true);

    // The same id replays its receipt; the same id with another body is refused.
    send(&mut control_ws, command.clone()).await;
    assert_eq!(
        next_frame(&mut control_ws, "command.status").await["status"],
        "completed"
    );
    let mut other = command.clone();
    other["args"] = json!({"viewer": "v2", "delta": 5});
    send(&mut control_ws, other).await;
    assert_eq!(
        next_frame(&mut control_ws, "command.rejected").await["code"],
        "conflict"
    );

    // Stale revisions and expired lifetimes are refused before reaching the host.
    send(&mut control_ws, json!({"type": "command", "commandId": "cmd-00000002", "operation": "live.status", "args": {}, "policyRevision": 9, "expiresAt": millis_from_now(30_000)})).await;
    assert_eq!(
        next_frame(&mut control_ws, "command.rejected").await["code"],
        "stale"
    );
    send(&mut control_ws, json!({"type": "command", "commandId": "cmd-00000003", "operation": "live.status", "args": {}, "policyRevision": 1, "expiresAt": millis_from_now(-1_000)})).await;
    assert_eq!(
        next_frame(&mut control_ws, "command.rejected").await["code"],
        "expired"
    );

    // Editing the grant closes the open session and makes the new revision wait for the host.
    let (status, _, edited) = call(
        &f,
        Some(host_owner),
        "PATCH",
        &format!("/api/v3/remote/hosts/{host_id}/grants/{grant_id}"),
        Some(json!({"role": "observer", "expectedRevision": 1})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{edited}");
    assert_eq!(edited["status"], "pendingHost");
    assert_eq!(
        next_frame(&mut control_ws, "closed").await["reason"],
        "grantChanged"
    );
    send(
        &mut host_ws,
        json!({"type": "grant.confirmed", "grantId": grant_id, "revision": 2}),
    )
    .await;
    next_frame(&mut host_ws, "ack").await;
    let (status, observer_ticket) = ticket(
        &f,
        guest,
        &host_id,
        &controller_id,
        "controller",
        &controller_key,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{observer_ticket}");
    let (mut observer_ws, ready) = connect(&f, observer_ticket["ticket"].as_str().unwrap()).await;
    assert_eq!(ready["grantRevision"], 2);
    send(&mut observer_ws, json!({"type": "command", "commandId": "cmd-00000004", "operation": "points.adjust", "args": {"viewer": "v1", "delta": 1}, "policyRevision": 2, "expiresAt": millis_from_now(30_000)})).await;
    assert_eq!(
        next_frame(&mut observer_ws, "command.rejected").await["code"],
        "forbidden",
        "an observer cannot adjust points"
    );
    send(&mut observer_ws, json!({"type": "command", "commandId": "cmd-00000005", "operation": "live.status", "args": {}, "policyRevision": 2, "expiresAt": millis_from_now(30_000)})).await;
    assert_eq!(
        next_frame(&mut observer_ws, "command.accepted").await["commandId"],
        "cmd-00000005"
    );
    next_frame(&mut host_ws, "command").await;

    // Revoking closes every link. The host loses its in-flight command as unknown, never resent.
    let (status, _, revoked) = call(
        &f,
        Some(host_owner),
        "POST",
        &format!("/api/v3/remote/hosts/{host_id}/grants/{grant_id}/revoke"),
        Some(json!({"expectedRevision": 2})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{revoked}");
    assert_eq!(
        next_frame(&mut observer_ws, "closed").await["reason"],
        "grantRevoked"
    );
    let (status, _, _) = call(
        &f,
        Some(host_owner),
        "POST",
        &format!("/api/v3/remote/hosts/{host_id}/grants/{grant_id}/revoke"),
        Some(json!({"expectedRevision": 99})),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "revoking an already revoked grant is idempotent"
    );

    let (status, _) = ticket(
        &f,
        guest,
        &host_id,
        &controller_id,
        "controller",
        &controller_key,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "a revoked grant issues no new tickets"
    );

    drop(host_ws);
    // The server handles the disconnect asynchronously; poll the receipt until it settles.
    let mut status_body = Value::Null;
    for _ in 0..100 {
        let (_, _, body) = call(
            &f,
            Some(guest),
            "GET",
            &format!("/api/v3/remote/hosts/{host_id}/commands/cmd-00000005"),
            None,
        )
        .await;
        status_body = body;
        if status_body["status"] == "unknown" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(status_body["status"], "unknown", "{status_body}");
    assert_eq!(status_body["code"], "hostDisconnected");
}

#[tokio::test]
#[ignore = "requires a dedicated PostgreSQL database in CLOUD_TEST_DATABASE_URL"]
async fn socket_refuses_untrusted_origins_and_integrations_publish_no_provider() {
    let _env = crate::test_support::integration_env().await;
    let f = fixture(1).await;
    let addr = f
        .ws_url
        .trim_start_matches("ws://")
        .split('/')
        .next()
        .unwrap()
        .to_owned();
    let mut request = format!("ws://{addr}/api/v3/remote/socket")
        .into_client_request()
        .unwrap();
    request
        .headers_mut()
        .insert("origin", "https://evil.example".parse().unwrap());
    let error = tokio_tungstenite::connect_async(request)
        .await
        .expect_err("untrusted origin");
    assert!(error.to_string().contains("403"), "{error}");

    let (status, _, providers) =
        call(&f, None, "GET", "/api/v3/integrations/providers", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(providers["providers"].as_array().unwrap().len(), 0);
    let (status, _, body) = call(
        &f,
        Some(0),
        "POST",
        "/api/v3/integrations/obs/connect",
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
    assert_eq!(body["code"], "unsupported");
}

#[tokio::test]
#[ignore = "requires a dedicated PostgreSQL database in CLOUD_TEST_DATABASE_URL"]
async fn expiry_sweep_expires_accepted_receipts_and_keeps_running_ones_in_flight() {
    let f = fixture(1).await;
    let owner = f.users[0].id.clone();
    let host = uuid::Uuid::new_v4();
    let host_device = uuid::Uuid::new_v4();
    let controller = uuid::Uuid::new_v4();
    let grant = uuid::Uuid::new_v4();
    let session = uuid::Uuid::new_v4();
    sqlx::query("INSERT INTO cloud_remote_hosts(id,owner_user_id,name,protocol_version) VALUES($1,$2,'Sweep PC',1)")
        .bind(host)
        .bind(&owner)
        .execute(&f.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO cloud_remote_devices(id,owner_user_id,label,kind,host_id,public_key) VALUES($1,$2,'host','host',$3,$4)")
        .bind(host_device)
        .bind(&owner)
        .bind(host)
        .bind(rand::random::<[u8; 32]>().to_vec())
        .execute(&f.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO cloud_remote_devices(id,owner_user_id,label,kind,public_key) VALUES($1,$2,'phone','controller',$3)")
        .bind(controller)
        .bind(&owner)
        .bind(rand::random::<[u8; 32]>().to_vec())
        .execute(&f.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO cloud_remote_grants(id,host_id,device_id,requester_user_id,role,policy,status,revision,confirmed_revision) VALUES($1,$2,$3,$4,'observer','{}','active',1,1)")
        .bind(grant)
        .bind(host)
        .bind(controller)
        .bind(&owner)
        .execute(&f.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO cloud_remote_sessions(id,host_id,grant_id,device_id,grant_revision) VALUES($1,$2,$3,$4,1)")
        .bind(session)
        .bind(host)
        .bind(grant)
        .bind(controller)
        .execute(&f.pool)
        .await
        .unwrap();
    let digest = "c".repeat(64);
    for (command, status) in [("sweep-accepted", "accepted"), ("sweep-running", "running")] {
        sqlx::query("INSERT INTO cloud_remote_commands(host_id,command_id,session_id,operation,args_sha256,status,expires_at) VALUES($1,$2,$3,'live.status',$4,$5,now() - interval '1 second')")
            .bind(host)
            .bind(command)
            .bind(session)
            .bind(&digest)
            .bind(status)
            .execute(&f.pool)
            .await
            .unwrap();
    }
    let hub = crate::remote::relay::Hub::new("expiry-test");
    crate::remote::relay::expire_stale(&f.pool, &hub).await;
    let state_of = |command: &'static str| {
        let pool = f.pool.clone();
        async move {
            sqlx::query_scalar::<_, String>(
                "SELECT status FROM cloud_remote_commands WHERE host_id=$1 AND command_id=$2",
            )
            .bind(host)
            .bind(command)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    assert_eq!(state_of("sweep-accepted").await, "expired");
    assert_eq!(
        state_of("sweep-running").await,
        "running",
        "the host may still be executing it"
    );
}

fn tiny_png(width: u32, height: u32) -> Vec<u8> {
    let mut bytes = b"\x89PNG\r\n\x1a\n".to_vec();
    bytes.extend_from_slice(&13u32.to_be_bytes());
    bytes.extend_from_slice(b"IHDR");
    bytes.extend_from_slice(&width.to_be_bytes());
    bytes.extend_from_slice(&height.to_be_bytes());
    bytes.extend_from_slice(&[8, 6, 0, 0, 0, 0, 0, 0, 0]);
    bytes
}

async fn call_raw(
    f: &Fixture,
    user: usize,
    method: &str,
    path: &str,
    body: Vec<u8>,
    content_type: &str,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::COOKIE, &f.users[user].cookie)
        .header(header::ORIGIN, ORIGIN)
        .body(Body::from(body))
        .unwrap();
    let response = f.router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap()
        .to_vec();
    (status, headers, bytes)
}

#[tokio::test]
#[ignore = "requires a dedicated PostgreSQL database in CLOUD_TEST_DATABASE_URL"]
async fn assets_overlays_and_packages_are_owned_validated_and_preflighted() {
    let f = fixture(2).await;
    let (owner, other) = (0, 1);

    // Assets: only verified rasters are stored, duplicates return the same id, reads stay with the owner.
    let icon = tiny_png(64, 64);
    let (status, _, body) = call_raw(
        &f,
        owner,
        "POST",
        "/api/v3/assets",
        icon.clone(),
        "image/png",
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&body)
    );
    let uploaded: Value = serde_json::from_slice(&body).unwrap();
    let asset = uploaded["id"].as_str().unwrap().to_owned();
    assert_eq!(uploaded["mime"], "image/png");
    let (status, _, again) = call_raw(&f, owner, "POST", "/api/v3/assets", icon, "image/png").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&again).unwrap()["id"],
        asset.as_str()
    );
    let (status, _, _) = call_raw(
        &f,
        owner,
        "POST",
        "/api/v3/assets",
        b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>".to_vec(),
        "image/svg+xml",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "SVG is never admitted");
    let (status, headers, bytes) = call_raw(
        &f,
        owner,
        "GET",
        &format!("/api/v3/assets/{asset}"),
        Vec::new(),
        "application/octet-stream",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get("content-type").unwrap(), "image/png");
    assert_eq!(headers.get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(bytes.len(), tiny_png(64, 64).len());
    let (status, _, _) = call_raw(
        &f,
        other,
        "GET",
        &format!("/api/v3/assets/{asset}"),
        Vec::new(),
        "application/octet-stream",
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "another account cannot read the asset"
    );

    // Widget backups: a title, a closed behavior and a template source;
    // stale revisions conflict, and each account owns its own backups.
    let overlay = json!({
        "title": "Gift alert",
        "behavior": {"type": "gift-combo", "visibleMs": 4000, "comboTimeoutMs": 8000, "minDiamonds": 1},
        "template": "<template><p>{{ name }} sent {{ gift }}</p></template>"
    });
    let (status, _, created) = call(
        &f,
        Some(owner),
        "POST",
        "/api/v3/overlays",
        Some(json!({"document": overlay.clone()})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let overlay_id = created["id"].as_str().unwrap().to_owned();
    let (status, _, foreign) = call(
        &f,
        Some(other),
        "POST",
        "/api/v3/overlays",
        Some(json!({"document": overlay.clone()})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{foreign}");
    assert_ne!(
        foreign["id"], overlay_id,
        "each account owns its own backup row"
    );
    let (status, _, stale) = call(
        &f,
        Some(owner),
        "POST",
        &format!("/api/v3/overlays/{overlay_id}/revisions"),
        Some(json!({"document": overlay.clone(), "expectedRevision": 7})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{stale}");
    let mut revised = overlay.clone();
    revised["title"] = json!("Gift alert v2");
    let (status, _, next) = call(
        &f,
        Some(owner),
        "POST",
        &format!("/api/v3/overlays/{overlay_id}/revisions"),
        Some(json!({"document": revised, "expectedRevision": 1})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{next}");
    assert_eq!(next["revision"], 2);
    let (status, _, _) = call(
        &f,
        Some(other),
        "GET",
        &format!("/api/v3/overlays/{overlay_id}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Packages pin the current overlay revision; revising the overlay afterwards blocks application in preflight.
    let (status, _, package) = call(
        &f,
        Some(owner),
        "POST",
        "/api/v3/packages",
        Some(json!({
            "title": "Gift pack",
            "items": [{"kind": "overlay", "id": overlay_id, "revision": 2, "required": true}]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{package}");
    let package_id = package["id"].as_str().unwrap().to_owned();
    let (status, _, ready) = call(
        &f,
        Some(owner),
        "GET",
        &format!("/api/v3/packages/{package_id}/preflight"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ready["canApply"], true, "{ready}");
    assert_eq!(ready["applyMode"], "clientJournal");
    let (status, _, _) = call(
        &f,
        Some(owner),
        "POST",
        "/api/v3/packages",
        Some(json!({
            "title": "Stale pin",
            "items": [{"kind": "overlay", "id": overlay_id, "revision": 1, "required": true}]
        })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "pinning an old revision is refused at creation"
    );
    let (status, _, _) = call(
        &f,
        Some(owner),
        "POST",
        "/api/v3/packages",
        Some(json!({
            "title": "Plugin pin",
            "items": [{"kind": "plugin", "id": "acme.absent", "version": "1.0.0", "required": true}]
        })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "a plugin absent from the active generation is not pinned"
    );

    let mut second = revised.clone();
    second["title"] = json!("Gift alert v3");
    let (status, _, _) = call(
        &f,
        Some(owner),
        "POST",
        &format!("/api/v3/overlays/{overlay_id}/revisions"),
        Some(json!({"document": second, "expectedRevision": 2})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, _, drifted) = call(
        &f,
        Some(owner),
        "GET",
        &format!("/api/v3/packages/{package_id}/preflight"),
        None,
    )
    .await;
    assert_eq!(drifted["canApply"], false, "{drifted}");
    assert_eq!(drifted["blocking"][0]["status"], "revisionChanged");
    assert_eq!(drifted["items"][0]["activation"], "disabledUntilExplicit");
}

/// Starts a second relay node on the same database and auth context. Each app
/// instance owns its hub and node id, like two replicas behind one origin.
async fn second_node(f: &Fixture) -> (String, tokio::task::JoinHandle<()>) {
    let router = app(
        f.context.clone(),
        f.pool.clone(),
        AuthRouter::new(f.context.clone()).unwrap(),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "ws://{}/api/v3/remote/socket",
        listener.local_addr().unwrap()
    );
    let handle = tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });
    (url, handle)
}

async fn connect_at(url: &str, ticket: &str) -> (WsStream, Value) {
    let (mut ws, _) = tokio_tungstenite::connect_async(url).await.unwrap();
    ws.send(Message::Text(
        json!({"type": "auth", "ticket": ticket}).to_string().into(),
    ))
    .await
    .unwrap();
    let ready = next_frame(&mut ws, "ready").await;
    (ws, ready)
}

#[tokio::test]
#[ignore = "requires a dedicated PostgreSQL database in CLOUD_TEST_DATABASE_URL"]
async fn commands_cross_relay_nodes_through_the_coordinated_queue() {
    let f = fixture(2).await;
    let (host_owner, guest) = (0, 1);
    let (node_b, node_b_server) = second_node(&f).await;
    let (_, _, host) = call(
        &f,
        Some(host_owner),
        "POST",
        "/api/v3/remote/hosts",
        Some(json!({"name": "Desk PC", "protocolVersion": 1})),
    )
    .await;
    let host_id = host["id"].as_str().unwrap().to_owned();
    let host_key = key();
    let host_device = enroll(
        &f,
        host_owner,
        "Desk host",
        "host",
        Some(&host_id),
        &host_key,
    )
    .await;
    let host_device_id = host_device["id"].as_str().unwrap().to_owned();
    let controller_key = key();
    let controller = enroll(&f, guest, "Phone", "controller", None, &controller_key).await;
    let controller_id = controller["id"].as_str().unwrap().to_owned();
    let (_, _, invitation) = call(
        &f,
        Some(host_owner),
        "POST",
        &format!("/api/v3/remote/hosts/{host_id}/invitations"),
        Some(json!({"requestedRole": "observer"})),
    )
    .await;
    let token = invitation["token"].as_str().unwrap().to_owned();
    call(
        &f,
        Some(guest),
        "POST",
        "/api/v3/remote/invitations/redeem",
        Some(json!({"token": token, "deviceId": controller_id})),
    )
    .await;
    let (_, _, requests) = call(
        &f,
        Some(host_owner),
        "GET",
        &format!("/api/v3/remote/hosts/{host_id}/requests"),
        None,
    )
    .await;
    let request_id = requests["items"][0]["id"].as_str().unwrap().to_owned();
    let (_, _, decided) = call(
        &f,
        Some(host_owner),
        "POST",
        &format!("/api/v3/remote/hosts/{host_id}/requests/{request_id}/decision"),
        Some(json!({"decision": "approve"})),
    )
    .await;
    let grant_id = decided["grant"]["id"].as_str().unwrap().to_owned();

    // The host connects to node A (the first server), the controller to node B.
    let (status, host_ticket) =
        ticket(&f, host_owner, &host_id, &host_device_id, "host", &host_key).await;
    assert_eq!(status, StatusCode::CREATED, "{host_ticket}");
    let (mut host_ws, ready) = connect(&f, host_ticket["ticket"].as_str().unwrap()).await;
    assert_eq!(ready["role"], "host");
    send(
        &mut host_ws,
        json!({"type": "grant.confirmed", "grantId": grant_id, "revision": 1}),
    )
    .await;
    next_frame(&mut host_ws, "ack").await;
    let (status, control_ticket) = ticket(
        &f,
        guest,
        &host_id,
        &controller_id,
        "controller",
        &controller_key,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{control_ticket}");
    let (mut control_ws, ready) =
        connect_at(&node_b, control_ticket["ticket"].as_str().unwrap()).await;
    assert_eq!(ready["role"], "controller");

    // A command admitted on node B reaches the host owned by node A, and the result comes back.
    send(&mut control_ws, json!({"type": "command", "commandId": "xnode-0001", "operation": "live.status", "args": {}, "policyRevision": 1, "expiresAt": millis_from_now(30_000)})).await;
    assert_eq!(
        next_frame(&mut control_ws, "command.accepted").await["commandId"],
        "xnode-0001"
    );
    let forwarded = next_frame(&mut host_ws, "command").await;
    assert_eq!(forwarded["operation"], "live.status");
    send(&mut host_ws, json!({"type": "result", "commandId": "xnode-0001", "status": "completed", "result": {"live": true}})).await;
    let done = next_frame(&mut control_ws, "result").await;
    assert_eq!(done["status"], "completed");
    assert_eq!(done["result"]["live"], true);

    // Revoking the grant closes the controller that lives on node B.
    let (status, _, _) = call(
        &f,
        Some(host_owner),
        "POST",
        &format!("/api/v3/remote/hosts/{host_id}/grants/{grant_id}/revoke"),
        Some(json!({"expectedRevision": 1})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        next_frame(&mut control_ws, "closed").await["reason"],
        "grantRevoked"
    );
    node_b_server.abort();
}

async fn deliver(
    f: &Fixture,
    connection: &str,
    delivery: &str,
    timestamp: i64,
    body: &[u8],
    secret: &str,
) -> (StatusCode, Value) {
    use hmac::{Hmac, Mac};
    let mut mac = <Hmac<sha2::Sha256> as hmac::KeyInit>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    let signature = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
    let request = Request::builder()
        .method("POST")
        .uri(format!(
            "/api/v3/integrations/webhook/{connection}/deliveries"
        ))
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-tiktools-timestamp", timestamp.to_string())
        .header("x-tiktools-delivery", delivery)
        .header("x-tiktools-signature", signature)
        .body(Body::from(body.to_vec()))
        .unwrap();
    let response = f.router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
#[ignore = "requires a dedicated PostgreSQL database in CLOUD_TEST_DATABASE_URL"]
async fn webhook_integration_verifies_signatures_deduplicates_and_refuses_without_a_key() {
    let _env = crate::test_support::integration_env().await;
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    std::env::set_var("INTEGRATION_SECRET_KEY", STANDARD.encode([42u8; 32]));
    let f = fixture(2).await;
    let (owner, other) = (0, 1);
    let (status, _, providers) =
        call(&f, None, "GET", "/api/v3/integrations/providers", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        providers["providers"][0]["id"], "webhook",
        "published once the server key is configured"
    );

    let (status, _, created) = call(
        &f,
        Some(owner),
        "POST",
        "/api/v3/integrations/webhook/connect",
        Some(json!({"label": "Stream alerts"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let connection = created["connectionId"].as_str().unwrap().to_owned();
    let secret = created["secret"].as_str().unwrap().to_owned();
    assert_eq!(secret.len(), 64, "the secret is shown once, as hex");

    let now = chrono::Utc::now().timestamp();
    let body = br#"{"event":"gift","amount":3}"#;
    let (status, _) = deliver(&f, &connection, "delivery-0001", now, body, &secret).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let (status, duplicate) = deliver(&f, &connection, "delivery-0001", now, body, &secret).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(duplicate["duplicate"], true, "a redelivery is idempotent");
    let (status, _) = deliver(&f, &connection, "delivery-0002", now, body, "wrong-secret").await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a wrong signature is refused"
    );
    let (status, _) = deliver(&f, &connection, "delivery-0003", now - 3600, body, &secret).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a stale timestamp is refused"
    );

    let (status, _, events) = call(
        &f,
        Some(owner),
        "GET",
        &format!("/api/v3/integrations/connections/{connection}/events"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        events["items"].as_array().unwrap().len(),
        1,
        "only the verified delivery is stored"
    );
    assert_eq!(events["items"][0]["payload"]["amount"], 3);
    let (status, _, _) = call(
        &f,
        Some(other),
        "GET",
        &format!("/api/v3/integrations/connections/{connection}/events"),
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "another account cannot read the events"
    );

    let (status, _, _) = call(
        &f,
        Some(owner),
        "DELETE",
        &format!("/api/v3/integrations/connections/{connection}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = deliver(&f, &connection, "delivery-0004", now, body, &secret).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "a revoked connection accepts nothing"
    );

    std::env::remove_var("INTEGRATION_SECRET_KEY");
    let (status, _, providers) =
        call(&f, None, "GET", "/api/v3/integrations/providers", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        providers["providers"].as_array().unwrap().len(),
        0,
        "unpublished without the key"
    );
    let (status, _, body) = call(
        &f,
        Some(owner),
        "POST",
        "/api/v3/integrations/webhook/connect",
        Some(json!({"label": "No key"})),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["code"], "misconfigured");
}

/// A valid PNG header of the given size; different sizes are different bytes.
async fn upload_png(f: &Fixture, user: usize, size: u32, query: &str) -> (StatusCode, Value) {
    let (status, _, body) = call_raw(
        f,
        user,
        "POST",
        &format!("/api/v3/assets{query}"),
        tiny_png(size, size),
        "image/png",
    )
    .await;
    (status, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

fn ids(page: &Value) -> Vec<String> {
    page["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["id"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
#[ignore = "requires a dedicated PostgreSQL database in CLOUD_TEST_DATABASE_URL"]
async fn asset_labels_listing_rename_and_guarded_delete() {
    let f = fixture(3).await;
    let (owner, other, spare) = (0, 1, 2);

    // Upload with and without a label; the old fields stay and new ones are added.
    let (status, first) = upload_png(&f, owner, 10, "?label=Logo%20%C3%B1").await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    assert_eq!(first["label"], "Logo ñ");
    assert_eq!(first["mime"], "image/png");
    assert_eq!(
        (first["width"].as_i64(), first["size"].as_i64()),
        (Some(10), Some(tiny_png(10, 10).len() as i64))
    );
    assert!(chrono::DateTime::parse_from_rfc3339(first["createdAt"].as_str().unwrap()).is_ok());
    let (_, second) = upload_png(&f, owner, 11, "").await;
    assert!(second.get("label").is_none(), "an absent label is omitted");
    let (_, third) = upload_png(&f, owner, 12, "?label=%20Third%20").await;
    assert_eq!(third["label"], "Third", "labels are trimmed");

    // The same bytes return the existing id and never overwrite its label.
    let (status, again) = upload_png(&f, owner, 10, "?label=Renamed").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(again["id"], first["id"]);
    assert_eq!(again["label"], "Logo ñ");
    let (status, again) = upload_png(&f, owner, 11, "?label=Late").await;
    assert_eq!((status, again.get("label")), (StatusCode::OK, None));

    // Label and query refusals.
    for query in [
        "?label=",
        "?label=%20%20",
        "?label=a%0Ab",
        "?label=a%00b",
        "?label=a%E2%80%A8b",
        &format!("?label={}", "a".repeat(121)),
        "?label=a&label=b",
        "?name=a",
        "?label=%FF",
    ] {
        let (status, body) = upload_png(&f, owner, 13, query).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {body}");
        assert_eq!(body["code"], "invalidRequest");
    }
    let (status, _) = upload_png(&f, owner, 13, &format!("?label={}", "a".repeat(120))).await;
    assert_eq!(status, StatusCode::CREATED, "120 characters is allowed");

    // Listing: newest first, exact page boundaries, stable and disjoint pages.
    let (status, _, all) = call(&f, Some(owner), "GET", "/api/v3/assets", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(all["nextCursor"], Value::Null);
    let newest_first = ids(&all);
    assert_eq!(newest_first.len(), 4);
    assert_eq!(newest_first[3], first["id"].as_str().unwrap());
    assert_eq!(newest_first[1], third["id"].as_str().unwrap());
    let (_, _, exact) = call(&f, Some(owner), "GET", "/api/v3/assets?limit=4", None).await;
    assert_eq!(
        exact["nextCursor"],
        Value::Null,
        "exactly limit rows: no cursor"
    );
    let (_, _, page1) = call(&f, Some(owner), "GET", "/api/v3/assets?limit=3", None).await;
    assert_eq!(ids(&page1), newest_first[..3]);
    let cursor = page1["nextCursor"].as_str().unwrap().to_owned();
    let (_, _, page2) = call(
        &f,
        Some(owner),
        "GET",
        &format!("/api/v3/assets?limit=3&cursor={cursor}"),
        None,
    )
    .await;
    assert_eq!(ids(&page2), newest_first[3..]);
    assert_eq!(page2["nextCursor"], Value::Null);
    // An empty account has an empty first page.
    let (status, _, empty) = call(&f, Some(spare), "GET", "/api/v3/assets", None).await;
    assert_eq!(
        (status, empty),
        (StatusCode::OK, json!({"items": [], "nextCursor": null}))
    );
    // Bad limits, keys, repeated keys, garbage and foreign cursors are refused.
    for query in [
        "limit=0",
        "limit=51",
        "limit=abc",
        "limit=1&limit=2",
        "q=x",
        "cursor=%21%21",
        "cursor=",
    ] {
        let (status, _, body) = call(
            &f,
            Some(owner),
            "GET",
            &format!("/api/v3/assets?{query}"),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
        assert_eq!(body["code"], "invalidRequest");
    }
    let (status, _, _) = call(
        &f,
        Some(other),
        "GET",
        &format!("/api/v3/assets?cursor={cursor}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "another account's cursor");
    let (_, _, ov) = call(
        &f,
        Some(owner),
        "POST",
        "/api/v3/overlays",
        Some(json!({"document": overlay_document("Cursor probe", &[])})),
    )
    .await;
    assert!(ov["id"].is_string());
    for n in 0..2 {
        call(
            &f,
            Some(owner),
            "POST",
            "/api/v3/overlays",
            Some(json!({"document": overlay_document(&format!("Probe {n}"), &[])})),
        )
        .await;
    }
    let (_, _, overlays) = call(&f, Some(owner), "GET", "/api/v3/overlays?limit=1", None).await;
    let foreign = overlays["nextCursor"].as_str().unwrap();
    let (status, _, _) = call(
        &f,
        Some(owner),
        "GET",
        &format!("/api/v3/assets?cursor={foreign}"),
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a cursor from the overlay list"
    );
    // Unauthenticated and caching.
    let (status, _, _) = call(&f, None, "GET", "/api/v3/assets", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (_, headers, _) = call(&f, Some(owner), "GET", "/api/v3/assets", None).await;
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");

    // Rename: set, clear, idempotent; refusals; foreign accounts see 404.
    let asset = first["id"].as_str().unwrap();
    let path = format!("/api/v3/assets/{asset}");
    let (status, _, renamed) = call(
        &f,
        Some(owner),
        "PATCH",
        &path,
        Some(json!({"label": "  New name "})),
    )
    .await;
    assert_eq!(
        (status, renamed["label"].as_str()),
        (StatusCode::OK, Some("New name"))
    );
    let (_, _, same) = call(
        &f,
        Some(owner),
        "PATCH",
        &path,
        Some(json!({"label": "New name"})),
    )
    .await;
    assert_eq!(same, renamed);
    let (status, _, cleared) = call(
        &f,
        Some(owner),
        "PATCH",
        &path,
        Some(json!({"label": null})),
    )
    .await;
    assert_eq!((status, cleared.get("label")), (StatusCode::OK, None));
    for body in [
        json!({}),
        json!({"label": 5}),
        json!({"label": ""}),
        json!({"label": "a\nb"}),
        json!({"label": "x", "size": 1}),
        json!({"label": "a".repeat(121)}),
    ] {
        let (status, _, error) = call(&f, Some(owner), "PATCH", &path, Some(body.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {error}");
    }
    let (status, _, _) = call(
        &f,
        Some(other),
        "PATCH",
        &path,
        Some(json!({"label": "mine"})),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, body) = call(&f, Some(other), "DELETE", &path, None).await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::NOT_FOUND, Some("notFound"))
    );
    let (status, _, _) = call(
        &f,
        Some(owner),
        "PATCH",
        "/api/v3/assets/not-a-uuid",
        Some(json!({"label": null})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, _) = call(&f, None, "DELETE", &path, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Widget backups do not reference cloud assets (templates only render
    // dynamic gift/avatar images), so deleting an asset is not blocked by
    // any backup revision.
    let (status, _, backup) = call(
        &f,
        Some(owner),
        "POST",
        "/api/v3/overlays",
        Some(json!({"document": overlay_document("Uses logo", &[])})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{backup}");
    let (status, _, deleted) = call(&f, Some(owner), "DELETE", &path, None).await;
    assert_eq!(
        (status, deleted),
        (StatusCode::OK, json!({"id": asset, "deleted": true}))
    );
    let (status, _, again) = call(&f, Some(owner), "DELETE", &path, None).await;
    assert_eq!(
        (status, again["code"].as_str()),
        (StatusCode::NOT_FOUND, Some("notFound")),
        "a second delete is notFound"
    );
    let (status, _, _) = call_raw(
        &f,
        owner,
        "GET",
        &path,
        Vec::new(),
        "application/octet-stream",
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, reborn) = upload_png(&f, owner, 10, "").await;
    assert_eq!(status, StatusCode::CREATED);
    assert_ne!(reborn["id"], first["id"]);
}

#[tokio::test]
#[ignore = "requires a dedicated PostgreSQL database in CLOUD_TEST_DATABASE_URL"]
async fn asset_quota_is_freed_by_delete_and_writes_are_rate_limited() {
    let f = fixture(2).await;
    let (owner, limited) = (0, 1);
    // Fill the 200-asset quota directly, then upload through the API.
    sqlx::query("INSERT INTO cloud_assets(id,owner_user_id,sha256,mime,width,height,size,content) SELECT gen_random_uuid(),$1,md5(n::text)||md5(n::text||'x'),'image/png',1,1,1,'\\x00'::bytea FROM generate_series(1,200) n")
        .bind(&f.users[owner].id)
        .execute(&f.pool)
        .await
        .unwrap();
    let (status, body) = upload_png(&f, owner, 20, "").await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::INSUFFICIENT_STORAGE, Some("quotaExceeded"))
    );
    let (_, _, page) = call(&f, Some(owner), "GET", "/api/v3/assets?limit=1", None).await;
    let victim = ids(&page).remove(0);
    let (status, _, _) = call(
        &f,
        Some(owner),
        "DELETE",
        &format!("/api/v3/assets/{victim}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = upload_png(&f, owner, 20, "").await;
    assert_eq!(status, StatusCode::CREATED, "deleting freed the quota");
    // Walk the whole set in pages of 50 and see every row exactly once.
    let mut seen = std::collections::BTreeSet::new();
    let mut cursor: Option<String> = None;
    loop {
        let path = match &cursor {
            None => "/api/v3/assets".to_owned(),
            Some(cursor) => format!("/api/v3/assets?cursor={cursor}"),
        };
        let (_, _, page) = call(&f, Some(owner), "GET", &path, None).await;
        for id in ids(&page) {
            assert!(seen.insert(id), "pages never repeat a row");
        }
        match page["nextCursor"].as_str() {
            Some(next) => cursor = Some(next.to_owned()),
            None => break,
        }
    }
    assert_eq!(seen.len(), 200);

    // Writes share one per-account limit of 60 a minute.
    let path = format!("/api/v3/assets/{}", uuid::Uuid::new_v4());
    for _ in 0..60 {
        let (status, _, _) = call(&f, Some(limited), "DELETE", &path, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
    let (status, _, body) = call(
        &f,
        Some(limited),
        "PATCH",
        &path,
        Some(json!({"label": null})),
    )
    .await;
    assert_eq!(
        (status, body["code"].as_str(), body["retryable"].as_bool()),
        (
            StatusCode::TOO_MANY_REQUESTS,
            Some("rateLimited"),
            Some(true)
        )
    );
}

fn overlay_document(title: &str, _assets: &[&str]) -> Value {
    json!({
        "title": title,
        "behavior": {"type": "chat-list", "limit": 6},
        "template": "<template><p>{{ message }}</p></template>"
    })
}

#[tokio::test]
#[ignore = "requires a dedicated PostgreSQL database in CLOUD_TEST_DATABASE_URL"]
async fn overlays_list_history_delete_pins_quotas_and_stay_out_of_the_v2_library() {
    let f = fixture(2).await;
    let (owner, other) = (0, 1);
    let (status, _, empty) = call(&f, Some(owner), "GET", "/api/v3/overlays", None).await;
    assert_eq!(
        (status, empty),
        (StatusCode::OK, json!({"items": [], "nextCursor": null}))
    );

    let mut created = Vec::new();
    for title in ["First", "Second", "Third"] {
        let (status, _, body) = call(
            &f,
            Some(owner),
            "POST",
            "/api/v3/overlays",
            Some(json!({"document": overlay_document(title, &[])})),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        created.push(body["id"].as_str().unwrap().to_owned());
    }
    // A second revision of the oldest overlay.
    let (status, _, _) = call(
        &f,
        Some(owner),
        "POST",
        &format!("/api/v3/overlays/{}/revisions", created[0]),
        Some(json!({"document": overlay_document("First v2", &[]), "expectedRevision": 1})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // List: summaries, newest created first, exact page boundaries.
    let (status, headers, list) = call(&f, Some(owner), "GET", "/api/v3/overlays", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    assert_eq!(
        ids(&list),
        [created[2].clone(), created[1].clone(), created[0].clone()]
    );
    let oldest = &list["items"][2];
    assert_eq!(oldest["name"], "First v2");
    assert_eq!(
        (
            oldest["kind"].as_str(),
            oldest["revision"].as_i64(),
            oldest["elementCount"].as_i64()
        ),
        (Some("chat"), Some(2), Some(1))
    );
    assert_eq!(oldest["status"], "draft");
    assert!(
        oldest.get("document").is_none(),
        "summaries carry no document body"
    );
    let (created_at, updated_at) = (
        chrono::DateTime::parse_from_rfc3339(oldest["createdAt"].as_str().unwrap()).unwrap(),
        chrono::DateTime::parse_from_rfc3339(oldest["updatedAt"].as_str().unwrap()).unwrap(),
    );
    assert!(updated_at >= created_at);
    let (_, _, exact) = call(&f, Some(owner), "GET", "/api/v3/overlays?limit=3", None).await;
    assert_eq!(exact["nextCursor"], Value::Null);
    let (_, _, p1) = call(&f, Some(owner), "GET", "/api/v3/overlays?limit=2", None).await;
    let cursor = p1["nextCursor"].as_str().unwrap();
    let (_, _, p2) = call(
        &f,
        Some(owner),
        "GET",
        &format!("/api/v3/overlays?limit=2&cursor={cursor}"),
        None,
    )
    .await;
    assert_eq!(
        (ids(&p1).len(), ids(&p2), p2["nextCursor"].clone()),
        (2, vec![created[0].clone()], Value::Null)
    );
    for query in [
        "limit=0",
        "limit=51",
        "x=1",
        "limit=1&limit=1",
        "cursor=zzz",
    ] {
        let (status, _, body) = call(
            &f,
            Some(owner),
            "GET",
            &format!("/api/v3/overlays?{query}"),
            None,
        )
        .await;
        assert_eq!(
            (status, body["code"].as_str()),
            (StatusCode::BAD_REQUEST, Some("invalidRequest")),
            "{query}"
        );
    }
    let (status, _, _) = call(
        &f,
        Some(other),
        "GET",
        &format!("/api/v3/overlays?cursor={cursor}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "another account's cursor");
    let (_, _, theirs) = call(&f, Some(other), "GET", "/api/v3/overlays", None).await;
    assert_eq!(
        theirs["items"],
        json!([]),
        "listing is private to the owner"
    );
    let (status, _, _) = call(&f, None, "GET", "/api/v3/overlays", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // History: metadata newest first, then a specific revision with its document.
    let base = format!("/api/v3/overlays/{}/revisions", created[0]);
    let (status, headers, history) = call(&f, Some(owner), "GET", &base, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    assert_eq!(history["currentRevision"], 2);
    let revisions: Vec<i64> = history["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["revision"].as_i64().unwrap())
        .collect();
    assert_eq!(revisions, [2, 1]);
    assert_eq!(
        (
            history["items"][0]["current"].as_bool(),
            history["items"][1]["name"].as_str()
        ),
        (Some(true), Some("First"))
    );
    assert!(history["items"][0].get("document").is_none());
    let (_, _, hp) = call(&f, Some(owner), "GET", &format!("{base}?limit=1"), None).await;
    let more = hp["nextCursor"].as_str().unwrap();
    let (_, _, hp2) = call(
        &f,
        Some(owner),
        "GET",
        &format!("{base}?limit=1&cursor={more}"),
        None,
    )
    .await;
    assert_eq!(
        (
            hp2["items"][0]["revision"].as_i64(),
            hp2["nextCursor"].clone()
        ),
        (Some(1), Value::Null)
    );
    let (status, _, _) = call(
        &f,
        Some(owner),
        "GET",
        &format!("/api/v3/overlays/{}/revisions?cursor={more}", created[1]),
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "a revision cursor is bound to its overlay"
    );
    let (status, _, old) = call(&f, Some(owner), "GET", &format!("{base}/1"), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        (
            old["revision"].as_i64(),
            old["current"].as_bool(),
            old["document"]["title"].as_str()
        ),
        (Some(1), Some(false), Some("First"))
    );
    let (_, _, now) = call(&f, Some(owner), "GET", &format!("{base}/2"), None).await;
    assert_eq!(
        (now["current"].as_bool(), now["document"]["title"].as_str()),
        (Some(true), Some("First v2"))
    );
    for (path, expected) in [
        (format!("{base}/3"), StatusCode::NOT_FOUND),
        (format!("{base}/0"), StatusCode::BAD_REQUEST),
        (format!("{base}/x"), StatusCode::BAD_REQUEST),
    ] {
        let (status, _, _) = call(&f, Some(owner), "GET", &path, None).await;
        assert_eq!(status, expected, "{path}");
    }
    for path in [base.clone(), format!("{base}/1")] {
        let (status, _, body) = call(&f, Some(other), "GET", &path, None).await;
        assert_eq!(
            (status, body["code"].as_str()),
            (StatusCode::NOT_FOUND, Some("notFound"))
        );
    }
    // The existing read shape is unchanged.
    let (_, _, current) = call(
        &f,
        Some(owner),
        "GET",
        &format!("/api/v3/overlays/{}", created[0]),
        None,
    )
    .await;
    let mut keys: Vec<_> = current.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(
        keys,
        ["document", "hasScript", "id", "revision", "schemaVersion", "status"]
    );

    // Overlays never show up in, and cannot be changed through, the v2 library.
    let (status, _, library) =
        call(&f, Some(owner), "GET", "/api/v2/library/documents", None).await;
    assert_eq!(
        (status, library["items"].clone()),
        (StatusCode::OK, json!([]))
    );
    let (status, _, _) = call(
        &f,
        Some(owner),
        "GET",
        &format!("/api/v2/library/documents/{}", created[0]),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = call(
        &f,
        Some(owner),
        "POST",
        &format!("/api/v2/library/documents/{}/versions/1/submit", created[0]),
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "an overlay cannot enter the v2 review"
    );
    let delete = Request::builder()
        .method("DELETE")
        .uri(format!("/api/v2/library/documents/{}", created[0]))
        .header(header::COOKIE, &f.users[owner].cookie)
        .header(header::ORIGIN, ORIGIN)
        .header("if-match", "\"2\"")
        .body(Body::empty())
        .unwrap();
    let response = f.router.clone().oneshot(delete).await.unwrap();
    assert_eq!(
        response.status(),
        StatusCode::NOT_FOUND,
        "v2 delete cannot bypass the pin check"
    );
    let (status, _, export) = call(&f, Some(owner), "GET", "/api/v2/me/export", None).await;
    assert_eq!(
        (status, export["library"]["items"].clone()),
        (StatusCode::OK, json!([]))
    );

    // Delete: foreign accounts get 404; a pin refuses it; unpinned succeeds once.
    let (status, _, _) = call(
        &f,
        Some(other),
        "DELETE",
        &format!("/api/v3/overlays/{}", created[1]),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, package) = call(&f, Some(owner), "POST", "/api/v3/packages", Some(json!({"title": "Pins first", "items": [{"kind": "overlay", "id": created[0].to_uppercase(), "revision": 2, "required": true}]}))).await;
    assert_eq!(status, StatusCode::CREATED, "{package}");
    let (status, _, body) = call(
        &f,
        Some(owner),
        "DELETE",
        &format!("/api/v3/overlays/{}", created[0]),
        None,
    )
    .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::CONFLICT, Some("conflict")),
        "pinned by revision, spelled in upper case"
    );
    let (status, _, kept) = call(
        &f,
        Some(owner),
        "GET",
        &format!("/api/v3/overlays/{}", created[0]),
        None,
    )
    .await;
    assert_eq!(
        (status, kept["revision"].as_i64()),
        (StatusCode::OK, Some(2))
    );
    // Deleting the package releases the pin. Only its owner can delete it, once.
    let package_path = format!("/api/v3/packages/{}", package["id"].as_str().unwrap());
    let (status, _, _) = call(&f, Some(other), "DELETE", &package_path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = call(&f, None, "DELETE", &package_path, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, headers, deleted) = call(&f, Some(owner), "DELETE", &package_path, None).await;
    assert_eq!(
        (status, deleted["deleted"].as_bool()),
        (StatusCode::OK, Some(true))
    );
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    let (status, _, _) = call(&f, Some(owner), "DELETE", &package_path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = call(&f, Some(owner), "GET", &package_path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = call(
        &f,
        Some(owner),
        "DELETE",
        &format!("/api/v3/overlays/{}", created[0]),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "unpinned overlays can be deleted");
    let (status, _, gone) = call(
        &f,
        Some(owner),
        "DELETE",
        &format!("/api/v3/overlays/{}", created[1]),
        None,
    )
    .await;
    assert_eq!(
        (status, gone),
        (StatusCode::OK, json!({"id": created[1], "deleted": true}))
    );
    let (status, _, again) = call(
        &f,
        Some(owner),
        "DELETE",
        &format!("/api/v3/overlays/{}", created[1]),
        None,
    )
    .await;
    assert_eq!(
        (status, again["code"].as_str()),
        (StatusCode::NOT_FOUND, Some("notFound"))
    );
    let left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM cloud_library_versions WHERE document_id=$1::uuid",
    )
    .bind(&created[1])
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(left, 0, "every revision is deleted with the overlay");
    // A package cannot pin an overlay that was deleted.
    let (status, _, _) = call(&f, Some(owner), "POST", "/api/v3/packages", Some(json!({"title": "Stale", "items": [{"kind": "overlay", "id": created[1], "revision": 1, "required": true}]}))).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Quotas: the per-overlay revision cap, the overlay count cap and the byte cap.
    sqlx::query("UPDATE cloud_library_documents SET revision=100 WHERE id=$1::uuid")
        .bind(&created[2])
        .execute(&f.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO cloud_library_versions(document_id,revision,title,document,sha256,status) SELECT $1::uuid,100,'Third',document,sha256,'draft' FROM cloud_library_versions WHERE document_id=$1::uuid AND revision=1").bind(&created[2]).execute(&f.pool).await.unwrap();
    let (status, _, body) = call(
        &f,
        Some(owner),
        "POST",
        &format!("/api/v3/overlays/{}/revisions", created[2]),
        Some(json!({"document": overlay_document("Over", &[]), "expectedRevision": 100})),
    )
    .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::INSUFFICIENT_STORAGE, Some("quotaExceeded")),
        "revision 101 is refused"
    );
    sqlx::query("INSERT INTO cloud_library_documents(id,owner_user_id,kind,slug) SELECT gen_random_uuid(),$1,'overlay','fill-'||n FROM generate_series(1,49) n").bind(&f.users[owner].id).execute(&f.pool).await.unwrap();
    sqlx::query("INSERT INTO cloud_library_versions(document_id,revision,title,document,sha256,status) SELECT id,1,'Fill',$2::jsonb,md5(id::text)||md5(slug),'draft' FROM cloud_library_documents WHERE owner_user_id=$1 AND slug LIKE 'fill-%'").bind(&f.users[owner].id).bind(overlay_document("Fill", &[])).execute(&f.pool).await.unwrap();
    let (status, _, body) = call(
        &f,
        Some(owner),
        "POST",
        "/api/v3/overlays",
        Some(json!({"document": overlay_document("Fifty-first", &[])})),
    )
    .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::INSUFFICIENT_STORAGE, Some("quotaExceeded")),
        "50 overlays per account"
    );
    let (_, _, big) = call(
        &f,
        Some(other),
        "POST",
        "/api/v3/overlays",
        Some(json!({"document": overlay_document("Other account", &[])})),
    )
    .await;
    assert!(big["id"].is_string(), "quotas are per account");
    sqlx::query("UPDATE cloud_library_versions SET document=jsonb_set(document,'{title}',to_jsonb(repeat('x',100))) WHERE document_id=$1::uuid AND revision=100").bind(&created[2]).execute(&f.pool).await.unwrap();
    let (status, _, _) = call(
        &f,
        Some(owner),
        "DELETE",
        &format!("/api/v3/overlays/{}", created[2]),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "deleting frees the count");
    let bytes: i64 = sqlx::query_scalar("SELECT COALESCE(sum(octet_length(v.document::text)),0)::bigint FROM cloud_library_versions v JOIN cloud_library_documents d ON d.id=v.document_id WHERE d.owner_user_id=$1 AND d.kind='overlay'").bind(&f.users[owner].id).fetch_one(&f.pool).await.unwrap();
    assert!(bytes < crate::overlays::MAX_BYTES_PER_OWNER);
    let padding = "p".repeat(crate::overlays::MAX_BYTES_PER_OWNER as usize);
    sqlx::query("UPDATE cloud_library_versions SET document=jsonb_set(document,'{padding}',to_jsonb($2::text)) WHERE document_id=(SELECT id FROM cloud_library_documents WHERE owner_user_id=$1 AND slug='fill-1')").bind(&f.users[owner].id).bind(padding).execute(&f.pool).await.unwrap();
    let (status, _, body) = call(
        &f,
        Some(owner),
        "POST",
        "/api/v3/overlays",
        Some(json!({"document": overlay_document("Too heavy", &[])})),
    )
    .await;
    assert_eq!(
        (status, body["code"].as_str()),
        (StatusCode::INSUFFICIENT_STORAGE, Some("quotaExceeded")),
        "total stored bytes are bounded"
    );
}

#[tokio::test]
#[ignore = "requires a dedicated PostgreSQL database in CLOUD_TEST_DATABASE_URL"]
async fn capabilities_announce_assets_overlays_variables_and_fork_additively() {
    let f = fixture(1).await;
    let (status, headers, caps) = call(&f, None, "GET", "/api/v2/capabilities", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    // v2 keys keep their meaning.
    assert_eq!(
        caps["sync"]["collections"],
        json!([
            "plugin-selections",
            "rule-templates",
            "profiles",
            "plugin-settings",
            "preferences"
        ])
    );
    assert_eq!(caps["media"]["assetsPath"], "/api/v3/assets");
    assert_eq!(caps["overlays"]["path"], "/api/v3/overlays");
    // New keys.
    assert_eq!(caps["sync"]["optionalCollections"], json!(["variables"]));
    assert_eq!(caps["variables"]["collection"], "variables");
    assert_eq!(
        caps["variables"]["types"],
        json!(["text", "number", "boolean", "list"])
    );
    assert_eq!(
        (
            caps["variables"]["secretsSync"].as_bool(),
            caps["variables"]["available"].as_bool()
        ),
        (Some(false), Some(true))
    );
    assert_eq!(
        caps["library"]["fork"]["path"],
        "/api/v2/catalog/documents/{id}/fork"
    );
    assert_eq!(
        caps["media"]["operations"],
        json!(["upload", "list", "read", "rename", "delete"])
    );
    assert_eq!(caps["media"]["pageLimit"], 50);
    assert_eq!(
        caps["packages"]["operations"],
        json!(["create", "list", "read", "preflight", "delete"])
    );
    assert_eq!(
        caps["overlays"]["operations"],
        json!([
            "create",
            "list",
            "read",
            "revise",
            "revisions",
            "revision",
            "delete"
        ])
    );
    assert_eq!(
        (
            caps["overlays"]["maxOverlays"].as_i64(),
            caps["overlays"]["maxRevisions"].as_i64()
        ),
        (Some(50), Some(100))
    );
}

#[tokio::test]
#[ignore = "requires a dedicated PostgreSQL database in CLOUD_TEST_DATABASE_URL"]
async fn concurrent_uploads_cannot_pass_the_asset_quota_together() {
    let f = fixture(1).await;
    sqlx::query("INSERT INTO cloud_assets(id,owner_user_id,sha256,mime,width,height,size,content) SELECT gen_random_uuid(),$1,md5(n::text)||md5(n::text||'x'),'image/png',1,1,1,'\\x00'::bytea FROM generate_series(1,198) n")
        .bind(&f.users[0].id)
        .execute(&f.pool)
        .await
        .unwrap();
    let results =
        futures_util::future::join_all((30..36).map(|size| upload_png(&f, 0, size, ""))).await;
    let created = results
        .iter()
        .filter(|(s, _)| *s == StatusCode::CREATED)
        .count();
    // Under load the storage backend can answer a refused write with a
    // transient 503 instead of a quota 507. The invariant is that no more
    // than the remaining quota slots are created.
    assert_eq!(created, 2, "{results:?}");
    assert!(
        results.iter().all(|(status, _)| {
            status.is_success()
                || *status == StatusCode::INSUFFICIENT_STORAGE
                || *status == StatusCode::SERVICE_UNAVAILABLE
        }),
        "{results:?}"
    );
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM cloud_assets WHERE owner_user_id=$1")
        .bind(&f.users[0].id)
        .fetch_one(&f.pool)
        .await
        .unwrap();
    assert_eq!(total, 200);
}

#[tokio::test]
#[ignore = "requires a dedicated PostgreSQL database in CLOUD_TEST_DATABASE_URL"]
async fn ice_discovery_uses_only_operator_configuration_and_requires_authentication() {
    let peer = crate::remote::peers::PeerConfig::default()
        .with_stun_urls(Some("stun:discovery.example.test:3478".into()))
        .unwrap();
    let f = fixture_with_peer(1, peer).await;
    assert_eq!(
        call(&f, None, "GET", "/api/v3/remote/rtc-config", None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let (status, _, config) = call(&f, Some(0), "GET", "/api/v3/remote/rtc-config", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        config,
        json!({"protocolVersion":1,"stunUrls":["stun:discovery.example.test:3478"]})
    );
    // Existing clients keep the exact earlier peer-config shape.
    let (_, _, legacy) = call(&f, Some(0), "GET", "/api/v3/remote/peer-config", None).await;
    assert!(legacy.get("stunUrls").is_none());
}

/// Two-device end-to-end coverage for the short-lived login code: a host and a
/// controller are enrolled, connected over WSS, and the code relayed by the
/// Cloud is observed on the controller socket before being redeemed for a
/// native session. Requires the migrated PostgreSQL test database.
#[tokio::test]
#[ignore = "requires a dedicated PostgreSQL database in CLOUD_TEST_DATABASE_URL"]
async fn login_code_is_relayed_to_a_connected_device_and_redeemed_once() {
    let f = fixture(2).await;
    let (host_owner, guest) = (0usize, 1usize);

    // Host + device, controller device, invitation, grant.
    let (_, _, host) = call(
        &f,
        Some(host_owner),
        "POST",
        "/api/v3/remote/hosts",
        Some(json!({"name": "Desk PC", "protocolVersion": 1})),
    )
    .await;
    let host_id = host["id"].as_str().unwrap().to_owned();
    let host_key = key();
    let host_device = enroll(
        &f,
        host_owner,
        "Desk host",
        "host",
        Some(&host_id),
        &host_key,
    )
    .await;
    let host_device_id = host_device["id"].as_str().unwrap().to_owned();
    let controller_key = key();
    let controller = enroll(&f, guest, "Phone", "controller", None, &controller_key).await;
    let controller_id = controller["id"].as_str().unwrap().to_owned();

    let (_, _, invitation) = call(
        &f,
        Some(host_owner),
        "POST",
        &format!("/api/v3/remote/hosts/{host_id}/invitations"),
        Some(json!({"requestedRole": "moderator"})),
    )
    .await;
    let token = invitation["token"].as_str().unwrap().to_owned();
    call(
        &f,
        Some(guest),
        "POST",
        "/api/v3/remote/invitations/redeem",
        Some(json!({"token": token, "deviceId": controller_id})),
    )
    .await;
    let (_, _, requests) = call(
        &f,
        Some(host_owner),
        "GET",
        &format!("/api/v3/remote/hosts/{host_id}/requests"),
        None,
    )
    .await;
    let request_id = requests["items"][0]["id"].as_str().unwrap().to_owned();
    let (_, _, decided) = call(
        &f,
        Some(host_owner),
        "POST",
        &format!("/api/v3/remote/hosts/{host_id}/requests/{request_id}/decision"),
        Some(json!({"decision": "approve"})),
    )
    .await;
    let grant_id = decided["grant"]["id"].as_str().unwrap().to_owned();

    // Both devices connect over WSS; the host confirms the grant revision.
    let (status, host_ticket) =
        ticket(&f, host_owner, &host_id, &host_device_id, "host", &host_key).await;
    assert_eq!(status, StatusCode::CREATED, "{host_ticket}");
    let (mut host_ws, _) = connect(&f, host_ticket["ticket"].as_str().unwrap()).await;
    send(
        &mut host_ws,
        json!({"type": "grant.confirmed", "grantId": grant_id, "revision": 1}),
    )
    .await;
    next_frame(&mut host_ws, "ack").await;

    let (status, control_ticket) = ticket(
        &f,
        guest,
        &host_id,
        &controller_id,
        "controller",
        &controller_key,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{control_ticket}");
    let (mut controller_ws, ready) = connect(&f, control_ticket["ticket"].as_str().unwrap()).await;
    assert_eq!(ready["role"], "controller");

    // Reserve a code for the host owner's account (email read from the DB).
    let email: String = sqlx::query_scalar("SELECT email FROM \"user\" WHERE id = $1")
        .bind(&f.users[host_owner].id)
        .fetch_one(&f.pool)
        .await
        .unwrap();
    let nonce = "device-e2e-nonce";
    let (status, _, reservation) = call(
        &f,
        Some(host_owner),
        "POST",
        "/api/v1/native/login-code/reserve",
        Some(json!({"email": email, "deviceNonce": nonce})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reservation}");
    assert_eq!(reservation["requiresOauth"], false);
    let reservation_id = reservation["reservationId"].as_str().unwrap().to_owned();

    // Relay: the code must arrive on the connected controller's socket.
    let (status, _, relayed) = call(
        &f,
        Some(host_owner),
        "POST",
        "/api/v1/native/login-code/relay",
        Some(json!({"reservationId": reservation_id, "deviceNonce": nonce})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{relayed}");
    assert_eq!(relayed["delivered"], 1);

    let frame = next_frame(&mut controller_ws, "login.code").await;
    assert_eq!(frame["reservationId"], reservation_id);
    let code = frame["code"].as_str().unwrap().to_owned();
    assert_eq!(code.len(), 6);
    assert!(code.bytes().all(|byte| byte.is_ascii_digit()));

    // Redeem on a fresh native call: no bearer, no cookie, just the code.
    let (status, _, redeemed) = call(
        &f,
        None,
        "POST",
        "/api/v1/native/login-code/redeem",
        Some(json!({
            "reservationId": reservation_id,
            "deviceNonce": nonce,
            "code": code,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{redeemed}");
    let session_token = redeemed["sessionToken"].as_str().unwrap().to_owned();
    assert!(!session_token.is_empty());

    // Replay must fail: the code is single-use.
    let (status, _, replay) = call(
        &f,
        None,
        "POST",
        "/api/v1/native/login-code/redeem",
        Some(json!({
            "reservationId": reservation_id,
            "deviceNonce": nonce,
            "code": code,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{replay}");
}

#[tokio::test]
#[ignore = "requires a dedicated PostgreSQL database in CLOUD_TEST_DATABASE_URL"]
async fn overlay_review_flow_publishes_scripted_overlay_over_http() {
    let f = fixture(3).await;
    let (author, reviewer, other) = (0, 1, 2);
    for user in [reviewer, author] {
        sqlx::query("INSERT INTO cloud_account_roles (user_id, role) VALUES ($1, 'moderator')")
            .bind(&f.users[user].id)
            .execute(&f.pool)
            .await
            .unwrap();
    }
    let scripted = json!({
        "title": "Scripted gift",
        "behavior": {"type": "chat-list", "limit": 6},
        "template": "<script setup lang=\"ts\">import { ref } from \"vue\"; const n = ref(1);</script><template><p>{{ message }} {{ n }}</p></template>"
    });
    let (status, _, created) = call(
        &f,
        Some(author),
        "POST",
        "/api/v3/overlays",
        Some(json!({"document": scripted})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().unwrap().to_owned();

    // Private by default: not public, and only the owner can submit.
    let (status, _, body) = call(&f, None, "GET", "/api/v3/catalog/overlays", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["items"].as_array().unwrap().len(), 0);
    let (status, _, _) = call(
        &f,
        Some(other),
        "POST",
        &format!("/api/v3/overlays/{id}/revisions/1/submit"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, _, body) = call(
        &f,
        Some(author),
        "POST",
        &format!("/api/v3/overlays/{id}/revisions/1/submit"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["status"], "pending");
    // Idempotent while pending.
    let (status, _, _) = call(
        &f,
        Some(author),
        "POST",
        &format!("/api/v3/overlays/{id}/revisions/1/submit"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Queue is reviewer-gated; the author queue read works (has the role)
    // but deciding their own overlay is refused even then.
    // Reviewers were notified about the submission (fan-out excludes author).
    let (status, _, notes) = call(&f, Some(reviewer), "GET", "/api/v1/me/notifications", None).await;
    assert_eq!(status, StatusCode::OK, "{notes}");
    assert_eq!(notes["items"][0]["kind"], "overlay.submitted");
    let (status, _, queue) = call(&f, Some(reviewer), "GET", "/api/v3/moderation/overlays", None).await;
    assert_eq!(status, StatusCode::OK, "{queue}");
    let items = queue["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["hasScript"], true);
    let (status, _, _) = call(
        &f,
        Some(author),
        "POST",
        &format!("/api/v3/moderation/overlays/{id}/versions/1/decision"),
        Some(json!({"decision": "approve", "reason": "self approval attempt"})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _, _) = call(
        &f,
        Some(reviewer),
        "POST",
        &format!("/api/v3/moderation/overlays/{id}/versions/1/decision"),
        Some(json!({"decision": "approve", "reason": "imports and behavior reviewed"})),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // The author was notified about the approval.
    let (status, _, notes) = call(&f, Some(author), "GET", "/api/v1/me/notifications", None).await;
    assert_eq!(status, StatusCode::OK, "{notes}");
    assert!(notes["items"].as_array().unwrap().iter().any(|n| n["kind"] == "overlay.approved"));

    // Now public, anonymously.
    let (status, _, current) = call(&f, None, "GET", &format!("/api/v3/catalog/overlays/{id}"), None).await;
    assert_eq!(status, StatusCode::OK, "{current}");
    assert_eq!(current["hasScript"], true);
    assert_eq!(current["revision"], 1);
    let (status, _, catalog) = call(&f, None, "GET", "/api/v3/catalog/items?kind=overlay", None).await;
    assert_eq!(status, StatusCode::OK, "{catalog}");
    let catalog_items = catalog["items"].as_array().unwrap();
    assert_eq!(catalog_items.len(), 1);
    assert_eq!(catalog_items[0]["identity"]["id"], id.as_str());
    assert_eq!(catalog_items[0]["hasScript"], true);

    // Another user forks it into their private library...
    let (status, _, forked) = call(
        &f,
        Some(other),
        "POST",
        &format!("/api/v3/catalog/overlays/{id}/fork"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{forked}");
    let fork_id = forked["id"].as_str().unwrap().to_owned();
    assert_ne!(fork_id, id);
    let (status, _, own) = call(&f, Some(other), "GET", &format!("/api/v3/overlays/{fork_id}"), None).await;
    assert_eq!(status, StatusCode::OK, "{own}");
    assert_eq!(own["hasScript"], true);

    // ...and pins the public revision in their own package.
    let (status, _, package) = call(
        &f,
        Some(other),
        "POST",
        "/api/v3/packages",
        Some(json!({"title": "Public pin", "items": [{"kind": "overlay", "id": id, "revision": 1, "required": true}]})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{package}");
    let package_id = package["id"].as_str().unwrap();
    let (status, _, preflight) = call(&f, Some(other), "GET", &format!("/api/v3/packages/{package_id}/preflight"), None).await;
    assert_eq!(status, StatusCode::OK, "{preflight}");
    assert_eq!(preflight["items"][0]["hasScript"], true);
    assert_eq!(preflight["items"][0]["permissions"], "scriptReviewRequired");
    assert_eq!(preflight["requiresScriptReview"], true);

    // Moderator withdrawal unpublishes it everywhere.
    let (status, _, _) = call(
        &f,
        Some(reviewer),
        "POST",
        &format!("/api/v3/moderation/overlays/{id}/versions/1/withdraw"),
        Some(json!({"reason": "no longer maintained"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = call(&f, None, "GET", &format!("/api/v3/catalog/overlays/{id}"), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = call(&f, Some(other), "GET", &format!("/api/v3/packages/{package_id}/preflight"), None).await;
    assert_eq!(status, StatusCode::OK);
}
