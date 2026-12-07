//! Focused runtime tests for the embedded SQLite backend. They use a real
//! file because Better Auth (libsql) and the repositories must see one shared
//! database across independent connections.
use super::*;
use axum::{
    body::Body,
    http::{header, HeaderMap, Request},
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use better_auth::database::LibSqlDbAdapter;
use better_auth_core::options::{AuthOptions, BaseUrl};
use cloud_persistence::sqlite_driver::{
    query as sqlite_query, query_as as sqlite_query_as, query_scalar as sqlite_query_scalar,
};
use ed25519_dalek::{Signer, SigningKey};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::time::Duration;
use tokio_tungstenite::tungstenite::Message;
use tower::ServiceExt;

struct SqliteFixture {
    app: Router,
    context: AuthContext,
    store: cloud_persistence::SqliteLocalStore,
    object_storage: cloud_storage::QuarantineStore,
    _dir: tempfile::TempDir,
}

async fn fixture() -> SqliteFixture {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cloud.db");
    let database_url = format!("sqlite:{}", path.display());
    let adapter = Arc::new(LibSqlDbAdapter::local(&path).await.unwrap());
    let storage = Arc::new(adapter.secondary_storage());
    let context = AuthContext::new(
        AuthOptions {
            password_hash: crate::test_support::password_hash(),
            secret: "test-only-secret-32-bytes-long!!".into(),
            base_url: Some(BaseUrl::Static("https://cloud.example.test".into())),
            trusted_origins: vec!["https://cloud.example.test".into()],
            ..Default::default()
        },
        adapter.clone(),
        Some(storage.clone()),
        vec![Arc::new(better_auth::UsernamePlugin)],
    )
    .unwrap();
    // Production ordering matters: Better Auth creates the complete user table
    // before the local bounded-context migrations run.
    adapter
        .apply_migrations(&context.migration_plan())
        .await
        .unwrap();
    storage.migrate().await.unwrap();
    let store = cloud_persistence::connect_local(&database_url)
        .await
        .unwrap();
    let auth = configured_auth_router(context.clone()).unwrap();
    let unavailable_pool =
        PgPool::connect_lazy("postgres://127.0.0.1/remake_sqlite_mode_unavailable").unwrap();
    let repositories = sqlite_repositories(&store, &unavailable_pool);
    let object_root = dir.path().join("objects");
    std::fs::create_dir(&object_root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&object_root, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let object_storage = cloud_storage::QuarantineStore::local(
        &object_root,
        "https://cloud.example.test",
        b"sqlite-test-only-secret-32-bytes",
    )
    .unwrap();
    let app = app_inner_with_backend(
        context.clone(),
        unavailable_pool,
        auth,
        Some(object_storage.clone()),
        RouterFlags {
            peer: remote::peers::PeerConfig::default(),
            trusted_proxy_cidrs: Vec::new(),
            step_up_oauth: None,
            social_limit_enabled: false,
            hsts: false,
            temporary_log_approvals: false,
        },
        DatabaseBackend::Sqlite,
        Some(store.pool().clone()),
        repositories,
    );
    SqliteFixture {
        app,
        context,
        store,
        object_storage,
        _dir: dir,
    }
}

#[tokio::test]
async fn sqlite_auth_and_repositories_share_one_file_database() {
    let fixture = fixture().await;
    let (user_id, _cookie) =
        crate::test_support::sign_up_user(&fixture.context, "sqlite-user").await;
    let row = cloud_persistence::sqlite_load_user_row(fixture.store.pool(), &user_id)
        .await
        .unwrap()
        .expect("auth user is visible through the SQLite repository pool");
    assert_eq!(row.0, user_id);
    assert!(row.1.ends_with("@example.test"));
}

#[tokio::test]
async fn sqlite_mode_serves_local_sync_and_remote_authentication_boundary() {
    let fixture = fixture().await;
    let (_user_id, cookie) = crate::test_support::sign_up_user(&fixture.context, "sync-user").await;

    let ready = fixture
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/health/ready")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ready.status(), StatusCode::OK);

    let capabilities = fixture
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v2/capabilities")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(capabilities.status(), StatusCode::OK);
    let capabilities_body = axum::body::to_bytes(capabilities.into_body(), 64 * 1024)
        .await
        .unwrap();
    let capabilities: serde_json::Value = serde_json::from_slice(&capabilities_body).unwrap();
    assert_eq!(capabilities["remoteControl"]["available"], true);
    assert_eq!(capabilities["remoteControl"]["multiReplica"], false);

    let epoch_response = fixture
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v2/sync/write-epoch")
                .header("cookie", &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(epoch_response.status(), StatusCode::OK);
    let epoch_body = axum::body::to_bytes(epoch_response.into_body(), 4096)
        .await
        .unwrap();
    let epoch: serde_json::Value = serde_json::from_slice(&epoch_body).unwrap();
    let write_epoch = epoch["writeEpoch"].as_str().unwrap().to_owned();

    let write = fixture
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v2/sync/collections/preferences/desktop")
                .header("cookie", &cookie)
                .header("origin", "https://cloud.example.test")
                .header("x-workspace-write-epoch", write_epoch)
                .header("if-none-match", "*")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({"schemaVersion":1,"theme":"dark"})).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(write.status(), StatusCode::CREATED);

    let read = fixture
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v2/sync/collections/preferences/desktop")
                .header("cookie", &cookie)
                .header("origin", "https://cloud.example.test")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(read.status(), StatusCode::OK);

    let remote = fixture
        .app
        .oneshot(
            Request::builder()
                .uri("/api/v3/remote/people")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(remote.status(), StatusCode::UNAUTHORIZED);
}

type SqliteWsStream =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

struct ServedSqliteFixture {
    fixture: SqliteFixture,
    ws_url: String,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for ServedSqliteFixture {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn served_fixture() -> ServedSqliteFixture {
    let fixture = fixture().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_url = format!(
        "ws://{}/api/v3/remote/socket",
        listener.local_addr().unwrap()
    );
    let router = fixture.app.clone();
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });
    ServedSqliteFixture {
        fixture,
        ws_url,
        server,
    }
}

async fn sqlite_call(
    fixture: &SqliteFixture,
    cookie: Option<&str>,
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
    if let Some(cookie) = cookie {
        request = request
            .header(header::COOKIE, cookie)
            .header(header::ORIGIN, "https://cloud.example.test");
    }
    let body = body.map(|body| body.to_string()).unwrap_or_default();
    let response = fixture
        .app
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

fn sqlite_key() -> SigningKey {
    SigningKey::from_bytes(&rand::random::<[u8; 32]>())
}

fn sqlite_public(key: &SigningKey) -> String {
    URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes())
}

fn sqlite_sign(key: &SigningKey, purpose: &str, challenge: &Value) -> String {
    let nonce = URL_SAFE_NO_PAD
        .decode(challenge["nonce"].as_str().unwrap())
        .unwrap();
    let digest = challenge["bindingSha256"].as_str().unwrap();
    let message = crate::remote::proof_message(purpose, &nonce, digest);
    URL_SAFE_NO_PAD.encode(key.sign(&message).to_bytes())
}

async fn sqlite_enroll(
    fixture: &SqliteFixture,
    cookie: &str,
    label: &str,
    kind: &str,
    host: Option<&str>,
    key: &SigningKey,
) -> Value {
    let mut binding = json!({"label": label, "kind": kind, "publicKey": sqlite_public(key)});
    if let Some(host) = host {
        binding["hostId"] = json!(host);
    }
    let (status, _, challenge) = sqlite_call(
        fixture,
        Some(cookie),
        "POST",
        "/api/v3/remote/challenges",
        Some(json!({"purpose": "enroll", "binding": binding.clone()})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{challenge}");
    let signature = sqlite_sign(key, "enroll", &challenge);
    let (status, _, device) = sqlite_call(
        fixture,
        Some(cookie),
        "POST",
        "/api/v3/remote/devices",
        Some(json!({"challengeId": challenge["id"], "binding": binding, "signature": signature})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{device}");
    device
}

async fn sqlite_ticket(
    fixture: &SqliteFixture,
    cookie: &str,
    host: &str,
    device: &str,
    role: &str,
    key: &SigningKey,
) -> (StatusCode, Value) {
    let binding = json!({"hostId": host, "deviceId": device, "role": role});
    let (status, _, challenge) = sqlite_call(
        fixture,
        Some(cookie),
        "POST",
        "/api/v3/remote/challenges",
        Some(json!({"purpose": "ticket", "binding": binding.clone()})),
    )
    .await;
    if status != StatusCode::CREATED {
        return (status, challenge);
    }
    let signature = sqlite_sign(key, "ticket", &challenge);
    let (status, _, body) = sqlite_call(
        fixture,
        Some(cookie),
        "POST",
        "/api/v3/remote/tickets",
        Some(json!({"challengeId": challenge["id"], "binding": binding, "signature": signature})),
    )
    .await;
    (status, body)
}

async fn sqlite_next_frame(ws: &mut SqliteWsStream, kind: &str) -> Value {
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

async fn sqlite_connect(fixture: &ServedSqliteFixture, ticket: &str) -> (SqliteWsStream, Value) {
    let (mut ws, _) = tokio_tungstenite::connect_async(&fixture.ws_url)
        .await
        .unwrap();
    ws.send(Message::Text(
        json!({"type": "auth", "ticket": ticket}).to_string().into(),
    ))
    .await
    .unwrap();
    let ready = sqlite_next_frame(&mut ws, "ready").await;
    (ws, ready)
}

async fn sqlite_send(ws: &mut SqliteWsStream, value: Value) {
    ws.send(Message::Text(value.to_string().into()))
        .await
        .unwrap();
}

fn sqlite_endpoint_id(key: &SigningKey) -> String {
    key.verifying_key()
        .to_bytes()
        .iter()
        .map(|value| format!("{value:02x}"))
        .collect()
}

async fn sqlite_publish(
    fixture: &SqliteFixture,
    cookie: &str,
    device: &str,
    signing: &SigningKey,
    peer: &SigningKey,
    revision: i64,
) -> (StatusCode, Value, Value) {
    let binding = json!({
        "deviceId": device,
        "endpointId": sqlite_endpoint_id(peer),
        "addresses": ["127.0.0.1:23456"],
        "expectedRevision": revision,
    });
    let (status, _, challenge) = sqlite_call(
        fixture,
        Some(cookie),
        "POST",
        "/api/v3/remote/challenges",
        Some(json!({"purpose": "peer", "binding": binding})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{challenge}");
    let nonce = URL_SAFE_NO_PAD
        .decode(challenge["nonce"].as_str().unwrap())
        .unwrap();
    let message =
        crate::remote::proof_message("peer", &nonce, challenge["bindingSha256"].as_str().unwrap());
    let body = json!({
        "challengeId": challenge["id"],
        "binding": binding,
        "signature": URL_SAFE_NO_PAD.encode(signing.sign(&message).to_bytes()),
        "endpointSignature": URL_SAFE_NO_PAD.encode(peer.sign(&message).to_bytes()),
    });
    let (status, _, result) = sqlite_call(
        fixture,
        Some(cookie),
        "POST",
        "/api/v3/remote/peers",
        Some(body.clone()),
    )
    .await;
    (status, result, body)
}

fn sqlite_millis_from_now(ms: i64) -> i64 {
    chrono::Utc::now().timestamp_millis() + ms
}

#[tokio::test]
async fn sqlite_remote_control_and_login_code_complete_their_websocket_lifecycle() {
    let served = served_fixture().await;
    let fixture = &served.fixture;
    let (owner_id, owner_cookie) =
        crate::test_support::sign_up_user(&fixture.context, "remote-owner").await;
    let (_guest_id, guest_cookie) =
        crate::test_support::sign_up_user(&fixture.context, "remote-guest").await;

    let (status, _, host) = sqlite_call(
        fixture,
        Some(&owner_cookie),
        "POST",
        "/api/v3/remote/hosts",
        Some(json!({"name": "Desk PC", "protocolVersion": 1})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{host}");
    let host_id = host["id"].as_str().unwrap().to_owned();

    let host_key = sqlite_key();
    let host_device = sqlite_enroll(
        fixture,
        &owner_cookie,
        "Desk host",
        "host",
        Some(&host_id),
        &host_key,
    )
    .await;
    let host_device_id = host_device["id"].as_str().unwrap().to_owned();
    let controller_key = sqlite_key();
    let controller = sqlite_enroll(
        fixture,
        &guest_cookie,
        "Phone",
        "controller",
        None,
        &controller_key,
    )
    .await;
    let controller_id = controller["id"].as_str().unwrap().to_owned();

    let (status, _, invitation) = sqlite_call(
        fixture,
        Some(&owner_cookie),
        "POST",
        &format!("/api/v3/remote/hosts/{host_id}/invitations"),
        Some(json!({"requestedRole": "moderator"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{invitation}");
    let token = invitation["token"].as_str().unwrap().to_owned();
    let (status, _, redeemed_invitation) = sqlite_call(
        fixture,
        Some(&guest_cookie),
        "POST",
        "/api/v3/remote/invitations/redeem",
        Some(json!({"token": token, "deviceId": controller_id})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{redeemed_invitation}");

    let (status, _, requests) = sqlite_call(
        fixture,
        Some(&owner_cookie),
        "GET",
        &format!("/api/v3/remote/hosts/{host_id}/requests"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{requests}");
    let request_id = requests["items"][0]["id"].as_str().unwrap().to_owned();
    let (status, _, decided) = sqlite_call(
        fixture,
        Some(&owner_cookie),
        "POST",
        &format!("/api/v3/remote/hosts/{host_id}/requests/{request_id}/decision"),
        Some(json!({"decision": "approve"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{decided}");
    let grant_id = decided["grant"]["id"].as_str().unwrap().to_owned();

    let (status, host_ticket) = sqlite_ticket(
        fixture,
        &owner_cookie,
        &host_id,
        &host_device_id,
        "host",
        &host_key,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{host_ticket}");
    let (mut host_ws, ready) =
        sqlite_connect(&served, host_ticket["ticket"].as_str().unwrap()).await;
    assert_eq!(ready["role"], "host");
    sqlite_send(
        &mut host_ws,
        json!({"type": "grant.confirmed", "grantId": grant_id, "revision": 1}),
    )
    .await;
    sqlite_next_frame(&mut host_ws, "ack").await;

    let (status, controller_ticket) = sqlite_ticket(
        fixture,
        &guest_cookie,
        &host_id,
        &controller_id,
        "controller",
        &controller_key,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{controller_ticket}");
    let (mut controller_ws, ready) =
        sqlite_connect(&served, controller_ticket["ticket"].as_str().unwrap()).await;
    assert_eq!(ready["role"], "controller");
    assert_eq!(ready["grantRevision"], 1);

    let command = json!({
        "type": "command",
        "commandId": "cmd-sqlite-0001",
        "operation": "points.adjust",
        "args": {"viewer": "v1", "delta": 5},
        "policyRevision": 1,
        "expiresAt": sqlite_millis_from_now(30_000),
    });
    sqlite_send(&mut controller_ws, command.clone()).await;
    assert_eq!(
        sqlite_next_frame(&mut controller_ws, "command.accepted").await["commandId"],
        "cmd-sqlite-0001"
    );
    let forwarded = sqlite_next_frame(&mut host_ws, "command").await;
    assert_eq!(forwarded["operation"], "points.adjust");
    assert_eq!(forwarded["args"]["delta"], 5);
    sqlite_send(
        &mut host_ws,
        json!({"type": "result", "commandId": "cmd-sqlite-0001", "status": "running"}),
    )
    .await;
    assert_eq!(
        sqlite_next_frame(&mut controller_ws, "result").await["status"],
        "running"
    );
    sqlite_send(
        &mut host_ws,
        json!({"type": "result", "commandId": "cmd-sqlite-0001", "status": "completed", "result": {"ok": true}}),
    )
    .await;
    let done = sqlite_next_frame(&mut controller_ws, "result").await;
    assert_eq!(done["status"], "completed");
    assert_eq!(done["result"]["ok"], true);
    sqlite_send(&mut controller_ws, command.clone()).await;
    assert_eq!(
        sqlite_next_frame(&mut controller_ws, "command.status").await["status"],
        "completed"
    );
    let mut conflicting = command.clone();
    conflicting["args"] = json!({"viewer": "v2", "delta": 5});
    sqlite_send(&mut controller_ws, conflicting).await;
    assert_eq!(
        sqlite_next_frame(&mut controller_ws, "command.rejected").await["code"],
        "conflict"
    );

    let email: String = sqlite_query_scalar("SELECT email FROM \"user\" WHERE id=?")
        .bind(&owner_id)
        .fetch_one(fixture.store.pool())
        .await
        .unwrap();
    let nonce = "sqlite-device-e2e-nonce";
    let (status, _, reservation) = sqlite_call(
        fixture,
        Some(&owner_cookie),
        "POST",
        "/api/v1/native/login-code/reserve",
        Some(json!({"email": email, "deviceNonce": nonce})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reservation}");
    assert_eq!(reservation["requiresOauth"], false);
    let reservation_id = reservation["reservationId"].as_str().unwrap().to_owned();

    let (status, _, relayed) = sqlite_call(
        fixture,
        Some(&owner_cookie),
        "POST",
        "/api/v1/native/login-code/relay",
        Some(json!({"reservationId": reservation_id, "deviceNonce": nonce})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{relayed}");
    assert_eq!(relayed["delivered"], 1);

    let frame = sqlite_next_frame(&mut controller_ws, "login.code").await;
    assert_eq!(frame["reservationId"], reservation_id);
    let code = frame["code"].as_str().unwrap().to_owned();
    assert_eq!(code.len(), 6);
    assert!(code.bytes().all(|byte| byte.is_ascii_digit()));

    let (status, _, redeemed) = sqlite_call(
        fixture,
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
    assert!(redeemed["sessionToken"]
        .as_str()
        .is_some_and(|token| !token.is_empty()));

    let (status, _, replay) = sqlite_call(
        fixture,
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

struct SqliteNegotiation {
    host: String,
    host_device: String,
    session: String,
    id: uuid::Uuid,
}

impl SqliteNegotiation {
    fn signal(&self, device: &str, peer: &SigningKey, sequence: u32, signal: Value) -> Value {
        let signed = json!({
            "hostId": self.host,
            "sessionId": self.session,
            "hostDeviceId": self.host_device,
            "fromDeviceId": device,
            "negotiationId": self.id,
            "grantRevision": 1,
            "sequence": sequence,
            "signal": signal,
        });
        let mut message = b"tiktools.webrtc.signal.v1\0".to_vec();
        message.extend_from_slice(crate::remote::canonical_json(&signed).as_bytes());
        json!({
            "type": "rtc.signal",
            "negotiationId": self.id,
            "sessionId": self.session,
            "hostDeviceId": self.host_device,
            "sequence": sequence,
            "signal": signal,
            "signature": URL_SAFE_NO_PAD.encode(peer.sign(&message).to_bytes()),
        })
    }
}

fn sqlite_description(kind: &str) -> Value {
    json!({"type": kind, "sdp": "v=0\r\na=fingerprint:sha-256 00:11\r\n"})
}

#[tokio::test]
async fn sqlite_peer_endpoints_and_webrtc_signaling_follow_scoped_ordering() {
    let served = served_fixture().await;
    let fixture = &served.fixture;
    let (owner_id, owner_cookie) =
        crate::test_support::sign_up_user(&fixture.context, "rtc-owner").await;
    let (guest_id, guest_cookie) =
        crate::test_support::sign_up_user(&fixture.context, "rtc-guest").await;

    let (status, _, host) = sqlite_call(
        fixture,
        Some(&owner_cookie),
        "POST",
        "/api/v3/remote/hosts",
        Some(json!({"name": "RTC host", "protocolVersion": 1})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{host}");
    let host_id = host["id"].as_str().unwrap().to_owned();
    let host_signing = sqlite_key();
    let host_peer = sqlite_key();
    let host_device = sqlite_enroll(
        fixture,
        &owner_cookie,
        "RTC host device",
        "host",
        Some(&host_id),
        &host_signing,
    )
    .await;
    let host_device_id = host_device["id"].as_str().unwrap().to_owned();
    let controller_signing = sqlite_key();
    let controller_peer = sqlite_key();
    let controller = sqlite_enroll(
        fixture,
        &guest_cookie,
        "RTC controller",
        "controller",
        None,
        &controller_signing,
    )
    .await;
    let controller_id = controller["id"].as_str().unwrap().to_owned();

    let (status, publish_result, _) = sqlite_publish(
        fixture,
        &owner_cookie,
        &host_device_id,
        &host_signing,
        &host_peer,
        0,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{publish_result}");
    assert_eq!(publish_result["revision"], 1);
    let (status, publish_result, _) = sqlite_publish(
        fixture,
        &guest_cookie,
        &controller_id,
        &controller_signing,
        &controller_peer,
        0,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{publish_result}");
    assert_eq!(publish_result["revision"], 1);

    let own_path = format!("/api/v3/remote/peers/{host_device_id}");
    let (status, _, own) = sqlite_call(fixture, Some(&owner_cookie), "GET", &own_path, None).await;
    assert_eq!(status, StatusCode::OK, "{own}");
    assert_eq!(own["endpointId"], sqlite_endpoint_id(&host_peer));
    let (status, _, foreign) =
        sqlite_call(fixture, Some(&guest_cookie), "GET", &own_path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{foreign}");

    let grant = uuid::Uuid::new_v4();
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    sqlite_query("INSERT INTO cloud_remote_grants(id,host_id,device_id,requester_user_id,role,policy,status,revision,confirmed_revision,created_at,updated_at) VALUES(?,?,?,?,?,?, 'active',1,1,?,?)")
        .bind(grant.to_string())
        .bind(&host_id)
        .bind(&controller_id)
        .bind(&guest_id)
        .bind("observer")
        .bind("{}")
        .bind(&now)
        .bind(&now)
        .execute(fixture.store.pool())
        .await
        .unwrap();

    let memberships_path = format!("/api/v3/remote/devices/{controller_id}/peer-hosts");
    let (status, _, memberships) =
        sqlite_call(fixture, Some(&guest_cookie), "GET", &memberships_path, None).await;
    assert_eq!(status, StatusCode::OK, "{memberships}");
    assert_eq!(memberships["items"].as_array().unwrap().len(), 1);
    assert_eq!(memberships["items"][0]["id"], host_id);
    let (status, _, foreign_memberships) =
        sqlite_call(fixture, Some(&owner_cookie), "GET", &memberships_path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{foreign_memberships}");

    let authorizations_path = format!("/api/v3/remote/hosts/{host_id}/peer-authorizations");
    let (status, _, authorizations) = sqlite_call(
        fixture,
        Some(&owner_cookie),
        "GET",
        &authorizations_path,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{authorizations}");
    assert_eq!(authorizations["hostStatus"], "active");
    let authorization_items = authorizations["items"].as_array().unwrap();
    assert_eq!(authorization_items.len(), 1);
    assert_eq!(authorization_items[0]["deviceId"], controller_id);
    assert_eq!(
        authorization_items[0]["endpointId"],
        sqlite_endpoint_id(&controller_peer)
    );
    let (status, _, foreign_authorizations) = sqlite_call(
        fixture,
        Some(&guest_cookie),
        "GET",
        &authorizations_path,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{foreign_authorizations}");

    let peers_path = format!("/api/v3/remote/hosts/{host_id}/peers");
    let (status, _, directory) =
        sqlite_call(fixture, Some(&guest_cookie), "GET", &peers_path, None).await;
    assert_eq!(status, StatusCode::OK, "{directory}");
    assert_eq!(directory["items"].as_array().unwrap().len(), 2);
    let (status, _, foreign_directory) =
        sqlite_call(fixture, Some(&owner_cookie), "GET", &peers_path, None).await;
    assert_eq!(status, StatusCode::OK, "{foreign_directory}");
    assert_eq!(foreign_directory["items"].as_array().unwrap().len(), 2);

    let (status, host_ticket) = sqlite_ticket(
        fixture,
        &owner_cookie,
        &host_id,
        &host_device_id,
        "host",
        &host_signing,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{host_ticket}");
    let (mut host_ws, _) = sqlite_connect(&served, host_ticket["ticket"].as_str().unwrap()).await;
    let (status, controller_ticket) = sqlite_ticket(
        fixture,
        &guest_cookie,
        &host_id,
        &controller_id,
        "controller",
        &controller_signing,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{controller_ticket}");
    let (mut controller_ws, ready) =
        sqlite_connect(&served, controller_ticket["ticket"].as_str().unwrap()).await;
    let negotiation = SqliteNegotiation {
        host: host_id.clone(),
        host_device: host_device_id.clone(),
        session: ready["sessionId"].as_str().unwrap().to_owned(),
        id: uuid::Uuid::new_v4(),
    };

    let wrong_proof = negotiation.signal(
        &controller_id,
        &controller_signing,
        0,
        sqlite_description("offer"),
    );
    sqlite_send(&mut controller_ws, wrong_proof).await;
    assert_eq!(
        sqlite_next_frame(&mut controller_ws, "error").await["code"],
        "forbidden"
    );
    let stored: i64 = sqlite_query_scalar("SELECT count(*) FROM cloud_remote_rtc_negotiations")
        .fetch_one(fixture.store.pool())
        .await
        .unwrap();
    assert_eq!(stored, 0, "invalid proofs must not reserve negotiations");

    let offer = negotiation.signal(
        &controller_id,
        &controller_peer,
        0,
        sqlite_description("offer"),
    );
    sqlite_send(&mut controller_ws, offer.clone()).await;
    sqlite_next_frame(&mut controller_ws, "rtc.accepted").await;
    let forwarded = sqlite_next_frame(&mut host_ws, "rtc.signal").await;
    assert_eq!(forwarded["fromDeviceId"], controller_id);
    assert_eq!(
        forwarded["fromEndpointId"],
        sqlite_endpoint_id(&controller_peer)
    );
    assert_eq!(forwarded["signal"], offer["signal"]);

    sqlite_send(&mut controller_ws, offer).await;
    assert_eq!(
        sqlite_next_frame(&mut controller_ws, "error").await["code"],
        "stale"
    );

    let answer = negotiation.signal(&host_device_id, &host_peer, 0, sqlite_description("answer"));
    sqlite_send(&mut host_ws, answer.clone()).await;
    sqlite_next_frame(&mut host_ws, "rtc.accepted").await;
    assert_eq!(
        sqlite_next_frame(&mut controller_ws, "rtc.signal").await["signal"],
        answer["signal"]
    );

    let candidate = json!({
        "type": "candidate",
        "candidate": "candidate:1 1 UDP 1 192.0.2.1 9999 typ host",
        "sdpMid": "data",
        "sdpMLineIndex": 0,
        "usernameFragment": null,
    });
    sqlite_send(
        &mut controller_ws,
        negotiation.signal(&controller_id, &controller_peer, 1, candidate.clone()),
    )
    .await;
    sqlite_next_frame(&mut controller_ws, "rtc.accepted").await;
    assert_eq!(
        sqlite_next_frame(&mut host_ws, "rtc.signal").await["signal"],
        candidate
    );

    assert!(!owner_id.is_empty());
    assert!(!guest_id.is_empty());
}

struct SqliteTunnel {
    host: String,
    host_device: String,
    session: String,
    id: uuid::Uuid,
}

impl SqliteTunnel {
    fn open(&self, device: &str, peer: &SigningKey) -> Value {
        let context = json!({
            "hostId": self.host,
            "sessionId": self.session,
            "hostDeviceId": self.host_device,
            "fromDeviceId": device,
            "negotiationId": self.id,
            "grantRevision": 1,
        });
        let certificate =
            URL_SAFE_NO_PAD.encode(b"opaque certificate; native clients validate its DER");
        let mut signed = context.clone();
        signed["certificate"] = json!(certificate);
        let mut message = b"tiktools.relay.tls.v1\0".to_vec();
        message.extend_from_slice(crate::remote::canonical_json(&signed).as_bytes());
        json!({
            "type": "relay.open",
            "announcement": {
                "context": context,
                "certificate": certificate,
                "signature": URL_SAFE_NO_PAD.encode(peer.sign(&message).to_bytes()),
            },
        })
    }

    fn data(&self, sequence: i64, bytes: &[u8]) -> Value {
        json!({
            "type": "relay.data",
            "tunnelId": self.id,
            "sessionId": self.session,
            "sequence": sequence,
            "data": URL_SAFE_NO_PAD.encode(bytes),
        })
    }

    fn close(&self, sequence: i64) -> Value {
        json!({
            "type": "relay.close",
            "tunnelId": self.id,
            "sessionId": self.session,
            "sequence": sequence,
        })
    }
}

#[tokio::test]
async fn sqlite_opaque_relay_tunnel_preserves_scope_sequence_and_fencing() {
    let served = served_fixture().await;
    let fixture = &served.fixture;
    let (_owner_id, owner_cookie) =
        crate::test_support::sign_up_user(&fixture.context, "tunnel-owner").await;
    let (guest_id, guest_cookie) =
        crate::test_support::sign_up_user(&fixture.context, "tunnel-guest").await;

    let (status, _, host) = sqlite_call(
        fixture,
        Some(&owner_cookie),
        "POST",
        "/api/v3/remote/hosts",
        Some(json!({"name": "Tunnel host", "protocolVersion": 1})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{host}");
    let host_id = host["id"].as_str().unwrap().to_owned();
    let host_signing = sqlite_key();
    let host_peer = sqlite_key();
    let host_device = sqlite_enroll(
        fixture,
        &owner_cookie,
        "Tunnel host device",
        "host",
        Some(&host_id),
        &host_signing,
    )
    .await;
    let host_device_id = host_device["id"].as_str().unwrap().to_owned();
    let controller_signing = sqlite_key();
    let controller_peer = sqlite_key();
    let controller = sqlite_enroll(
        fixture,
        &guest_cookie,
        "Tunnel controller",
        "controller",
        None,
        &controller_signing,
    )
    .await;
    let controller_id = controller["id"].as_str().unwrap().to_owned();
    for (cookie, device, signing, peer) in [
        (&owner_cookie, &host_device_id, &host_signing, &host_peer),
        (
            &guest_cookie,
            &controller_id,
            &controller_signing,
            &controller_peer,
        ),
    ] {
        let (status, result, _) = sqlite_publish(fixture, cookie, device, signing, peer, 0).await;
        assert_eq!(status, StatusCode::OK, "{result}");
    }

    let grant = uuid::Uuid::new_v4();
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    sqlite_query("INSERT INTO cloud_remote_grants(id,host_id,device_id,requester_user_id,role,policy,status,revision,confirmed_revision,created_at,updated_at) VALUES(?,?,?,?,?,?, 'active',1,1,?,?)")
        .bind(grant.to_string())
        .bind(&host_id)
        .bind(&controller_id)
        .bind(&guest_id)
        .bind("observer")
        .bind("{}")
        .bind(&now)
        .bind(&now)
        .execute(fixture.store.pool())
        .await
        .unwrap();

    let (status, host_ticket) = sqlite_ticket(
        fixture,
        &owner_cookie,
        &host_id,
        &host_device_id,
        "host",
        &host_signing,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{host_ticket}");
    let (mut host_ws, _) = sqlite_connect(&served, host_ticket["ticket"].as_str().unwrap()).await;
    let (status, controller_ticket) = sqlite_ticket(
        fixture,
        &guest_cookie,
        &host_id,
        &controller_id,
        "controller",
        &controller_signing,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{controller_ticket}");
    let (mut controller_ws, ready) =
        sqlite_connect(&served, controller_ticket["ticket"].as_str().unwrap()).await;
    let tunnel = SqliteTunnel {
        host: host_id,
        host_device: host_device_id.clone(),
        session: ready["sessionId"].as_str().unwrap().to_owned(),
        id: uuid::Uuid::new_v4(),
    };

    sqlite_send(
        &mut controller_ws,
        tunnel.open(&controller_id, &controller_signing),
    )
    .await;
    assert_eq!(
        sqlite_next_frame(&mut controller_ws, "error").await["code"],
        "forbidden"
    );
    let count: i64 = sqlite_query_scalar("SELECT count(*) FROM cloud_remote_relay_tunnels")
        .fetch_one(fixture.store.pool())
        .await
        .unwrap();
    assert_eq!(count, 0, "invalid proofs cannot reserve tunnel state");

    let open = tunnel.open(&controller_id, &controller_peer);
    sqlite_send(&mut controller_ws, open.clone()).await;
    sqlite_next_frame(&mut controller_ws, "relay.accepted").await;
    let delivered = sqlite_next_frame(&mut host_ws, "relay.open").await;
    assert_eq!(delivered["announcement"], open["announcement"]);
    assert_eq!(
        delivered["fromEndpointId"],
        sqlite_endpoint_id(&controller_peer)
    );
    assert!(delivered.get("__targetFencing").is_none());

    sqlite_send(&mut controller_ws, open).await;
    assert_eq!(
        sqlite_next_frame(&mut controller_ws, "error").await["code"],
        "stale"
    );
    sqlite_send(&mut controller_ws, tunnel.data(0, b"before answer")).await;
    assert_eq!(
        sqlite_next_frame(&mut controller_ws, "error").await["code"],
        "stale"
    );

    let stored_tunnels: i64 = sqlite_query_scalar(
        "SELECT count(*) FROM cloud_remote_relay_tunnels WHERE id=? AND NOT answered AND NOT closed",
    )
    .bind(tunnel.id.to_string())
    .fetch_one(fixture.store.pool())
    .await
    .unwrap();
    assert_eq!(stored_tunnels, 1);

    let answer = tunnel.open(&host_device_id, &host_peer);
    sqlite_send(&mut host_ws, answer.clone()).await;
    sqlite_next_frame(&mut host_ws, "relay.accepted").await;
    assert_eq!(
        sqlite_next_frame(&mut controller_ws, "relay.open").await["announcement"],
        answer["announcement"]
    );

    for sequence in 0..3 {
        let payload = tunnel.data(sequence, &vec![sequence as u8; 1024]);
        sqlite_send(&mut controller_ws, payload.clone()).await;
        let ack = sqlite_next_frame(&mut controller_ws, "relay.accepted").await;
        assert_eq!(ack["sequence"], sequence);
        let received = sqlite_next_frame(&mut host_ws, "relay.data").await;
        assert_eq!(received["data"], payload["data"]);
        assert_eq!(received["sequence"], sequence);
        assert_eq!(received["fromDeviceId"], controller_id);
        assert!(received.get("__targetFencing").is_none());
    }
    sqlite_send(&mut controller_ws, tunnel.data(2, b"replayed")).await;
    assert_eq!(
        sqlite_next_frame(&mut controller_ws, "error").await["code"],
        "stale"
    );
    sqlite_send(&mut host_ws, tunnel.data(0, b"encrypted response")).await;
    sqlite_next_frame(&mut host_ws, "relay.accepted").await;
    assert_eq!(
        sqlite_next_frame(&mut controller_ws, "relay.data").await["sequence"],
        0
    );
    sqlite_send(&mut controller_ws, tunnel.close(3)).await;
    sqlite_next_frame(&mut controller_ws, "relay.accepted").await;
    sqlite_next_frame(&mut host_ws, "relay.close").await;
    sqlite_send(&mut host_ws, tunnel.data(1, b"closed stream")).await;
    assert_eq!(
        sqlite_next_frame(&mut host_ws, "error").await["code"],
        "stale"
    );

    let commands: i64 = sqlite_query_scalar("SELECT count(*) FROM cloud_remote_commands")
        .fetch_one(fixture.store.pool())
        .await
        .unwrap();
    assert_eq!(
        commands, 0,
        "opaque records must not become backend commands"
    );
}

fn sqlite_signed_package(
    dir: &std::path::Path,
    signing: &tiktools_plugin_package::SigningKey,
    namespace: &str,
    plugin_id: &str,
    version: &str,
) -> (std::path::PathBuf, String, i64, Vec<u8>) {
    use tiktools_plugin_package::{pack, sign_archive, PackRequest};
    let plugin_dir = dir.join(format!("{plugin_id}-{version}"));
    std::fs::create_dir_all(&plugin_dir).unwrap();
    let manifest_path = plugin_dir.join("tiktools.plugin.json");
    std::fs::write(
        &manifest_path,
        serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "id": plugin_id,
            "name": plugin_id,
            "version": version,
            "runtime": "process",
            "entry": "index.js",
            "protocolVersion": 1,
            "publisher": namespace,
            "description": "SQLite publication pipeline fixture.",
            "license": "MIT",
            "engines": {"tiktools": ">=0.4.0"},
            "categories": ["audio"],
        }))
        .unwrap(),
    )
    .unwrap();
    let entry_path = plugin_dir.join("index.js");
    std::fs::write(&entry_path, b"module.exports = {};").unwrap();
    let package_path = dir.join(format!("{plugin_id}-{version}.plugin"));
    pack(&PackRequest {
        manifest: manifest_path,
        entry: Some(entry_path),
        output: package_path.clone(),
        target: None,
    })
    .unwrap();
    sign_archive(&package_path, signing).unwrap();
    let digest = tiktools_plugin_package::Sha256Digest::of_file(&package_path)
        .unwrap()
        .to_string();
    let bytes = std::fs::read(&package_path).unwrap();
    let size = i64::try_from(bytes.len()).unwrap();
    (package_path, digest, size, bytes)
}

async fn sqlite_fake_clam() -> (crate::scanner::ClamAv, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let scanner = crate::scanner::ClamAv::new(listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut command = [0u8; 10];
                if socket.read_exact(&mut command).await.is_err() {
                    return;
                }
                if &command != b"zINSTREAM\0" {
                    return;
                }
                loop {
                    let mut size = [0u8; 4];
                    if socket.read_exact(&mut size).await.is_err() {
                        return;
                    }
                    let size = u32::from_be_bytes(size) as usize;
                    if size == 0 {
                        break;
                    }
                    let mut chunk = vec![0u8; size];
                    if socket.read_exact(&mut chunk).await.is_err() {
                        return;
                    }
                }
                let _ = socket.write_all(b"stream: OK\0").await;
            });
        }
    });
    (scanner, server)
}

#[tokio::test]
async fn sqlite_publication_pipeline_releases_moderate_and_prepare_through_routes() {
    let fixture = fixture().await;
    let (owner_id, owner_cookie) =
        crate::test_support::sign_up_user(&fixture.context, "pipeline-owner").await;
    let (_admin_id, admin_cookie) =
        crate::test_support::sign_up_user(&fixture.context, "pipeline-admin").await;
    let (moderator_id, moderator_cookie) =
        crate::test_support::sign_up_user(&fixture.context, "pipeline-moderator").await;
    let (_outsider_id, outsider_cookie) =
        crate::test_support::sign_up_user(&fixture.context, "pipeline-outsider").await;

    let namespace = "sqlitepub";
    let (status, _, publisher) = sqlite_call(
        &fixture,
        Some(&owner_cookie),
        "POST",
        "/api/v1/publishers",
        Some(json!({"namespace": namespace})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{publisher}");
    let publisher_id = publisher["id"].as_str().unwrap().to_owned();
    assert_eq!(publisher["status"], "pending");

    sqlite_query("INSERT INTO cloud_account_roles(user_id,role) VALUES(?,'admin')")
        .bind(&_admin_id)
        .execute(fixture.store.pool())
        .await
        .unwrap();
    sqlite_query("INSERT INTO cloud_account_roles(user_id,role) VALUES(?,'moderator')")
        .bind(&moderator_id)
        .execute(fixture.store.pool())
        .await
        .unwrap();
    let approve_path = format!("/api/v1/admin/publishers/{publisher_id}/approve");
    let (status, _, _) =
        sqlite_call(&fixture, Some(&admin_cookie), "POST", &approve_path, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _, publishers) = sqlite_call(
        &fixture,
        Some(&owner_cookie),
        "GET",
        "/api/v1/publishers",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{publishers}");
    assert_eq!(publishers[0]["status"], "approved");

    use tiktools_plugin_package::{KeyId, SigningKey as PackageSigningKey};
    let signing = PackageSigningKey::generate(
        KeyId::parse("key-sqlite-pipeline").unwrap(),
        Some(namespace.into()),
    )
    .unwrap();
    let key_row = uuid::Uuid::new_v4();
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    sqlite_query("INSERT INTO cloud_publisher_keys(id,publisher_id,key_id,public_key,fingerprint,status,requested_by,created_at) VALUES(?,?,?,?,?,'approved',?,?)")
        .bind(key_row.to_string())
        .bind(&publisher_id)
        .bind(signing.public_key().key_id.as_str())
        .bind(&signing.public_key().public_key)
        .bind(signing.public_key().fingerprint().unwrap().to_string())
        .bind(&owner_id)
        .bind(&now)
        .execute(fixture.store.pool())
        .await
        .unwrap();

    let package_dir = tempfile::tempdir().unwrap();
    let plugin_id = format!("{namespace}.plugin");
    let (_package_path, digest, size, package_bytes) =
        sqlite_signed_package(package_dir.path(), &signing, namespace, &plugin_id, "1.0.0");

    let create_request = Request::builder()
        .method("POST")
        .uri("/api/v1/plugins/uploads")
        .header(header::ORIGIN, "https://cloud.example.test")
        .header(header::COOKIE, &owner_cookie)
        .header(header::CONTENT_TYPE, "application/json")
        .header("idempotency-key", "sqlite-pipeline-upload-0001")
        .body(Body::from(
            json!({"publisherId": publisher_id, "size": size, "sha256": digest}).to_string(),
        ))
        .unwrap();
    let response = fixture.app.clone().oneshot(create_request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let reservation: Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 16 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let upload_id = reservation["id"].as_str().unwrap().to_owned();
    let signed = url::Url::parse(reservation["url"].as_str().unwrap()).unwrap();
    let upload_uri = format!("{}?{}", signed.path(), signed.query().unwrap());
    let mut upload_request = Request::builder().method("PUT").uri(&upload_uri);
    for (name, value) in reservation["headers"].as_object().unwrap() {
        upload_request = upload_request.header(name.as_str(), value.as_str().unwrap());
    }
    let response = fixture
        .app
        .clone()
        .oneshot(
            upload_request
                .body(Body::from(package_bytes.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    let complete_path = format!("/api/v1/plugins/uploads/{upload_id}/complete");
    let (status, _, complete) =
        sqlite_call(&fixture, Some(&owner_cookie), "POST", &complete_path, None).await;
    assert_eq!(status, StatusCode::OK, "{complete}");
    assert_eq!(complete["status"], "quarantined");

    let (status, _, release) = sqlite_call(
        &fixture,
        Some(&owner_cookie),
        "POST",
        "/api/v1/plugins/releases",
        Some(json!({
            "uploadId": upload_id,
            "publisherKeyId": key_row,
            "pluginId": plugin_id,
            "version": "1.0.0",
            "target": "any",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{release}");
    let release_id = release["id"].as_str().unwrap().to_owned();
    assert_eq!(release["status"], "awaiting_verification");

    let (scanner, scanner_server) = sqlite_fake_clam().await;
    let workers = fixture.store.workers();
    assert!(
        crate::worker::once_with_repository(&workers, &fixture.object_storage, &scanner,)
            .await
            .unwrap()
    );
    let release_path = format!("/api/v1/plugins/releases/{release_id}");
    let (status, _, verified_release) =
        sqlite_call(&fixture, Some(&owner_cookie), "GET", &release_path, None).await;
    assert_eq!(status, StatusCode::OK, "{verified_release}");
    assert_eq!(verified_release["status"], "antivirus_passed");

    let (status, _, queue) = sqlite_call(
        &fixture,
        Some(&moderator_cookie),
        "GET",
        "/api/v1/moderation/releases",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{queue}");
    assert!(queue["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|item| item["id"] == release_id));
    let (status, _, forbidden_queue) = sqlite_call(
        &fixture,
        Some(&outsider_cookie),
        "GET",
        "/api/v1/moderation/releases",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{forbidden_queue}");

    let inspection_path = format!("/api/v1/moderation/releases/{release_id}/inspection");
    let (status, _, inspection) = sqlite_call(
        &fixture,
        Some(&moderator_cookie),
        "POST",
        &inspection_path,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{inspection}");
    let inspection_url = url::Url::parse(inspection["url"].as_str().unwrap()).unwrap();
    let inspection_uri = format!(
        "{}?{}",
        inspection_url.path(),
        inspection_url.query().unwrap()
    );
    let response = fixture
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri(&inspection_uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let inspected = axum::body::to_bytes(response.into_body(), size as usize + 1024)
        .await
        .unwrap();
    assert_eq!(&inspected[..], &package_bytes[..]);

    let decision_path = format!("/api/v1/moderation/releases/{release_id}/decision");
    let (status, _, decision) = sqlite_call(
        &fixture,
        Some(&moderator_cookie),
        "POST",
        &decision_path,
        Some(json!({"decision": "approve", "reasonCode": "policy_reviewed"})),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{decision}");
    let review_path = format!("/api/v1/plugins/releases/{release_id}/review");
    let (status, _, review) =
        sqlite_call(&fixture, Some(&owner_cookie), "GET", &review_path, None).await;
    assert_eq!(status, StatusCode::OK, "{review}");
    assert_eq!(review["decision"], "approve");

    let publish_path = format!("/api/v1/plugins/releases/{release_id}/publish");
    let (status, _, publication) = sqlite_call(
        &fixture,
        Some(&moderator_cookie),
        "POST",
        &publish_path,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{publication}");
    assert_eq!(publication["status"], "queued");
    let job_id = publication["jobId"].as_str().unwrap().to_owned();

    assert!(crate::publication_worker::once_with_repository(
        &workers,
        &fixture.object_storage,
        &scanner,
    )
    .await
    .unwrap());
    let (job_status, result_class, prepared_key, prepared_version): (String, Option<String>, Option<String>, Option<String>) =
        sqlite_query_as("SELECT status,result_class,prepared_key,prepared_version_id FROM cloud_publication_jobs WHERE id=?")
            .bind(&job_id)
            .fetch_one(fixture.store.pool())
            .await
            .unwrap();
    assert_eq!(job_status, "prepared");
    assert_eq!(result_class.as_deref(), Some("prepared"));
    assert!(prepared_key.is_some());
    assert!(prepared_version.is_some());

    let listing_path = format!("/api/v1/publishers/{publisher_id}/releases");
    let (status, _, listing) =
        sqlite_call(&fixture, Some(&owner_cookie), "GET", &listing_path, None).await;
    assert_eq!(status, StatusCode::OK, "{listing}");
    let item = listing["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == release_id)
        .unwrap();
    assert_eq!(item["status"], "review_approved");
    assert_eq!(item["verification"]["status"], "antivirus_passed");
    assert_eq!(item["moderation"]["decision"], "approve");
    let (status, _, outsider_listing) =
        sqlite_call(&fixture, Some(&outsider_cookie), "GET", &listing_path, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{outsider_listing}");

    let trust = sqlite_registry_trust(namespace, &signing);
    let candidate = crate::snapshot_worker::build_sqlite(
        fixture.store.pool(),
        &fixture.object_storage,
        &scanner,
        sqlite_snapshot_inputs(&trust),
    )
    .await
    .unwrap()
    .expect("the prepared publication job must produce a candidate");
    let manifest = crate::snapshot_verify::verify_sqlite(
        fixture.store.pool(),
        &fixture.object_storage,
        &scanner,
        &trust.seed,
        candidate,
        &trust.root,
        &trust.index_public,
    )
    .await
    .unwrap();
    crate::snapshot_promotion::record_verified_sqlite(
        fixture.store.pool(),
        candidate,
        &manifest,
        "sqlite-operator",
        "sqlite registry integration test",
    )
    .await
    .unwrap();
    let published = crate::snapshot_publish::publish_sqlite(
        fixture.store.pool(),
        &fixture.object_storage,
        &scanner,
        &sqlite_snapshot_inputs(&trust),
        candidate,
        "sqlite-operator",
    )
    .await
    .unwrap();
    assert_eq!(published.generation, 1);
    assert_eq!(published.release_count, 1);

    let direct_current = fixture.store.registry().current_generation().await.unwrap();
    let generation_rows: Vec<(i64, String)> = sqlite_query_as(
        "SELECT generation,status FROM cloud_registry_generations ORDER BY generation",
    )
    .fetch_all(fixture.store.pool())
    .await
    .unwrap();
    println!(
        "registry rows after publish: {generation_rows:?}; direct current: {direct_current:?}"
    );
    let (status, _, current) =
        sqlite_call(&fixture, None, "GET", "/api/v1/registry/current", None).await;
    assert_eq!(status, StatusCode::OK, "{current}");
    assert_eq!(current["generation"], 1);
    assert_eq!(current["releaseCount"], 1);
    assert_eq!(current["manifestSha256"], published.manifest_sha256);

    let package_path: String = sqlite_query_scalar(
        "SELECT path FROM cloud_registry_generation_files WHERE generation=1 AND path LIKE 'packages/%' ORDER BY path LIMIT 1",
    )
    .fetch_one(fixture.store.pool())
    .await
    .unwrap();
    let registry_file_path = format!("/api/v1/registry/generations/1/files/{package_path}");
    let response = fixture
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri(&registry_file_path)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let served_package = axum::body::to_bytes(response.into_body(), size as usize + 1024)
        .await
        .unwrap();
    assert_eq!(&served_package[..], &package_bytes[..]);

    scanner_server.abort();
}

struct SqliteRegistryTrust {
    seed: std::path::PathBuf,
    root: tiktools_plugin_package::TrustedKey,
    index_json: Vec<u8>,
    index_public: tiktools_plugin_package::PublicKey,
    _dir: tempfile::TempDir,
}

fn sqlite_registry_trust(
    namespace: &str,
    publisher: &tiktools_plugin_package::SigningKey,
) -> SqliteRegistryTrust {
    use tiktools_plugin_package::{KeyId, KeyRole, SigningKey as PackageSigningKey, TrustedKey};
    let dir = tempfile::tempdir().unwrap();
    let seed = dir.path().join("seed");
    std::fs::create_dir(&seed).unwrap();
    let root = PackageSigningKey::generate(KeyId::parse("sqlite-root").unwrap(), None).unwrap();
    let index = PackageSigningKey::generate(KeyId::parse("sqlite-index").unwrap(), None).unwrap();
    let index_json = index.to_json();
    let index_public = index.public_key();
    let delegations = vec![
        TrustedKey::new(index_public.clone(), KeyRole::Index),
        TrustedKey::new(publisher.public_key(), KeyRole::Publisher).publisher(namespace),
    ];
    tiktools_plugin_registry::IndexWriter::open(&seed, "fixture", Some(index))
        .init(&root, delegations, None, None)
        .unwrap();
    SqliteRegistryTrust {
        seed,
        root: TrustedKey::new(root.public_key(), KeyRole::Root),
        index_json,
        index_public,
        _dir: dir,
    }
}

fn sqlite_snapshot_inputs(trust: &SqliteRegistryTrust) -> crate::snapshot_worker::Inputs {
    crate::snapshot_worker::Inputs {
        seed: trust.seed.clone(),
        root: trust.root.clone(),
        index: tiktools_plugin_package::SigningKey::from_json(&trust.index_json).unwrap(),
    }
}
