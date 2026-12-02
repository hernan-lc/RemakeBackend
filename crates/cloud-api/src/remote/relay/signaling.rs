//! Device-signed SDP/ICE over the existing authenticated, fenced WSS relay.
//! Negotiation conveys no RPC authority and never creates business commands.
use super::*;
use serde::{Deserialize, Serialize};

const DOMAIN: &[u8] = b"tiktools.webrtc.signal.v1\0";

pub(crate) fn capabilities() -> Value {
    json!({"protocolVersion":1,"supported":true,"frameType":"rtc.signal",
        "signatureDomain":"tiktools.webrtc.signal.v1","iceConfigurationPath":"/api/v3/remote/rtc-config","sdpBytes":65536,
        "candidateBytes":2048,"signalsPerSide":65,"negotiationSeconds":60,
        "parallelNegotiationsPerSession":4,
        "applicationRelay":{"supported":true,"protocolVersion":1,
            "frameTypes":["relay.open","relay.data","relay.close"],"recordBytes":16384,
            "encryption":"mutual-tls-1.3","signatureDomain":"tiktools.relay.tls.v1",
            "clientKinds":["desktop","agent"]}})
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SignalFrame {
    r#type: String,
    negotiation_id: Uuid,
    session_id: Uuid,
    host_device_id: Uuid,
    sequence: u32,
    signal: Signal,
    signature: String,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "camelCase", deny_unknown_fields)]
enum Signal {
    Offer {
        sdp: String,
    },
    Answer {
        sdp: String,
    },
    Candidate {
        candidate: String,
        #[serde(rename = "sdpMid")]
        sdp_mid: Option<String>,
        #[serde(rename = "sdpMLineIndex")]
        sdp_m_line_index: Option<u16>,
        #[serde(rename = "usernameFragment")]
        username_fragment: Option<String>,
    },
    EndOfCandidates,
}
impl Signal {
    fn valid(&self) -> bool {
        let field = |s: &Option<String>, limit| {
            s.as_ref()
                .is_none_or(|s| s.len() <= limit && !s.chars().any(char::is_control))
        };
        match self {
            Self::Offer { sdp } | Self::Answer { sdp } => {
                sdp.len() <= 64 * 1024
                    && !sdp.contains('\0')
                    && (sdp.starts_with("v=0\r\n") || sdp.starts_with("v=0\n"))
                    && sdp.lines().any(|line| line.starts_with("a=fingerprint:"))
            }
            Self::Candidate {
                candidate,
                sdp_mid,
                sdp_m_line_index,
                username_fragment,
            } => {
                candidate.starts_with("candidate:")
                    && candidate.len() <= 2048
                    && !candidate.chars().any(char::is_control)
                    && field(sdp_mid, 64)
                    && sdp_m_line_index.is_none_or(|index| index < 32)
                    && field(username_fragment, 256)
            }
            Self::EndOfCandidates => true,
        }
    }
}

pub(super) async fn handle(
    state: &AppState,
    actor: &Authorized,
    raw: Value,
    fencing: i64,
) -> String {
    let Ok(input) = serde_json::from_value::<SignalFrame>(raw) else {
        return frame("error", json!({"code":"invalidFrame"}));
    };
    let id = input.negotiation_id;
    let seq = input.sequence;
    if state.peer.relay_only {
        return frame(
            "error",
            json!({"code":"directUnavailable","negotiationId":id}),
        );
    }
    match forward(state, actor, input, fencing).await {
        Ok(()) => frame("rtc.accepted", json!({"negotiationId":id,"sequence":seq})),
        Err(code) => frame("error", json!({"code":code,"negotiationId":id})),
    }
}

async fn forward(
    state: &AppState,
    actor: &Authorized,
    input: SignalFrame,
    fencing: i64,
) -> Result<(), &'static str> {
    if input.r#type != "rtc.signal"
        || !input.signal.valid()
        || input.sequence > 64
        || input.signature.len() != 86
    {
        return Err("invalidFrame");
    }
    if matches!(actor.role, Role::Controller) && actor.session != Some(input.session_id)
        || matches!(actor.role, Role::Host) && actor.device != input.host_device_id
    {
        return Err("forbidden");
    }
    let offer = matches!(input.signal, Signal::Offer { .. });
    let answer = matches!(input.signal, Signal::Answer { .. });
    if offer && (!matches!(actor.role, Role::Controller) || input.sequence != 0)
        || answer && (!matches!(actor.role, Role::Host) || input.sequence != 0)
    {
        return Err("invalidFrame");
    }
    super::super::throttle(
        state,
        &RequestId::fresh(),
        &actor.device.to_string(),
        "rtc-signal",
        240,
    )
    .await
    .map_err(|_| "rateLimited")?;
    let mut tx = state.pool.begin().await.map_err(|_| "temporaryFailure")?;
    // Lock the session while counting offers. Permission writers are ordered
    // against this check; a cached socket ticket alone is insufficient.
    let (resource_kind, resource) = match actor.role {
        Role::Host => ("host", actor.host),
        Role::Controller => ("session", input.session_id),
    };
    let row = cloud_persistence::remote_rtc::rtc_signal_context(
        &mut tx,
        input.session_id,
        actor.host,
        input.host_device_id,
        resource_kind,
        resource,
        state.remote.node(),
        fencing,
    )
    .await
    .map_err(|_| "temporaryFailure")?
    .ok_or("revoked")?;
    let device: Uuid = row.device_id;
    let revision: i64 = row.revision;
    if matches!(actor.role, Role::Controller)
        && (actor.device != device || actor.grant_revision != revision)
    {
        return Err("revoked");
    }
    let online = cloud_persistence::remote_rtc::rtc_host_lease_online(
        &mut tx,
        actor.host,
        input.host_device_id,
    )
    .await
    .map_err(|_| "temporaryFailure")?;
    if !online {
        return Err("peerOffline");
    }
    let controller_endpoint: String = row.controller_endpoint;
    let host_endpoint: String = row.host_endpoint;
    let endpoint = if matches!(actor.role, Role::Controller) {
        &controller_endpoint
    } else {
        &host_endpoint
    };
    let signal = serde_json::to_value(&input.signal).map_err(|_| "invalidFrame")?;
    let signed = json!({"hostId":actor.host,"sessionId":input.session_id,
        "hostDeviceId":input.host_device_id,"fromDeviceId":actor.device,
        "negotiationId":input.negotiation_id,"grantRevision":revision,
        "sequence":input.sequence,"signal":signal});
    let mut message = DOMAIN.to_vec();
    message.extend_from_slice(super::super::canonical_json(&signed).as_bytes());
    let key = hex::decode(endpoint).map_err(|_| "forbidden")?;
    if !super::super::verify_proof(&key, &message, &input.signature) {
        return Err("forbidden");
    }

    let expires_at = if offer {
        match cloud_persistence::remote_rtc::insert_rtc_offer(
            &mut tx,
            input.negotiation_id,
            input.session_id,
            input.host_device_id,
            &controller_endpoint,
            &host_endpoint,
            revision,
            4,
        )
        .await
        .map_err(|_| "temporaryFailure")?
        {
            cloud_persistence::remote_rtc::RtcOfferInsert::Inserted(expires) => expires,
            cloud_persistence::remote_rtc::RtcOfferInsert::Busy => return Err("busy"),
            cloud_persistence::remote_rtc::RtcOfferInsert::Stale => return Err("stale"),
        }
    } else {
        let persistence_actor = match actor.role {
            Role::Controller => cloud_persistence::remote_rtc::RtcSignalActor::Controller,
            Role::Host if answer => cloud_persistence::remote_rtc::RtcSignalActor::HostAnswer,
            Role::Host => cloud_persistence::remote_rtc::RtcSignalActor::HostContinuation,
        };
        cloud_persistence::remote_rtc::advance_rtc_negotiation(
            &mut tx,
            persistence_actor,
            input.negotiation_id,
            input.session_id,
            input.host_device_id,
            revision,
            &controller_endpoint,
            &host_endpoint,
            input.sequence as i32,
        )
        .await
        .map_err(|_| "temporaryFailure")?
        .ok_or("stale")?
    };
    tx.commit().await.map_err(|_| "temporaryFailure")?;
    let mut forwarded = signed;
    forwarded["type"] = json!("rtc.signal");
    forwarded["fromEndpointId"] = json!(endpoint);
    forwarded["signature"] = json!(input.signature);
    forwarded["expiresAt"] = json!(expires_at.timestamp_millis());
    let sent = match actor.role {
        Role::Controller => {
            state
                .remote
                .send_host(&state.pool, actor.host, &forwarded)
                .await
        }
        Role::Host => {
            state
                .remote
                .route_to_session(&state.pool, input.session_id, &forwarded)
                .await
        }
    };
    if sent {
        Ok(())
    } else {
        Err("peerOffline")
    }
}

#[cfg(test)]
mod tests;
