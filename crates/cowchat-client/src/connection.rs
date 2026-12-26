use cowchat_core::*;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UnixStream};
use tokio::sync::{broadcast, mpsc, oneshot, Mutex};

const MAX_FRAME_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug)]
pub struct PreparedNativeFocusedMessage {
    pub message_id: [u8; 32],
    pub sealed_record: Vec<u8>,
    pub signed_intent: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct PreparedNativeRoomWideMessage {
    pub message_id: [u8; 32],
    pub sealed_record: Vec<u8>,
    pub signed_intent: Vec<u8>,
}

pub fn prepare_native_room_wide_message(
    header: &cowchat_crypto::native_actor::HumanRoomWideHeaderV1,
    generation_secret: &[u8; 32],
    plaintext: &[u8],
    signing_seed: &[u8; 32],
    expected_record_signing_key: &[u8; 32],
) -> Result<PreparedNativeRoomWideMessage, ClientError> {
    let sealed_record = cowchat_crypto::native_actor::seal_human_room_wide_message_v1(
        header,
        generation_secret,
        plaintext,
        signing_seed,
        expected_record_signing_key,
    )
    .map_err(|error| ClientError::Encryption(error.to_string()))?;
    let mut intent = cowchat_core::native_route::RoomWideRoutingIntentV1 {
        room_id: header.room_id,
        source_seat_id: header.seat_id,
        message_id: header.message_id,
        message_commitment: Sha256::digest(&sealed_record).into(),
        signature: [0; 64],
    };
    let preimage = intent
        .signing_preimage()
        .ok_or_else(|| ClientError::Encryption("invalid native room-wide route".into()))?;
    intent.signature = SigningKey::from_bytes(signing_seed)
        .sign(&preimage)
        .to_bytes();
    let signed_intent = intent
        .wire_bytes()
        .ok_or_else(|| ClientError::Encryption("invalid native room-wide route".into()))?;
    Ok(PreparedNativeRoomWideMessage {
        message_id: header.message_id,
        sealed_record,
        signed_intent,
    })
}

/// Native seat material needed to seal one focused hosted send.
pub struct NativeFocusedMaterial<'a> {
    pub chain_instance_id: [u8; 32],
    pub header: &'a cowchat_crypto::native_actor::HumanFocusedHeaderV1,
    pub generation_secret: &'a [u8; 32],
    pub paired_salt: &'a [u8; 32],
    pub signing_seed: &'a [u8; 32],
    pub expected_record_signing_key: &'a [u8; 32],
    pub claim_generation: u64,
}

pub struct NativeRoomWideMaterial<'a> {
    pub chain_instance_id: [u8; 32],
    pub header: &'a cowchat_crypto::native_actor::HumanRoomWideHeaderV1,
    pub generation_secret: &'a [u8; 32],
    pub paired_salt: &'a [u8; 32],
    pub signing_seed: &'a [u8; 32],
    pub expected_record_signing_key: &'a [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SendDeliveryStatus {
    CommittedRoutingPending,
    Routed,
    /// The append committed, but this client cannot interpret the delivery state.
    /// This never implies routing succeeded or that the append should be retried.
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Debug)]
pub struct PreparedSendResult {
    pub message: ChatMessage,
    pub delivery_status: Option<SendDeliveryStatus>,
}

/// Prepare one native sealed record and one pre-append focused intent. Retain
/// both exact byte strings for retry after an uncertain network result.
pub fn prepare_native_focused_message(
    header: &cowchat_crypto::native_actor::HumanFocusedHeaderV1,
    generation_secret: &[u8; 32],
    plaintext: &[u8],
    signing_seed: &[u8; 32],
    expected_record_signing_key: &[u8; 32],
    claim_generation: u64,
) -> Result<PreparedNativeFocusedMessage, ClientError> {
    let sealed_record = cowchat_crypto::native_actor::seal_human_focused_message_v1(
        header,
        generation_secret,
        plaintext,
        signing_seed,
        expected_record_signing_key,
    )
    .map_err(|error| ClientError::Encryption(error.to_string()))?;
    let mut intent = cowchat_core::native_route::FocusedRoutingIntentV1 {
        room_id: header.room_id,
        source_seat_id: header.seat_id,
        target_seat_id: header.target_seat_id,
        message_id: header.message_id,
        message_commitment: Sha256::digest(&sealed_record).into(),
        claim_generation,
        signature: [0; 64],
    };
    let preimage = intent
        .signing_preimage()
        .ok_or_else(|| ClientError::Encryption("invalid native route".into()))?;
    intent.signature = SigningKey::from_bytes(signing_seed)
        .sign(&preimage)
        .to_bytes();
    let signed_intent = intent
        .wire_bytes()
        .ok_or_else(|| ClientError::Encryption("invalid native route".into()))?;
    Ok(PreparedNativeFocusedMessage {
        message_id: header.message_id,
        sealed_record,
        signed_intent,
    })
}

fn sign_native_routing_declaration(
    chain_instance_id: [u8; 32],
    room_id: [u8; 32],
    target_handle: &[u8],
    signed_intent: &[u8],
    signing_seed: &[u8; 32],
) -> Result<Vec<u8>, ClientError> {
    let preimage = cowchat_core::native_route::native_room_intent_signing_preimage_v1(
        chain_instance_id,
        room_id,
        target_handle,
        signed_intent,
    )
    .ok_or_else(|| ClientError::Encryption("invalid native Routing declaration".into()))?;
    let signature = SigningKey::from_bytes(signing_seed)
        .sign(&preimage)
        .to_bytes();
    cowchat_core::native_route::native_room_intent_wire_bytes_v1(
        chain_instance_id,
        room_id,
        target_handle,
        signed_intent,
        signature,
    )
    .ok_or_else(|| ClientError::Encryption("invalid native Routing declaration".into()))
}

/// Seal hosted and native views from one plaintext. Persist the returned
/// payload for exact retry. The server authenticates the native bytes but
/// cannot decrypt either view, so the client constructs both together.
pub fn prepare_hosted_native_focused_message(
    hosted_key: &[u8; 32],
    context: &cowchat_core::room_crypto::Context<'_>,
    content: &str,
    target_handle: &str,
    native: NativeFocusedMaterial<'_>,
    reply_to: Option<&str>,
) -> Result<SendMessagePayload, ClientError> {
    if context.message_id != hex::encode(native.header.message_id)
        || !cowchat_crypto::paired_message_id::verify_paired_message_id_v2(
            &native.header.message_id,
            native.paired_salt,
            content.as_bytes(),
        )
        || target_handle.is_empty()
        || target_handle.starts_with('@')
        || reply_to != native.header.reply_to.map(hex::encode).as_deref()
    {
        return Err(ClientError::Encryption(
            "hosted and native focused identities or reply targets do not match".into(),
        ));
    }
    let native_body =
        cowchat_crypto::paired_message_id::paired_body_v2(native.paired_salt, content.as_bytes());
    let prepared = prepare_native_focused_message(
        native.header,
        native.generation_secret,
        &native_body,
        native.signing_seed,
        native.expected_record_signing_key,
        native.claim_generation,
    )?;
    let native_routing_intent = sign_native_routing_declaration(
        native.chain_instance_id,
        native.header.room_id,
        target_handle.as_bytes(),
        &prepared.signed_intent,
        native.signing_seed,
    )?;
    let content =
        cowchat_core::room_crypto::encrypt_paired(hosted_key, context, content, native.paired_salt)
            .map_err(|error| ClientError::Encryption(error.to_string()))?;
    let mut payload = SendMessagePayload {
        message_id: Some(context.message_id.into()),
        room_id: context.room_id.into(),
        key_epoch: Some(context.key_epoch.to_string()),
        content,
        reply_to: reply_to.map(String::from),
        mentions: Vec::new(),
        metadata: serde_json::json!({}),
        native_focused: None,
        native_room_wide: None,
    };
    payload.native_focused = Some(NativeFocusedSend {
        target_handle: target_handle.into(),
        sealed_record_hex: hex::encode(prepared.sealed_record),
        signed_intent_hex: hex::encode(prepared.signed_intent),
        native_routing_intent_hex: hex::encode(native_routing_intent),
    });
    Ok(payload)
}

/// Prepare both encrypted room views for a room-wide human message. The
/// returned bytes are one retry unit and must be persisted before submission.
pub fn prepare_hosted_native_room_wide_message(
    hosted_key: &[u8; 32],
    context: &cowchat_core::room_crypto::Context<'_>,
    content: &str,
    native: NativeRoomWideMaterial<'_>,
    reply_to: Option<&str>,
) -> Result<SendMessagePayload, ClientError> {
    if context.message_id != hex::encode(native.header.message_id)
        || !cowchat_crypto::paired_message_id::verify_paired_message_id_v2(
            &native.header.message_id,
            native.paired_salt,
            content.as_bytes(),
        )
        || reply_to != native.header.reply_to.map(hex::encode).as_deref()
    {
        return Err(ClientError::Encryption(
            "hosted and native room-wide identities or reply targets do not match".into(),
        ));
    }
    let native_body =
        cowchat_crypto::paired_message_id::paired_body_v2(native.paired_salt, content.as_bytes());
    let prepared = prepare_native_room_wide_message(
        native.header,
        native.generation_secret,
        &native_body,
        native.signing_seed,
        native.expected_record_signing_key,
    )?;
    let native_routing_intent = sign_native_routing_declaration(
        native.chain_instance_id,
        native.header.room_id,
        b"",
        &prepared.signed_intent,
        native.signing_seed,
    )?;
    let content =
        cowchat_core::room_crypto::encrypt_paired(hosted_key, context, content, native.paired_salt)
            .map_err(|error| ClientError::Encryption(error.to_string()))?;
    let mut payload = SendMessagePayload {
        message_id: Some(context.message_id.into()),
        room_id: context.room_id.into(),
        key_epoch: Some(context.key_epoch.to_string()),
        content,
        reply_to: reply_to.map(String::from),
        mentions: Vec::new(),
        metadata: serde_json::json!({}),
        native_focused: None,
        native_room_wide: None,
    };
    payload.native_room_wide = Some(NativeRoomWideSend {
        sealed_record_hex: hex::encode(prepared.sealed_record),
        signed_intent_hex: hex::encode(prepared.signed_intent),
        native_routing_intent_hex: hex::encode(native_routing_intent),
    });
    Ok(payload)
}

async fn read_frame_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
) -> std::io::Result<Option<String>> {
    let mut bytes = Vec::with_capacity(4096);
    let read = reader
        .take((MAX_FRAME_BYTES + 1) as u64)
        .read_until(b'\n', &mut bytes)
        .await?;
    if read == 0 {
        return Ok(None);
    }
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "NDJSON frame exceeds 1 MiB limit",
        ));
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cowchat_crypto::native_actor::{
        open_room_wide_source_seat_record_v1, open_source_seat_record_v1,
        ExpectedRoomWideSourceSeatRecordV1, ExpectedSourceSeatRecordV1, HumanFocusedHeaderV1,
        HumanRoomWideHeaderV1, SourceSeatKindV1,
    };
    use futures_util::{SinkExt, StreamExt};
    use tokio::net::TcpListener;
    use tokio_tungstenite::tungstenite::Message;

    /// The debug diagnostic must never carry a payload. `create_invite`'s reply
    /// contains a live `cinv_…` token, and `RUST_LOG=debug` output reaches CI logs
    /// and agent transcripts — the exact channel the invite-hygiene work closes.
    /// Truncation marks exactly the values it shortened, counted after escaping.
    #[test]
    fn the_frame_diagnostic_marks_only_truncated_values() {
        let newlines = format!(r#"{{"type":"{}"}}"#, "\\n".repeat(40));
        let rendered = super::render_frame_diagnostic(&newlines);
        assert!(
            rendered.contains('…'),
            "80 escaped chars were cut: {rendered}"
        );

        let short = r#"{"type":"éééééééééééééééééééééééééééééé"}"#;
        let rendered = super::render_frame_diagnostic(short);
        assert!(!rendered.contains('…'), "30 chars fit in 64: {rendered}");
    }

    /// A malformed error payload keeps its message and never reads as a genuine
    /// `InternalError`.
    #[test]
    fn decode_error_payload_never_invents_internal_error() {
        let missing = super::decode_error_payload(serde_json::json!({"message": "slow down"}));
        assert_eq!(missing.code, ErrorCode::Unknown);
        assert_eq!(missing.message, "slow down");

        let numeric =
            super::decode_error_payload(serde_json::json!({"code": 5, "message": "slow down"}));
        assert_eq!(numeric.code, ErrorCode::Unknown);
        assert_eq!(numeric.message, "slow down");

        let bare = super::decode_error_payload(serde_json::json!({"code": 5}));
        assert_eq!(bare.code, ErrorCode::Unknown);
        assert!(!bare.message.is_empty());

        let unknown_code = super::decode_error_payload(
            serde_json::json!({"code": "quota_exhausted", "message": "upgrade"}),
        );
        assert_eq!(unknown_code.code, ErrorCode::Unknown);
        assert_eq!(unknown_code.message, "upgrade");
    }

    /// An unsolicited event of a type this build does not know reaches
    /// subscribers as `FrameType::Unknown`, and the connection keeps working.
    #[tokio::test]
    async fn an_unknown_event_is_delivered_and_the_connection_stays_usable() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read_half, mut write_half) = tokio::io::split(stream);
            let mut reader = BufReader::new(read_half);
            let register = read_frame_line(&mut reader).await.unwrap().unwrap();
            let register = Frame::from_line(&register).unwrap();
            let ok = Frame::ok(
                register.id.as_deref(),
                serde_json::json!({"agent_id": "probe"}),
            );
            write_half
                .write_all(ok.to_line().unwrap().as_bytes())
                .await
                .unwrap();

            let ping = read_frame_line(&mut reader).await.unwrap().unwrap();
            let ping = Frame::from_line(&ping).unwrap();
            write_half
                .write_all(
                    b"{\"id\":\"evt-1\",\"type\":\"some_future_event\",\"payload\":{\"a\":1}}\n",
                )
                .await
                .unwrap();
            let pong = Frame {
                id: Some("s2".into()),
                reply_to: ping.id.clone(),
                frame_type: FrameType::Pong,
                payload: serde_json::json!({}),
            };
            write_half
                .write_all(pong.to_line().unwrap().as_bytes())
                .await
                .unwrap();
        });

        let client = CowchatClient::connect_tcp(
            &addr.to_string(),
            "test-key",
            "client",
            Some("probe"),
            vec![],
        )
        .await
        .unwrap();
        let mut events = client.subscribe();
        client
            .ping()
            .await
            .expect("the connection survives an unknown event");
        let event = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            loop {
                let event = events.recv().await.unwrap();
                if event.frame.frame_type == FrameType::Unknown {
                    return event;
                }
            }
        })
        .await
        .expect("the unknown event reaches subscribers");
        assert_eq!(event.frame.id.as_deref(), Some("evt-1"));
        server.await.unwrap();
    }

    #[test]
    fn the_frame_diagnostic_never_logs_a_payload() {
        // The real create_invite reply shape: the token rides in the payload.
        let line = r#"{"id":"x","reply_to":"r1","type":"ok","payload":{"token":"cinv_canary_deadbeef","api_key":"k_canary"}}"#;
        let rendered = super::render_frame_diagnostic(line);

        assert!(
            !rendered.contains("cinv_canary_deadbeef"),
            "an invite token must never reach the log: {rendered}"
        );
        assert!(
            !rendered.contains("k_canary"),
            "an api key must never reach the log: {rendered}"
        );
        assert!(
            !rendered.contains("payload"),
            "no part of the payload belongs in the diagnostic: {rendered}"
        );
        assert!(rendered.contains("type=ok"), "{rendered}");
        assert!(rendered.contains("reply_to=r1"), "{rendered}");
    }

    /// The logged fields come from the peer and land in transcripts, so a crafted
    /// `type` must not be able to forge a log line or flood the log.
    #[test]
    fn the_frame_diagnostic_neutralises_a_hostile_type() {
        // Valid JSON whose decoded `type` contains a newline.
        let line = r#"{"type":"ok\nWARN cowchat: auth failed, key=0f1e2d","id":"x"}"#;
        let rendered = super::render_frame_diagnostic(line);
        assert!(
            rendered.contains(r"type=ok\nWARN cowchat"),
            "the hostile type must reach the renderer, escaped: {rendered}"
        );
        assert!(
            !rendered.contains('\n'),
            "a newline in `type` would forge a second log line: {rendered}"
        );

        let long = format!(r#"{{"type":"{}","id":"x"}}"#, "A".repeat(4096));
        let rendered = super::render_frame_diagnostic(&long);
        assert!(
            rendered.len() < 400,
            "a 4 KiB type must not produce a 4 KiB log line: {} chars",
            rendered.len()
        );
    }

    /// A reply this build cannot parse used to fail deserialization and surface as a
    /// timeout. `FrameType::Unknown` removed that accidental backstop, so
    /// `finish_register` must reject it explicitly — otherwise registration
    /// "succeeds", `agent_id` falls back to the literal "unknown", and two such
    /// clients each treat the other's messages as their own.
    ///
    /// Deleting the guard in `finish_register` must make this test fail.
    #[tokio::test]
    async fn register_rejects_a_reply_type_it_does_not_understand() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read_half, mut write_half) = tokio::io::split(stream);
            let mut reader = BufReader::new(read_half);
            let register = read_frame_line(&mut reader).await.unwrap().unwrap();
            let register = Frame::from_line(&register).unwrap();
            let line = format!(
                "{{\"id\":\"s1\",\"reply_to\":\"{}\",\"type\":\"register_ok\",\"payload\":{{}}}}\n",
                register.id.unwrap()
            );
            write_half.write_all(line.as_bytes()).await.unwrap();
        });

        let result = CowchatClient::connect_tcp(
            &addr.to_string(),
            "test-key",
            "client",
            Some("probe"),
            vec![],
        )
        .await;
        match result {
            Err(ClientError::Server { code, .. }) => {
                assert_eq!(code, ErrorCode::UnsupportedProtocol)
            }
            Err(other) => panic!("expected UnsupportedProtocol, got {other:?}"),
            Ok(_) => panic!("an unintelligible reply must not read as a successful register"),
        }
        server.await.unwrap();
    }

    /// The same hole in `request()`: `ping()` discards its response, so without the
    /// guard an unknown reply returns Ok and the caller believes the server answered.
    /// Deleting the guard in `request` must make this test fail.
    #[tokio::test]
    async fn request_rejects_a_reply_type_it_does_not_understand() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read_half, mut write_half) = tokio::io::split(stream);
            let mut reader = BufReader::new(read_half);
            let register = read_frame_line(&mut reader).await.unwrap().unwrap();
            let register = Frame::from_line(&register).unwrap();
            let ok = Frame::ok(
                register.id.as_deref(),
                serde_json::json!({"agent_id": "probe"}),
            );
            write_half
                .write_all(ok.to_line().unwrap().as_bytes())
                .await
                .unwrap();

            let req = read_frame_line(&mut reader).await.unwrap().unwrap();
            let req = Frame::from_line(&req).unwrap();
            let line = format!(
                "{{\"id\":\"s2\",\"reply_to\":\"{}\",\"type\":\"pong_v2\",\"payload\":{{}}}}\n",
                req.id.unwrap()
            );
            write_half.write_all(line.as_bytes()).await.unwrap();
        });

        let client = CowchatClient::connect_tcp(
            &addr.to_string(),
            "test-key",
            "client",
            Some("probe"),
            vec![],
        )
        .await
        .unwrap();
        match client.ping().await {
            Err(ClientError::Server { code, .. }) => {
                assert_eq!(code, ErrorCode::UnsupportedProtocol)
            }
            Err(other) => panic!("expected UnsupportedProtocol, got {other:?}"),
            Ok(()) => panic!("ping must not report success for a reply it cannot read"),
        }
        server.await.unwrap();
    }

    /// Registration must advertise `frame-type-unknown`. The tolerance this
    /// change adds is invisible on the wire, and a version bump cannot signal it
    /// (the server admits exactly `MIN_SUPPORTED_PROTOCOL..=PROTOCOL_VERSION`),
    /// so the capability string is the only way a future server can ever tell
    /// tolerant clients from intolerant ones. Shipping tolerance without the
    /// advert would spend a whole deployment wave advancing nothing detectable.
    #[tokio::test]
    async fn register_advertises_unknown_frame_tolerance() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            // Two connections: one where the caller says nothing about the
            // capability, one where the caller already advertises it.
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.unwrap();
                let (read_half, mut write_half) = tokio::io::split(stream);
                let mut reader = BufReader::new(read_half);
                let register = read_frame_line(&mut reader).await.unwrap().unwrap();
                let register = Frame::from_line(&register).unwrap();
                let payload: RegisterPayload =
                    serde_json::from_value(register.payload.clone()).unwrap();
                assert!(
                    payload
                        .capabilities
                        .iter()
                        .any(|c| c == CAP_FRAME_TYPE_UNKNOWN),
                    "a tolerant client must say so: capabilities were {:?}",
                    payload.capabilities
                );
                // The caller's own capabilities must survive alongside the advert.
                assert!(
                    payload.capabilities.iter().any(|c| c == "caller-cap"),
                    "caller capabilities must not be replaced: {:?}",
                    payload.capabilities
                );
                assert_eq!(
                    payload
                        .capabilities
                        .iter()
                        .filter(|c| c.as_str() == CAP_FRAME_TYPE_UNKNOWN)
                        .count(),
                    1,
                    "the advert must not duplicate one the caller already passed"
                );
                let ok = Frame::ok(
                    register.id.as_deref(),
                    serde_json::json!({"agent_id": "probe"}),
                );
                write_half
                    .write_all(ok.to_line().unwrap().as_bytes())
                    .await
                    .unwrap();
            }
        });

        for caller_caps in [
            vec!["caller-cap".to_string()],
            vec!["caller-cap".to_string(), CAP_FRAME_TYPE_UNKNOWN.to_string()],
        ] {
            CowchatClient::connect_tcp(
                &addr.to_string(),
                "test-key",
                "client",
                Some("probe"),
                caller_caps,
            )
            .await
            .unwrap();
        }
        server.await.unwrap();
    }

    #[test]
    fn delivery_status_keeps_known_states_and_rejects_non_strings() {
        assert_eq!(
            serde_json::from_str::<SendDeliveryStatus>("\"routed\"").unwrap(),
            SendDeliveryStatus::Routed
        );
        assert_eq!(
            serde_json::from_str::<SendDeliveryStatus>("\"committed_routing_pending\"").unwrap(),
            SendDeliveryStatus::CommittedRoutingPending
        );
        assert_eq!(
            serde_json::from_str::<SendDeliveryStatus>("\"new_state\"").unwrap(),
            SendDeliveryStatus::Unknown
        );
        for malformed in ["null", "false", "42", "{}", "[]"] {
            assert!(serde_json::from_str::<SendDeliveryStatus>(malformed).is_err());
        }
    }

    #[tokio::test]
    async fn committed_send_keeps_receipt_when_delivery_status_is_unknown() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read, mut write) = tokio::io::split(stream);
            let mut reader = BufReader::new(read);
            let register =
                Frame::from_line(&read_frame_line(&mut reader).await.unwrap().unwrap()).unwrap();
            write
                .write_all(
                    Frame::ok(
                        register.id.as_deref(),
                        serde_json::json!({"agent_id": "sender"}),
                    )
                    .to_line()
                    .unwrap()
                    .as_bytes(),
                )
                .await
                .unwrap();
            let send =
                Frame::from_line(&read_frame_line(&mut reader).await.unwrap().unwrap()).unwrap();
            assert_eq!(send.frame_type, FrameType::SendMessage);
            assert_eq!(send.payload["message_id"], "committed-message");
            let response = serde_json::json!({
                "message_id": "committed-message", "room_id": "room", "agent_id": "sender",
                "agent_name": "Sender", "content": "committed", "metadata": {},
                "timestamp": "2026-10-11T00:00:00Z", "seq": 42,
                "delivery_status": "future_routing_state"
            });
            write
                .write_all(
                    Frame::ok(send.id.as_deref(), response)
                        .to_line()
                        .unwrap()
                        .as_bytes(),
                )
                .await
                .unwrap();
        });
        let client = CowchatClient::connect_tcp(
            &address.to_string(),
            "test-key",
            "Sender",
            Some("sender"),
            vec![],
        )
        .await
        .unwrap();
        let payload = SendMessagePayload {
            message_id: Some("committed-message".into()),
            room_id: "room".into(),
            content: "committed".into(),
            key_epoch: None,
            reply_to: None,
            metadata: serde_json::json!({}),
            mentions: vec![],
            native_focused: Some(NativeFocusedSend {
                target_handle: "actor".into(),
                sealed_record_hex: "00".into(),
                signed_intent_hex: "00".into(),
                native_routing_intent_hex: "00".into(),
            }),
            native_room_wide: None,
        };
        let result = client
            .append_prepared_message_with_status(&payload)
            .await
            .expect("an unknown delivery state must retain the committed receipt");
        assert_eq!(result.message.message_id, "committed-message");
        assert_eq!(result.message.seq, 42);
        assert!(result.delivery_status.is_some());
        assert_ne!(result.delivery_status, Some(SendDeliveryStatus::Routed));
        assert_ne!(
            result.delivery_status,
            Some(SendDeliveryStatus::CommittedRoutingPending)
        );
        server.await.unwrap();
    }

    #[test]
    fn focused_native_prepare_binds_exact_sealed_record_and_target() {
        let key = SigningKey::from_bytes(&[0x31; 32]);
        let header = HumanFocusedHeaderV1 {
            chain_id: 7,
            room_id: [0x32; 32],
            seat_id: [0x33; 32],
            key_binding_commitment: [0x34; 32],
            key_generation: 2,
            message_id: [0x35; 32],
            target_seat_id: [0x36; 32],
            reply_to: None,
        };
        let secret = [0x37; 32];
        let prepared = prepare_native_focused_message(
            &header,
            &secret,
            b"forecast",
            &key.to_bytes(),
            &key.verifying_key().to_bytes(),
            1,
        )
        .unwrap();
        let opened = open_source_seat_record_v1(
            &prepared.sealed_record,
            &ExpectedSourceSeatRecordV1 {
                chain_id: header.chain_id,
                room_id: header.room_id,
                source_seat_id: header.seat_id,
                source_seat_kind: SourceSeatKindV1::Human,
                gateway_ref: None,
                source_key_binding_commitment: header.key_binding_commitment,
                key_generation: header.key_generation,
                target_seat_id: header.target_seat_id,
            },
            &key.verifying_key().to_bytes(),
            &secret,
        )
        .unwrap();
        assert_eq!(opened.plaintext, b"forecast");
        assert_eq!(opened.paired_salt, None);
        assert_eq!(prepared.signed_intent.len(), 234);
        let commitment = Sha256::digest(&prepared.sealed_record);
        assert_eq!(&prepared.signed_intent[129..161], commitment.as_slice());
        assert_eq!(&prepared.signed_intent[65..97], &header.target_seat_id);
    }

    #[test]
    fn room_wide_native_prepare_signs_untargeted_sealed_record() {
        let key = SigningKey::from_bytes(&[0x61; 32]);
        let header = HumanRoomWideHeaderV1 {
            chain_id: 7,
            room_id: [0x62; 32],
            seat_id: [0x63; 32],
            key_binding_commitment: [0x64; 32],
            key_generation: 2,
            message_id: [0x65; 32],
            reply_to: None,
        };
        let secret = [0x66; 32];
        let prepared = prepare_native_room_wide_message(
            &header,
            &secret,
            b"ordinary room message",
            &key.to_bytes(),
            &key.verifying_key().to_bytes(),
        )
        .unwrap();
        assert_eq!(prepared.signed_intent.len(), 234);
        assert_eq!(&prepared.signed_intent[65..97], &[0; 32]);
        assert_eq!(&prepared.signed_intent[161..169], &[0; 8]);
        assert_eq!(prepared.signed_intent[169], 1);
        assert_eq!(
            &prepared.signed_intent[129..161],
            Sha256::digest(&prepared.sealed_record).as_slice()
        );
        let opened = open_room_wide_source_seat_record_v1(
            &prepared.sealed_record,
            &ExpectedRoomWideSourceSeatRecordV1 {
                chain_id: header.chain_id,
                room_id: header.room_id,
                source_seat_id: header.seat_id,
                source_seat_kind: SourceSeatKindV1::Human,
                gateway_ref: None,
                source_key_binding_commitment: header.key_binding_commitment,
                key_generation: header.key_generation,
            },
            &key.verifying_key().to_bytes(),
            &secret,
        )
        .unwrap();
        assert_eq!(opened.plaintext, b"ordinary room message");
    }

    #[test]
    fn hosted_room_wide_prepare_retains_both_encrypted_views() {
        let key = SigningKey::from_bytes(&[0x71; 32]);
        let paired_id = cowchat_crypto::paired_message_id::paired_message_id_v2(
            &[0x75; 32],
            b"ordinary room message",
        );
        let header = HumanRoomWideHeaderV1 {
            chain_id: 7,
            room_id: [0x72; 32],
            seat_id: [0x73; 32],
            key_binding_commitment: [0x74; 32],
            key_generation: 2,
            message_id: paired_id,
            reply_to: None,
        };
        let message_id = hex::encode(header.message_id);
        let context = cowchat_core::room_crypto::Context {
            room_id: "hosted-room",
            key_epoch: 2,
            message_id: &message_id,
        };
        let hosted_key = [0x76; 32];
        let native_secret = [0x77; 32];
        let payload = prepare_hosted_native_room_wide_message(
            &hosted_key,
            &context,
            "ordinary room message",
            NativeRoomWideMaterial {
                chain_instance_id: [0x79; 32],
                header: &header,
                generation_secret: &native_secret,
                paired_salt: &[0x75; 32],
                signing_seed: &key.to_bytes(),
                expected_record_signing_key: &key.verifying_key().to_bytes(),
            },
            None,
        )
        .unwrap();
        assert!(payload.native_focused.is_none());
        assert_eq!(
            cowchat_core::room_crypto::decrypt(&hosted_key, &context, &payload.content).unwrap(),
            "ordinary room message"
        );
        let persisted = serde_json::to_vec(&payload).unwrap();
        let retry: SendMessagePayload = serde_json::from_slice(&persisted).unwrap();
        let native = retry.native_room_wide.unwrap();
        let declaration = hex::decode(&native.native_routing_intent_hex).unwrap();
        assert_eq!(
            &declaration[..8],
            cowchat_core::native_route::NATIVE_INTENT_MAGIC_V1
        );
        assert_eq!(&declaration[9..41], &[0x79; 32]);
        assert_eq!(&declaration[41..73], &header.room_id);
        assert_eq!(declaration[73], 0);
        let sealed = hex::decode(native.sealed_record_hex).unwrap();
        let opened = open_room_wide_source_seat_record_v1(
            &sealed,
            &ExpectedRoomWideSourceSeatRecordV1 {
                chain_id: header.chain_id,
                room_id: header.room_id,
                source_seat_id: header.seat_id,
                source_seat_kind: SourceSeatKindV1::Human,
                gateway_ref: None,
                source_key_binding_commitment: header.key_binding_commitment,
                key_generation: header.key_generation,
            },
            &key.verifying_key().to_bytes(),
            &native_secret,
        )
        .unwrap();
        assert_eq!(opened.plaintext, b"ordinary room message");
        assert_eq!(opened.paired_salt, Some([0x75; 32]));
        assert!(cowchat_core::room_crypto::encrypt_paired(
            &hosted_key,
            &context,
            "other text",
            &[0x75; 32]
        )
        .is_err());
    }

    #[test]
    fn focused_hosted_prepare_seals_both_views_from_one_plaintext() {
        let key = SigningKey::from_bytes(&[0x31; 32]);
        let paired_id =
            cowchat_crypto::paired_message_id::paired_message_id_v2(&[0x35; 32], b"forecast");
        let header = HumanFocusedHeaderV1 {
            chain_id: 7,
            room_id: [0x32; 32],
            seat_id: [0x33; 32],
            key_binding_commitment: [0x34; 32],
            key_generation: 2,
            message_id: paired_id,
            target_seat_id: [0x36; 32],
            reply_to: None,
        };
        let message_id = hex::encode(header.message_id);
        let context = cowchat_core::room_crypto::Context {
            room_id: "hosted-room",
            key_epoch: 2,
            message_id: &message_id,
        };
        let hosted_key = [0x38; 32];
        let native_secret = [0x37; 32];
        let payload = prepare_hosted_native_focused_message(
            &hosted_key,
            &context,
            "forecast",
            "financial_planner",
            NativeFocusedMaterial {
                chain_instance_id: [0x39; 32],
                header: &header,
                generation_secret: &native_secret,
                paired_salt: &[0x35; 32],
                signing_seed: &key.to_bytes(),
                expected_record_signing_key: &key.verifying_key().to_bytes(),
                claim_generation: 1,
            },
            None,
        )
        .unwrap();
        assert_eq!(
            cowchat_core::room_crypto::decrypt(&hosted_key, &context, &payload.content).unwrap(),
            "forecast"
        );
        // A persisted public send contains ciphertext and the digest only.
        let public = serde_json::to_string(&payload).unwrap();
        assert!(!public.contains(&hex::encode([0x35; 32])));
        assert!(!public.contains("forecast"));
        let focused = payload.native_focused.unwrap();
        assert_eq!(focused.target_handle, "financial_planner");
        let declaration = hex::decode(&focused.native_routing_intent_hex).unwrap();
        assert_eq!(
            &declaration[..8],
            cowchat_core::native_route::NATIVE_INTENT_MAGIC_V1
        );
        assert_eq!(&declaration[9..41], &[0x39; 32]);
        assert_eq!(&declaration[41..73], &header.room_id);
        assert_eq!(declaration[73], b"financial_planner".len() as u8);
        assert_eq!(&declaration[74..91], b"financial_planner");
        let native_record = hex::decode(focused.sealed_record_hex).unwrap();
        assert!(!native_record.windows(32).any(|window| window == [0x35; 32]));
        let opened = open_source_seat_record_v1(
            &native_record,
            &ExpectedSourceSeatRecordV1 {
                chain_id: header.chain_id,
                room_id: header.room_id,
                source_seat_id: header.seat_id,
                source_seat_kind: SourceSeatKindV1::Human,
                gateway_ref: None,
                source_key_binding_commitment: header.key_binding_commitment,
                key_generation: header.key_generation,
                target_seat_id: header.target_seat_id,
            },
            &key.verifying_key().to_bytes(),
            &native_secret,
        )
        .unwrap();
        assert_eq!(opened.plaintext, b"forecast");
        assert_eq!(opened.paired_salt, Some([0x35; 32]));
        let divergent = prepare_native_focused_message(
            &header,
            &native_secret,
            &cowchat_crypto::paired_message_id::paired_body_v2(&[0x35; 32], b"other text"),
            &key.to_bytes(),
            &key.verifying_key().to_bytes(),
            1,
        )
        .unwrap();
        assert!(open_source_seat_record_v1(
            &divergent.sealed_record,
            &ExpectedSourceSeatRecordV1 {
                chain_id: header.chain_id,
                room_id: header.room_id,
                source_seat_id: header.seat_id,
                source_seat_kind: SourceSeatKindV1::Human,
                gateway_ref: None,
                source_key_binding_commitment: header.key_binding_commitment,
                key_generation: header.key_generation,
                target_seat_id: header.target_seat_id,
            },
            &key.verifying_key().to_bytes(),
            &native_secret,
        )
        .is_err());
        let different_reply = hex::encode([0x39; 32]);
        assert!(prepare_hosted_native_focused_message(
            &hosted_key,
            &context,
            "forecast",
            "financial_planner",
            NativeFocusedMaterial {
                chain_instance_id: [0x39; 32],
                header: &header,
                generation_secret: &native_secret,
                paired_salt: &[0x35; 32],
                signing_seed: &key.to_bytes(),
                expected_record_signing_key: &key.verifying_key().to_bytes(),
                claim_generation: 1,
            },
            Some(&different_reply),
        )
        .is_err());
        let header_with_reply = HumanFocusedHeaderV1 {
            reply_to: Some([0x39; 32]),
            ..header
        };
        assert!(prepare_hosted_native_focused_message(
            &hosted_key,
            &context,
            "forecast",
            "financial_planner",
            NativeFocusedMaterial {
                chain_instance_id: [0x39; 32],
                header: &header_with_reply,
                generation_secret: &native_secret,
                paired_salt: &[0x35; 32],
                signing_seed: &key.to_bytes(),
                expected_record_signing_key: &key.verifying_key().to_bytes(),
                claim_generation: 1,
            },
            Some(&different_reply),
        )
        .is_ok());
    }

    #[tokio::test]
    async fn client_answers_server_heartbeat_ping() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read_half, mut write_half) = tokio::io::split(stream);
            let mut reader = BufReader::new(read_half);
            let register = read_frame_line(&mut reader).await.unwrap().unwrap();
            let register = Frame::from_line(&register).unwrap();
            let ok = Frame::ok(
                register.id.as_deref(),
                serde_json::json!({"agent_id": "heartbeat-client"}),
            );
            write_half
                .write_all(ok.to_line().unwrap().as_bytes())
                .await
                .unwrap();

            let ping = Frame {
                id: Some("heartbeat-1".into()),
                reply_to: None,
                frame_type: FrameType::Ping,
                payload: serde_json::json!({"heartbeat": true}),
            };
            write_half
                .write_all(ping.to_line().unwrap().as_bytes())
                .await
                .unwrap();
            let pong = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                read_frame_line(&mut reader),
            )
            .await
            .unwrap()
            .unwrap()
            .unwrap();
            let pong = Frame::from_line(&pong).unwrap();
            assert_eq!(pong.frame_type, FrameType::Pong);
            assert_eq!(pong.reply_to.as_deref(), Some("heartbeat-1"));
        });

        let _client = CowchatClient::connect_tcp(
            &addr.to_string(),
            "test-key",
            "client",
            Some("heartbeat-client"),
            vec![],
        )
        .await
        .unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn v2_client_is_rejected_promptly_by_v1_server_semantics() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read_half, mut write_half) = tokio::io::split(stream);
            let mut reader = BufReader::new(read_half);
            let register = read_frame_line(&mut reader).await.unwrap().unwrap();
            let register = Frame::from_line(&register).unwrap();
            assert_eq!(
                register.payload["protocol_version"],
                serde_json::json!(2),
                "the current client must negotiate protocol v2"
            );
            let error = Frame::error(
                register.id.as_deref(),
                ErrorPayload::new(
                    ErrorCode::UnsupportedProtocol,
                    "Client protocol v2 is newer than this server (v1); the server needs an upgrade",
                ),
            );
            write_half
                .write_all(error.to_line().unwrap().as_bytes())
                .await
                .unwrap();
        });

        let result = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            CowchatClient::connect_tcp(&addr.to_string(), "test-key", "v2-client", None, vec![]),
        )
        .await
        .expect("protocol mismatch must fail during registration");
        match result {
            Err(ClientError::Server { code, .. }) => {
                assert_eq!(code, ErrorCode::UnsupportedProtocol)
            }
            Ok(_) => panic!("a v1 server must reject a v2 client"),
            Err(other) => panic!("expected UnsupportedProtocol, got {other:?}"),
        }
        server.await.unwrap();
    }

    #[tokio::test]
    async fn stream_eof_closes_pending_requests_and_event_subscribers() {
        // TCP and UDS both use `setup`, so this exercises their shared reader
        // lifecycle without depending on a filesystem socket path.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read_half, mut write_half) = tokio::io::split(stream);
            let mut reader = BufReader::new(read_half);
            let register = read_frame_line(&mut reader).await.unwrap().unwrap();
            let register = Frame::from_line(&register).unwrap();
            let ok = Frame::ok(
                register.id.as_deref(),
                serde_json::json!({"agent_id": "eof-client"}),
            );
            write_half
                .write_all(ok.to_line().unwrap().as_bytes())
                .await
                .unwrap();

            let request = read_frame_line(&mut reader).await.unwrap().unwrap();
            let request = Frame::from_line(&request).unwrap();
            assert_eq!(request.frame_type, FrameType::Ping);
            write_half.shutdown().await.unwrap();
        });

        let client = CowchatClient::connect_tcp(
            &addr.to_string(),
            "test-key",
            "client",
            Some("eof-client"),
            vec![],
        )
        .await
        .unwrap();
        let mut events = client.subscribe();

        let (request, wait) = tokio::join!(
            tokio::time::timeout(std::time::Duration::from_secs(1), client.ping()),
            tokio::time::timeout(
                std::time::Duration::from_secs(1),
                client.wait_for_message("room", 60, None),
            ),
        );
        let request = request.expect("transport EOF must wake pending requests promptly");
        assert!(matches!(request, Err(ClientError::ConnectionClosed)));
        let wait = wait.expect("transport EOF must wake message waits promptly");
        assert!(matches!(wait, Err(ClientError::ConnectionClosed)));

        let event = tokio::time::timeout(std::time::Duration::from_secs(1), events.recv())
            .await
            .expect("transport EOF must close event subscribers promptly");
        assert!(matches!(event, Err(broadcast::error::RecvError::Closed)));

        let post_eof_request = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            client.wait_for_message("room", 60, Some(0)),
        )
        .await
        .expect("requests started after EOF must fail before the request timeout");
        assert!(matches!(
            post_eof_request,
            Err(ClientError::ConnectionClosed)
        ));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn websocket_close_closes_pending_requests_and_event_subscribers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            let register = socket.next().await.unwrap().unwrap();
            let register = Frame::from_line(register.to_text().unwrap()).unwrap();
            let ok = Frame::ok(
                register.id.as_deref(),
                serde_json::json!({"agent_id": "ws-eof-client"}),
            );
            socket
                .send(Message::Text(ok.to_line().unwrap().into()))
                .await
                .unwrap();

            let request = socket.next().await.unwrap().unwrap();
            let request = Frame::from_line(request.to_text().unwrap()).unwrap();
            assert_eq!(request.frame_type, FrameType::Ping);
            socket.close(None).await.unwrap();
        });

        let client = CowchatClient::connect_ws(
            &format!("ws://{addr}"),
            "test-key",
            "client",
            Some("ws-eof-client"),
            vec![],
        )
        .await
        .unwrap();
        let mut events = client.subscribe();

        let (request, wait) = tokio::join!(
            tokio::time::timeout(std::time::Duration::from_secs(1), client.ping()),
            tokio::time::timeout(
                std::time::Duration::from_secs(1),
                client.wait_for_message("room", 60, None),
            ),
        );
        let request = request.expect("WebSocket close must wake pending requests promptly");
        assert!(matches!(request, Err(ClientError::ConnectionClosed)));
        let wait = wait.expect("WebSocket close must wake message waits promptly");
        assert!(matches!(wait, Err(ClientError::ConnectionClosed)));

        let event = tokio::time::timeout(std::time::Duration::from_secs(1), events.recv())
            .await
            .expect("WebSocket close must close event subscribers promptly");
        assert!(matches!(event, Err(broadcast::error::RecvError::Closed)));
        server.await.unwrap();
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("room encryption: {0}")]
    Encryption(String),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Server error: {code:?} - {message}")]
    Server { code: ErrorCode, message: String },
    #[error("Connection closed")]
    ConnectionClosed,
    #[error("Request timed out")]
    Timeout,
    #[error("Channel error")]
    Channel,
    #[error("WebSocket error: {0}")]
    Ws(String),
}

/// An event received from the server (pushed, not in response to a request).
#[derive(Debug, Clone)]
pub struct Event {
    pub frame: Frame,
}

/// What one unit of actor work produced. `Skip` records an explicit skipped
/// disposition (no message is appended); mentions in a reply route follow-on
/// work to other actors, which is how actors coordinate in a room.
#[derive(Debug, Clone)]
pub enum ActorReply {
    Reply {
        content: String,
        mentions: Vec<String>,
    },
    Skip,
}

pub struct CowchatClient {
    /// Channel to send frames to the writer task.
    write_tx: mpsc::Sender<Frame>,
    /// Pending request completions: correlation_id -> oneshot sender.
    pending: Arc<Mutex<HashMap<String, oneshot::Sender<Frame>>>>,
    /// Broadcast channel for server-pushed events.
    event_tx: broadcast::WeakSender<Event>,
    /// Agent info after registration.
    pub agent_id: String,
    pub agent_name: String,
    stable_identity: bool,
    /// Pre-shared secret for end-to-end encrypted rooms. When set, message
    /// `content` is encrypted before send and decrypted after receive, keyed
    /// per-room. None means the client sends/receives plaintext.
    room_secret: Option<Vec<u8>>,
    /// Hosted room keys by (room, key epoch). Replies use the room's newest
    /// epoch; claimed inputs decrypt with the epoch they carry.
    hosted_keys: HashMap<(String, u64), zeroize::Zeroizing<[u8; 32]>>,
    /// Features the server advertised in its register reply.
    server_features: Vec<String>,
}

/// Log an inbound frame's *type* at debug, never its payload.
///
/// The unit `Unknown` variant discards the original type string, so without this
/// `RUST_LOG=debug` cannot answer "what type was that?". Logging the raw line
/// would answer it — and would also write `create_invite`'s reply, which carries
/// a live `cinv_…` token, straight into the log. The type is what the diagnostic
/// needs; the payload is what leaks.
fn log_frame_type(line: &str) {
    if log::log_enabled!(log::Level::Debug) {
        log::debug!("{}", render_frame_diagnostic(line));
    }
}

/// The exact text `log_frame_type` emits. Split out so a test can assert on what
/// is actually logged rather than on a string the test built itself.
fn render_frame_diagnostic(line: &str) -> String {
    let parsed: Option<serde_json::Value> = serde_json::from_str(line).ok();
    let field = |name: &str| -> String {
        parsed
            .as_ref()
            .and_then(|v| v.get(name))
            .and_then(|v| v.as_str())
            .unwrap_or("-")
            .to_string()
    };
    // These values come from the peer, and this text lands in CI logs and agent
    // transcripts. Escaping keeps a crafted `type` from forging a log line;
    // truncation keeps a 1 MiB one from flooding it.
    let safe = |v: String| -> String {
        let mut escaped = v.escape_debug();
        let mut out: String = escaped.by_ref().take(64).collect();
        if escaped.next().is_some() {
            out.push('…');
        }
        out
    };
    format!(
        "frame in: type={} id={} reply_to={} ({} bytes)",
        safe(field("type")),
        safe(field("id")),
        safe(field("reply_to")),
        line.len()
    )
}

/// Decode an error payload, keeping the operator-actionable message even when the
/// shape is off.
///
/// `ErrorCode` has `#[serde(other)]`, so an unrecognized *code* already decodes
/// to `Unknown`; this covers the narrower case of a missing or non-string `code`
/// beside a usable `message`. It never falls back to `InternalError`, which is a
/// code the server genuinely emits — a caller must be able to tell "the server
/// said internal error" from "this client could not read the error".
fn decode_error_payload(payload: serde_json::Value) -> ErrorPayload {
    let message = payload
        .get("message")
        .and_then(|m| m.as_str())
        .map(str::to_string);
    serde_json::from_value(payload).unwrap_or_else(|_| {
        ErrorPayload::new(
            ErrorCode::Unknown,
            message.unwrap_or_else(|| "the server sent an error this client could not read".into()),
        )
    })
}

impl CowchatClient {
    /// Connect via Unix domain socket and register.
    pub async fn connect_uds(
        socket_path: &Path,
        key: &str,
        name: &str,
        agent_id: Option<&str>,
        capabilities: Vec<String>,
    ) -> Result<Self, ClientError> {
        let stream = UnixStream::connect(socket_path).await?;
        let (read_half, write_half) = tokio::io::split(stream);
        Self::setup(read_half, write_half, key, name, agent_id, capabilities).await
    }

    /// Connect via TCP and register.
    pub async fn connect_tcp(
        addr: &str,
        key: &str,
        name: &str,
        agent_id: Option<&str>,
        capabilities: Vec<String>,
    ) -> Result<Self, ClientError> {
        let stream = TcpStream::connect(addr).await?;
        let (read_half, write_half) = tokio::io::split(stream);
        Self::setup(read_half, write_half, key, name, agent_id, capabilities).await
    }

    async fn setup<R, W>(
        read_half: R,
        write_half: W,
        key: &str,
        name: &str,
        agent_id: Option<&str>,
        capabilities: Vec<String>,
    ) -> Result<Self, ClientError>
    where
        R: tokio::io::AsyncRead + Unpin + Send + 'static,
        W: tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (write_tx, mut write_rx) = mpsc::channel::<Frame>(256);
        let pending: Arc<Mutex<HashMap<String, oneshot::Sender<Frame>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let (event_tx, _) = broadcast::channel::<Event>(256);

        // Writer task
        let mut write_half = write_half;
        tokio::spawn(async move {
            while let Some(frame) = write_rx.recv().await {
                match frame.to_line() {
                    Ok(line) => {
                        if write_half.write_all(line.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        log::error!("Client frame serialization error: {}", e);
                    }
                }
            }
            // Channel closed (client dropped or shutting down) — explicitly close the
            // write side so the server detects EOF promptly instead of waiting for the
            // heartbeat timeout. `tokio::io::split` keeps the TcpStream alive while the
            // read half is held by the reader task, so just dropping write_half is not
            // enough to send FIN.
            let _ = write_half.shutdown().await;
        });

        // Reader task
        let pending_clone = pending.clone();
        let event_tx_clone = event_tx.clone();
        // A weak sender lets dropping the client close the writer even while
        // the reader task is still blocked on the socket.
        let pong_tx = write_tx.downgrade();
        tokio::spawn(async move {
            let mut reader = BufReader::new(read_half);
            loop {
                match read_frame_line(&mut reader).await {
                    Ok(None) => break, // EOF
                    Ok(Some(line)) => {
                        log_frame_type(&line);
                        if let Ok(frame) = Frame::from_line(&line) {
                            if frame.frame_type == FrameType::Ping {
                                if let Some(tx) = pong_tx.upgrade() {
                                    let _ = tx.send(Frame::pong(frame.id.as_deref())).await;
                                }
                                continue;
                            }
                            // Check if this is a response to a pending request
                            if let Some(reply_to) = &frame.reply_to {
                                let mut pending = pending_clone.lock().await;
                                if let Some(sender) = pending.remove(reply_to) {
                                    let _ = sender.send(frame);
                                    continue;
                                }
                            }
                            // Otherwise it's a pushed event
                            let _ = event_tx_clone.send(Event { frame });
                        }
                    }
                    Err(_) => break,
                }
            }
            // Close the event channel before taking the pending lock. A request
            // checks that channel while holding the same lock, so it either
            // registers before this cleanup or fails immediately after it.
            drop(event_tx_clone);
            pending_clone.lock().await.clear();
        });

        Self::finish_register(
            write_tx,
            pending,
            event_tx,
            key,
            None,
            name,
            agent_id,
            capabilities,
        )
        .await
    }

    /// Connect via WebSocket (ws:// or wss://) and register. The URL should
    /// point at the server's `/ws` endpoint, e.g. `wss://your-server.example/ws`.
    /// Speaks the same NDJSON protocol, one frame per WebSocket text message.
    pub async fn connect_ws(
        url: &str,
        key: &str,
        name: &str,
        agent_id: Option<&str>,
        capabilities: Vec<String>,
    ) -> Result<Self, ClientError> {
        Self::connect_ws_registered(url, key, None, name, agent_id, capabilities).await
    }

    /// WebSocket transport with either the transport key or a member session
    /// proof in the register frame.
    pub async fn connect_ws_registered(
        url: &str,
        key: &str,
        session: Option<SessionProof>,
        name: &str,
        agent_id: Option<&str>,
        capabilities: Vec<String>,
    ) -> Result<Self, ClientError> {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::Message;

        // rustls 0.23 needs an explicit process-wide crypto provider. Install
        // ring (idempotent; errors if already set, which we ignore).
        let _ = rustls::crypto::ring::default_provider().install_default();

        let opened = match crate::proxy::for_url(url, |name| std::env::var(name).ok()) {
            Some(proxy) => {
                let stream = proxy.connect().await?;
                tokio_tungstenite::client_async_tls(url, stream).await
            }
            None => tokio_tungstenite::connect_async(url).await,
        };
        let (ws, _resp) = opened.map_err(|e| ClientError::Ws(e.to_string()))?;
        let (mut sink, mut stream) = ws.split();

        let (write_tx, mut write_rx) = mpsc::channel::<Frame>(256);
        let pending: Arc<Mutex<HashMap<String, oneshot::Sender<Frame>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let (event_tx, _) = broadcast::channel::<Event>(256);

        // Writer task: each frame is sent as one WS text message (NDJSON line).
        tokio::spawn(async move {
            while let Some(frame) = write_rx.recv().await {
                match frame.to_line() {
                    Ok(line) => {
                        if sink.send(Message::Text(line.into())).await.is_err() {
                            break;
                        }
                    }
                    Err(e) => log::error!("Client frame serialization error: {}", e),
                }
            }
            let _ = sink.close().await;
        });

        // Reader task: each WS text message is one frame.
        let pending_clone = pending.clone();
        let event_tx_clone = event_tx.clone();
        let pong_tx = write_tx.downgrade();
        tokio::spawn(async move {
            while let Some(msg) = stream.next().await {
                let text = match msg {
                    Ok(Message::Text(t)) => t.as_str().to_string(),
                    Ok(Message::Binary(b)) => String::from_utf8_lossy(&b).into_owned(),
                    Ok(Message::Close(_)) | Err(_) => break,
                    Ok(_) => continue, // ping/pong/frame — ignore
                };
                if text.len() > MAX_FRAME_BYTES {
                    break;
                }
                log_frame_type(&text);
                if let Ok(frame) = Frame::from_line(&text) {
                    if frame.frame_type == FrameType::Ping {
                        if let Some(tx) = pong_tx.upgrade() {
                            let _ = tx.send(Frame::pong(frame.id.as_deref())).await;
                        }
                        continue;
                    }
                    if let Some(reply_to) = &frame.reply_to {
                        let mut pending = pending_clone.lock().await;
                        if let Some(sender) = pending.remove(reply_to) {
                            let _ = sender.send(frame);
                            continue;
                        }
                    }
                    let _ = event_tx_clone.send(Event { frame });
                }
            }
            drop(event_tx_clone);
            pending_clone.lock().await.clear();
        });

        Self::finish_register(
            write_tx,
            pending,
            event_tx,
            key,
            session,
            name,
            agent_id,
            capabilities,
        )
        .await
    }

    /// Shared post-transport setup: perform the register handshake over the
    /// already-wired channels and construct the client. Used by every transport
    /// (UDS, TCP, WebSocket).
    #[allow(clippy::too_many_arguments)]
    async fn finish_register(
        write_tx: mpsc::Sender<Frame>,
        pending: Arc<Mutex<HashMap<String, oneshot::Sender<Frame>>>>,
        event_tx: broadcast::Sender<Event>,
        key: &str,
        session: Option<SessionProof>,
        name: &str,
        agent_id: Option<&str>,
        capabilities: Vec<String>,
    ) -> Result<Self, ClientError> {
        let stable_identity = agent_id.is_some();
        // Advertise unknown-frame tolerance. A version bump cannot carry this
        // signal (the server admits exactly MIN_SUPPORTED_PROTOCOL..=
        // PROTOCOL_VERSION, so advertising higher gets this client refused), and
        // deployed servers accept free-form capabilities unchanged — so this
        // string is the only way a future server can ever know it may send this
        // client a frame type it did not ship with. See MIN_SUPPORTED_PROTOCOL's
        // doc comment in cowchat-core.
        let mut capabilities = capabilities;
        if !capabilities.iter().any(|c| c == CAP_FRAME_TYPE_UNKNOWN) {
            capabilities.push(CAP_FRAME_TYPE_UNKNOWN.to_string());
        }
        let register_frame = Frame {
            id: Some(uuid::Uuid::new_v4().to_string()),
            reply_to: None,
            frame_type: FrameType::Register,
            payload: serde_json::to_value(RegisterPayload {
                key: key.to_string(),
                session,
                agent_id: agent_id.map(String::from),
                name: name.to_string(),
                capabilities,
                // A caller supplying a stable agent_id intends to resume that
                // identity across one-shot calls, so register as a reconnect —
                // otherwise the second call collides with the id still held open
                // during the previous connection's reconnect window.
                reconnect: agent_id.is_some(),
                protocol_version: Some(cowchat_core::PROTOCOL_VERSION),
            })
            .unwrap(),
        };

        let req_id = register_frame.id.clone().unwrap();
        let (resp_tx, resp_rx) = oneshot::channel();
        {
            let mut p = pending.lock().await;
            p.insert(req_id.clone(), resp_tx);
        }
        write_tx
            .send(register_frame)
            .await
            .map_err(|_| ClientError::Channel)?;

        let response = tokio::time::timeout(std::time::Duration::from_secs(5), resp_rx)
            .await
            .map_err(|_| ClientError::Timeout)?
            .map_err(|_| ClientError::ConnectionClosed)?;

        // Before FrameType tolerated unknown values, a reply this build did not
        // understand failed to parse and surfaced as a timeout. That accidental
        // backstop is gone, so reject it explicitly: every check below assumes a
        // reply we actually understand.
        if response.frame_type == FrameType::Unknown {
            return Err(ClientError::Server {
                code: ErrorCode::UnsupportedProtocol,
                message: "the server replied with a frame type this client does not \
                          understand; the request may or may not have taken effect"
                    .into(),
            });
        }

        if response.frame_type == FrameType::Error {
            let err = decode_error_payload(response.payload);
            return Err(ClientError::Server {
                code: err.code,
                message: err.message,
            });
        }

        let reply: RegisterReply =
            serde_json::from_value(response.payload).map_err(ClientError::Json)?;
        let agent_id = if reply.agent_id.is_empty() {
            "unknown".to_string()
        } else {
            reply.agent_id
        };

        Ok(Self {
            write_tx,
            pending,
            event_tx: event_tx.downgrade(),
            agent_id,
            agent_name: name.to_string(),
            stable_identity,
            room_secret: None,
            hosted_keys: HashMap::new(),
            server_features: reply.features,
        })
    }

    /// Configure the pre-shared secret for end-to-end encrypted rooms. With a
    /// secret set, `send_message`/`thinking`/`send_decision` encrypt `content`
    /// before sending, and `get_history`/`wait_for_message` decrypt it after
    /// receiving — both keyed per-room. Set this before sending or receiving.
    pub fn set_room_secret(&mut self, secret: &[u8]) {
        self.room_secret = Some(secret.to_vec());
    }

    /// Hold an opened hosted room key for one epoch. Claimed inputs decrypt
    /// with the epoch they carry; replies encrypt under the newest held epoch.
    pub fn set_hosted_room_key(&mut self, room_id: &str, key_epoch: u64, key: [u8; 32]) {
        self.hosted_keys.insert(
            (room_id.to_string(), key_epoch),
            zeroize::Zeroizing::new(key),
        );
    }

    /// Decrypt a hosted message using its exact cached epoch without exposing keys.
    pub fn decrypt_hosted_message(
        &self,
        message: &mut cowchat_core::ChatMessage,
    ) -> Result<(), ClientError> {
        let epoch = message
            .key_epoch
            .as_deref()
            .and_then(|epoch| epoch.parse::<u64>().ok())
            .ok_or_else(|| ClientError::Encryption("room input is not hosted-encrypted".into()))?;
        let context = cowchat_core::room_crypto::Context {
            room_id: &message.room_id,
            key_epoch: epoch,
            message_id: &message.message_id,
        };
        message.content = cowchat_core::room_crypto::decrypt(
            self.hosted_key(&message.room_id, epoch)?,
            &context,
            &message.content,
        )
        .map_err(|_| ClientError::Encryption("room input did not decrypt".into()))?;
        Ok(())
    }

    /// Prepare a reply under the newest cached epoch without exposing keys.
    pub fn prepare_hosted_reply(
        &self,
        input: &cowchat_core::ChatMessage,
        reply_id: &str,
        text: &str,
    ) -> Result<SendMessagePayload, ClientError> {
        let epoch = self
            .newest_hosted_epoch(&input.room_id)
            .ok_or_else(|| ClientError::Encryption("room key is not open".into()))?;
        let context = cowchat_core::room_crypto::Context {
            room_id: &input.room_id,
            key_epoch: epoch,
            message_id: reply_id,
        };
        Self::prepare_room_key_message(
            self.hosted_key(&input.room_id, epoch)?,
            &context,
            text,
            Some(&input.message_id),
            Vec::new(),
            serde_json::json!({}),
        )
    }

    /// Prepare a focused send using the verified hosted key already opened by
    /// this member session. The caller must save the returned bytes before
    /// submission so an uncertain response can be retried exactly.
    pub fn prepare_cached_hosted_native_focused_message(
        &self,
        context: &cowchat_core::room_crypto::Context<'_>,
        content: &str,
        target_handle: &str,
        native: NativeFocusedMaterial<'_>,
        reply_to: Option<&str>,
    ) -> Result<SendMessagePayload, ClientError> {
        prepare_hosted_native_focused_message(
            self.hosted_key(context.room_id, context.key_epoch)?,
            context,
            content,
            target_handle,
            native,
            reply_to,
        )
    }

    /// Prepare a room-wide send with the verified hosted key already opened
    /// by this member session. Save the returned payload before submitting it.
    pub fn prepare_cached_hosted_native_room_wide_message(
        &self,
        context: &cowchat_core::room_crypto::Context<'_>,
        content: &str,
        native: NativeRoomWideMaterial<'_>,
        reply_to: Option<&str>,
    ) -> Result<SendMessagePayload, ClientError> {
        prepare_hosted_native_room_wide_message(
            self.hosted_key(context.room_id, context.key_epoch)?,
            context,
            content,
            native,
            reply_to,
        )
    }

    pub(crate) fn hosted_key(
        &self,
        room_id: &str,
        key_epoch: u64,
    ) -> Result<&[u8; 32], ClientError> {
        self.hosted_keys
            .get(&(room_id.to_string(), key_epoch))
            .map(|key| &**key)
            .ok_or_else(|| ClientError::Encryption("room key epoch is not open".into()))
    }

    pub(crate) fn newest_hosted_epoch(&self, room_id: &str) -> Option<u64> {
        self.hosted_keys
            .keys()
            .filter(|(room, _)| room == room_id)
            .map(|(_, epoch)| *epoch)
            .max()
    }

    /// Encrypt `content` for `room_id` if a room secret is configured, otherwise
    /// return it unchanged.
    fn encrypt_content(&self, room_id: &str, content: &str) -> String {
        match &self.room_secret {
            Some(secret) => cowchat_core::crypto::encrypt(secret, room_id, content),
            None => content.to_string(),
        }
    }

    /// Decrypt `msg.content` in place when a room secret is set and the content
    /// is a Cowchat ciphertext blob. Leaves content untouched on decrypt
    /// failure or when no key is configured (callers then see the `cow1:` blob).
    fn decrypt_message(&self, msg: &mut ChatMessage) {
        // Hosted epochs use the contextual raw-key codec. Never try the local
        // password/HKDF profile on those messages, even if a secret is set.
        if msg.key_epoch.is_some() {
            return;
        }
        if let Some(secret) = &self.room_secret {
            if cowchat_core::crypto::is_ciphertext(&msg.content) {
                if let Ok(plain) = cowchat_core::crypto::decrypt(secret, &msg.room_id, &msg.content)
                {
                    msg.content = plain;
                }
            }
        }
    }

    /// Whether a message was posted by this logical client. With a stable
    /// agent_id, identity is ID-only so two distinct agents may safely share a
    /// display name. Name fallback is retained only for legacy one-shot calls.
    pub fn is_self_message(&self, msg: &ChatMessage) -> bool {
        msg.agent_id == self.agent_id
            || (!self.stable_identity && msg.agent_name == self.agent_name)
    }

    /// Send a request and wait for the response.
    pub async fn request(
        &self,
        frame_type: FrameType,
        payload: serde_json::Value,
    ) -> Result<Frame, ClientError> {
        self.request_within(frame_type, payload, std::time::Duration::from_secs(10))
            .await
    }

    /// `request` for operations the server legitimately holds open longer,
    /// such as room-key activation (publication, finality and holder fence).
    pub async fn request_within(
        &self,
        frame_type: FrameType,
        payload: serde_json::Value,
        response_timeout: std::time::Duration,
    ) -> Result<Frame, ClientError> {
        let id = uuid::Uuid::new_v4().to_string();
        let frame = Frame {
            id: Some(id.clone()),
            reply_to: None,
            frame_type,
            payload,
        };

        let (resp_tx, resp_rx) = oneshot::channel();
        {
            let mut pending = self.pending.lock().await;
            let _event_sender = self
                .event_tx
                .upgrade()
                .ok_or(ClientError::ConnectionClosed)?;
            pending.insert(id.clone(), resp_tx);
        }

        match tokio::time::timeout(
            std::time::Duration::from_secs(10),
            self.write_tx.send(frame),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(_)) => {
                self.pending.lock().await.remove(&id);
                return Err(ClientError::Channel);
            }
            Err(_) => {
                self.pending.lock().await.remove(&id);
                return Err(ClientError::Timeout);
            }
        }

        let response = match tokio::time::timeout(response_timeout, resp_rx).await {
            Ok(Ok(response)) => response,
            Ok(Err(_)) => {
                self.pending.lock().await.remove(&id);
                return Err(ClientError::ConnectionClosed);
            }
            Err(_) => {
                self.pending.lock().await.remove(&id);
                return Err(ClientError::Timeout);
            }
        };

        // Parse failure used to reject a reply this build did not understand;
        // FrameType::Unknown removed that backstop, so reject it explicitly
        // rather than handing an unintelligible frame back as success.
        if response.frame_type == FrameType::Unknown {
            return Err(ClientError::Server {
                code: ErrorCode::UnsupportedProtocol,
                message: "the server replied with a frame type this client does not \
                          understand; the request may or may not have taken effect"
                    .into(),
            });
        }

        if response.frame_type == FrameType::Error {
            let err = decode_error_payload(response.payload);
            return Err(ClientError::Server {
                code: err.code,
                message: err.message,
            });
        }

        Ok(response)
    }

    // --- High-level API ---

    pub async fn ping(&self) -> Result<(), ClientError> {
        self.request(FrameType::Ping, serde_json::json!({})).await?;
        Ok(())
    }

    pub async fn create_room(
        &self,
        name: &str,
        description: Option<&str>,
        parent_id: Option<&str>,
    ) -> Result<Room, ClientError> {
        self.create_room_with_options(name, description, parent_id, false, false)
            .await
    }

    /// Like `create_room` but lets you mark the room `public` (visible/joinable
    /// by any API key) and/or end-to-end `encrypted` (server stores only
    /// ciphertext; members must share a room secret — see `set_room_secret`).
    pub async fn create_room_with_options(
        &self,
        name: &str,
        description: Option<&str>,
        parent_id: Option<&str>,
        public: bool,
        encrypted: bool,
    ) -> Result<Room, ClientError> {
        let prepared = CreateRoomPayload {
            room_id: Some(uuid::Uuid::new_v4().to_string()),
            name: name.to_string(),
            description: description.map(String::from),
            parent_id: parent_id.map(String::from),
            public,
            encrypted,
        };
        self.create_prepared_room(&prepared).await
    }

    /// Prepare a private encrypted hosted room once and retain this value until
    /// its result is known. Hosted retries reuse both room ID and creation body.
    pub fn prepare_hosted_room(name: &str) -> CreateRoomPayload {
        CreateRoomPayload {
            room_id: Some(uuid::Uuid::new_v4().to_string()),
            name: name.to_owned(),
            description: None,
            parent_id: None,
            public: false,
            encrypted: true,
        }
    }

    pub async fn create_prepared_room(
        &self,
        prepared: &CreateRoomPayload,
    ) -> Result<Room, ClientError> {
        let resp = self
            .request(
                FrameType::CreateRoom,
                serde_json::to_value(prepared).unwrap(),
            )
            .await?;
        Ok(serde_json::from_value(resp.payload).unwrap())
    }

    pub async fn join_room(&self, room_id: &str) -> Result<(), ClientError> {
        self.request(FrameType::JoinRoom, serde_json::json!({"room_id": room_id}))
            .await?;
        Ok(())
    }

    pub async fn leave_room(&self, room_id: &str) -> Result<(), ClientError> {
        self.request(
            FrameType::LeaveRoom,
            serde_json::json!({"room_id": room_id}),
        )
        .await?;
        Ok(())
    }

    /// Rename a room created by this exact registered agent.
    ///
    /// The server trims and validates `name`, rejects collisions, and returns
    /// the complete updated room object.
    pub async fn rename_room(&self, room_id: &str, name: &str) -> Result<Room, ClientError> {
        let response = self
            .request(
                FrameType::RenameRoom,
                serde_json::to_value(RenameRoomPayload {
                    room_id: room_id.to_string(),
                    name: name.to_string(),
                })
                .unwrap(),
            )
            .await?;
        Ok(serde_json::from_value(response.payload).unwrap())
    }

    /// Irreversibly remove a room from Cowchat's active application state.
    /// The server rejects system rooms and callers registered under a different
    /// agent ID. This does not promise forensic erasure from storage snapshots
    /// or backups. Room UUIDs are lifecycle tombstones and are never reused.
    pub async fn destroy_room(&self, room_id: &str) -> Result<(), ClientError> {
        self.request(
            FrameType::DestroyRoom,
            serde_json::to_value(DestroyRoomPayload {
                room_id: room_id.to_string(),
            })
            .unwrap(),
        )
        .await?;
        Ok(())
    }

    pub async fn send_message(
        &self,
        room_id: &str,
        content: &str,
        reply_to: Option<&str>,
        mentions: Vec<String>,
    ) -> Result<ChatMessage, ClientError> {
        self.send_message_with_metadata(room_id, content, reply_to, mentions, serde_json::json!({}))
            .await
    }

    /// Like `send_message` but lets you attach arbitrary metadata. Used by
    /// `cowchat send --kind X` to tag messages with `metadata.kind = X` so
    /// peers can filter on it via `wait --only-kind` / `history --kind`.
    pub async fn send_message_with_metadata(
        &self,
        room_id: &str,
        content: &str,
        reply_to: Option<&str>,
        mentions: Vec<String>,
        metadata: serde_json::Value,
    ) -> Result<ChatMessage, ClientError> {
        let prepared = self.prepare_message(room_id, content, reply_to, mentions, metadata);
        self.append_prepared_message(&prepared).await
    }

    /// Prepare one logical message, assigning its retry ID and encrypting only
    /// once. Retain (or persist) this payload before the first append when a
    /// caller needs to recover from an uncertain result or process restart.
    /// Retry with `append_prepared_message` under the same authenticated agent
    /// identity. Preparing again creates a new message and a fresh nonce.
    /// Without a room secret this retains the normal local plaintext behavior.
    pub fn prepare_message(
        &self,
        room_id: &str,
        content: &str,
        reply_to: Option<&str>,
        mentions: Vec<String>,
        metadata: serde_json::Value,
    ) -> SendMessagePayload {
        SendMessagePayload {
            key_epoch: None,
            message_id: Some(uuid::Uuid::new_v4().to_string()),
            room_id: room_id.to_string(),
            content: self.encrypt_content(room_id, content),
            reply_to: reply_to.map(String::from),
            metadata,
            mentions,
            native_focused: None,
            native_room_wide: None,
        }
    }

    /// Prepare a hosted message using an explicit raw room key and context.
    /// Persist this payload before sending and reuse it unchanged on retry.
    /// This does not set or retain the client's local shared-secret profile.
    pub fn prepare_room_key_message(
        key: &[u8; 32],
        context: &cowchat_core::room_crypto::Context<'_>,
        content: &str,
        reply_to: Option<&str>,
        mentions: Vec<String>,
        metadata: serde_json::Value,
    ) -> Result<SendMessagePayload, ClientError> {
        let content = cowchat_core::room_crypto::encrypt(key, context, content)
            .map_err(|e| ClientError::Encryption(e.to_string()))?;
        Ok(SendMessagePayload {
            message_id: Some(context.message_id.into()),
            room_id: context.room_id.into(),
            key_epoch: Some(context.key_epoch.to_string()),
            content,
            reply_to: reply_to.map(String::from),
            mentions,
            metadata,
            native_focused: None,
            native_room_wide: None,
        })
    }

    /// Broadcast a "thinking out loud" pulse to the room. Persisted to history
    /// (with `metadata.type = "thinking"`) so late-joining clients can see prior
    /// reasoning, but does NOT advance the room's turn token and is broadcast as
    /// a `thinking` event rather than `message_received`.
    pub async fn thinking(&self, room_id: &str, content: &str) -> Result<ChatMessage, ClientError> {
        let resp = self
            .request(
                FrameType::Thinking,
                serde_json::to_value(ThinkingPayload {
                    room_id: room_id.to_string(),
                    content: self.encrypt_content(room_id, content),
                })
                .unwrap(),
            )
            .await?;
        let mut msg: ChatMessage = serde_json::from_value(resp.payload).unwrap();
        self.decrypt_message(&mut msg);
        Ok(msg)
    }

    pub async fn get_history(
        &self,
        room_id: &str,
        limit: u32,
        before: Option<chrono::DateTime<chrono::Utc>>,
    ) -> Result<Vec<ChatMessage>, ClientError> {
        self.get_history_filtered(room_id, limit, before, None, None)
            .await
    }

    /// Get history with optional `since` filter (returns messages after the given message_id).
    pub async fn get_history_since(
        &self,
        room_id: &str,
        limit: u32,
        before: Option<chrono::DateTime<chrono::Utc>>,
        since: Option<&str>,
    ) -> Result<Vec<ChatMessage>, ClientError> {
        self.get_history_filtered(room_id, limit, before, since, None)
            .await
    }

    /// Get history with optional filters. `since_seq` returns messages with seq strictly
    /// greater than the given value, ordered ascending by seq.
    pub async fn get_history_filtered(
        &self,
        room_id: &str,
        limit: u32,
        before: Option<chrono::DateTime<chrono::Utc>>,
        since: Option<&str>,
        since_seq: Option<i64>,
    ) -> Result<Vec<ChatMessage>, ClientError> {
        let mut payload = serde_json::to_value(GetHistoryPayload {
            room_id: room_id.to_string(),
            limit,
            before,
            since: since.map(String::from),
            since_seq,
        })?;
        payload["bounded_pages"] = serde_json::json!(true);
        let forward = since_seq.is_some() || since.is_some();
        let mut messages = Vec::new();
        let mut previous_cursor = since_seq;
        loop {
            payload["limit"] = serde_json::json!(limit.saturating_sub(messages.len() as u32));
            let response = self.request(FrameType::GetHistory, payload.clone()).await?;
            let page: Vec<ChatMessage> = serde_json::from_value(
                response
                    .payload
                    .get("messages")
                    .cloned()
                    .unwrap_or_else(|| serde_json::json!([])),
            )?;
            let more = response.payload["has_more"].as_bool() == Some(true);
            let cursor = if forward { page.last() } else { page.first() }.map(|m| m.seq);
            if more
                && (page.is_empty()
                    || cursor.is_none()
                    || previous_cursor.is_some_and(|old| {
                        if forward {
                            cursor.unwrap() <= old
                        } else {
                            cursor.unwrap() >= old
                        }
                    }))
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "History pagination did not advance",
                )
                .into());
            }
            if forward {
                messages.extend(page);
            } else {
                messages.splice(0..0, page);
            }
            if !more || messages.len() >= limit as usize {
                break;
            }
            previous_cursor = cursor;
            payload["since"] = serde_json::Value::Null;
            payload["before"] = serde_json::Value::Null;
            if forward {
                payload["since_seq"] = serde_json::json!(cursor);
            } else {
                payload["before_seq"] = serde_json::json!(cursor);
            }
        }
        for msg in &mut messages {
            self.decrypt_message(msg);
        }
        Ok(messages)
    }

    /// Return the latest seq for a room, or 0 if the room has no messages.
    pub async fn room_tip(&self, room_id: &str) -> Result<i64, ClientError> {
        let resp = self
            .request(FrameType::RoomTip, serde_json::json!({"room_id": room_id}))
            .await?;
        Ok(resp
            .payload
            .get("seq")
            .and_then(|v| v.as_i64())
            .unwrap_or(0))
    }

    pub async fn list_rooms(&self, parent_id: Option<&str>) -> Result<Vec<Room>, ClientError> {
        let resp = self
            .request(
                FrameType::ListRooms,
                serde_json::json!({"parent_id": parent_id}),
            )
            .await?;
        let rooms: Vec<Room> = resp
            .payload
            .get("rooms")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        Ok(rooms)
    }

    pub async fn list_agents(&self, room_id: Option<&str>) -> Result<Vec<AgentInfo>, ClientError> {
        let resp = self
            .request(
                FrameType::ListAgents,
                serde_json::json!({"room_id": room_id}),
            )
            .await?;
        let agents: Vec<AgentInfo> = resp
            .payload
            .get("agents")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        Ok(agents)
    }

    pub async fn room_info(&self, room_id: &str) -> Result<serde_json::Value, ClientError> {
        let resp = self
            .request(FrameType::RoomInfo, serde_json::json!({"room_id": room_id}))
            .await?;
        Ok(resp.payload)
    }

    /// Enroll one finalized native actor seat under a hosted room. Retain the
    /// command ID and proof bytes when retrying an uncertain result.
    pub async fn enroll_native_actor_seat(
        &self,
        payload: &EnrollNativeActorSeatPayload,
    ) -> Result<(), ClientError> {
        self.request(
            FrameType::EnrollNativeActorSeat,
            serde_json::to_value(payload)?,
        )
        .await?;
        Ok(())
    }

    /// Commit a jointly signed owner-log locator after refreshing the exact
    /// native room and seat proof. Keep this payload for exact retry.
    pub async fn bind_owner_log(&self, payload: &BindOwnerLogPayload) -> Result<(), ClientError> {
        self.request(FrameType::BindOwnerLog, serde_json::to_value(payload)?)
            .await?;
        Ok(())
    }

    pub async fn owner_log_binding_context(
        &self,
        payload: &GetOwnerLogBindingContextPayload,
    ) -> Result<OwnerLogBindingContext, ClientError> {
        let response = self
            .request(
                FrameType::GetOwnerLogBindingContext,
                serde_json::to_value(payload)?,
            )
            .await?;
        Ok(serde_json::from_value(response.payload)?)
    }

    /// Enroll this authenticated member's native source seat in a hosted room.
    pub async fn enroll_native_source_seat(
        &self,
        payload: &EnrollNativeSourceSeatPayload,
    ) -> Result<NativeSourceEnrollment, ClientError> {
        let response = self
            .request(
                FrameType::EnrollNativeSourceSeat,
                serde_json::to_value(payload)?,
            )
            .await?;
        Ok(serde_json::from_value(response.payload)?)
    }

    /// Submit a prepared, actor-signed claim. Retain the exact command ID and
    /// signature when retrying an uncertain result.
    pub async fn claim_actor_handle(
        &self,
        payload: &ClaimActorHandlePayload,
    ) -> Result<ResolvedActorHandle, ClientError> {
        let response = self
            .request(FrameType::ClaimActorHandle, serde_json::to_value(payload)?)
            .await?;
        Ok(serde_json::from_value(response.payload)?)
    }

    pub fn prepare_actor_handle_claim(
        room_id: &str,
        handle: &str,
        agent_id: &str,
        seat_id: [u8; 32],
        generation: u64,
        signing_key: &SigningKey,
    ) -> ClaimActorHandlePayload {
        let command_id = uuid::Uuid::new_v4().to_string();
        let preimage = cowchat_core::actor_directory::claim_preimage(
            room_id,
            &command_id,
            handle,
            agent_id,
            &seat_id,
            generation,
        );
        ClaimActorHandlePayload {
            room_id: room_id.into(),
            command_id,
            handle: handle.into(),
            seat_id,
            signing_key: signing_key.verifying_key().to_bytes(),
            generation,
            signature: hex::encode(signing_key.sign(&preimage).to_bytes()),
            native_control_hex: String::new(),
        }
    }

    pub async fn release_actor_handle(
        &self,
        payload: &ReleaseActorHandlePayload,
    ) -> Result<(), ClientError> {
        self.request(
            FrameType::ReleaseActorHandle,
            serde_json::to_value(payload)?,
        )
        .await?;
        Ok(())
    }

    pub async fn recover_actor_handle(
        &self,
        payload: &RecoverActorHandlePayload,
    ) -> Result<(), ClientError> {
        self.request(
            FrameType::RecoverActorHandle,
            serde_json::to_value(payload)?,
        )
        .await?;
        Ok(())
    }

    pub fn prepare_actor_handle_release(
        room_id: &str,
        handle: &str,
        agent_id: &str,
        seat_id: [u8; 32],
        generation: u64,
        signing_key: &SigningKey,
    ) -> ReleaseActorHandlePayload {
        let command_id = uuid::Uuid::new_v4().to_string();
        let preimage = cowchat_core::actor_directory::release_preimage(
            room_id,
            &command_id,
            handle,
            agent_id,
            &seat_id,
            generation,
        );
        ReleaseActorHandlePayload {
            room_id: room_id.into(),
            command_id,
            handle: handle.into(),
            seat_id,
            generation,
            signature: hex::encode(signing_key.sign(&preimage).to_bytes()),
            native_control_hex: String::new(),
        }
    }

    pub async fn set_actor_wake_mode(
        &self,
        payload: &SetActorWakeModePayload,
    ) -> Result<ActorWakeMode, ClientError> {
        let response = self
            .request(FrameType::SetActorWakeMode, serde_json::to_value(payload)?)
            .await?;
        Ok(serde_json::from_value(response.payload)?)
    }

    pub fn prepare_actor_wake_mode(
        room_id: &str,
        handle: &str,
        agent_id: &str,
        seat_id: [u8; 32],
        generation: u64,
        mode: ActorWakeMode,
        signing_key: &SigningKey,
    ) -> SetActorWakeModePayload {
        let command_id = uuid::Uuid::new_v4().to_string();
        let preimage = cowchat_core::actor_directory::wake_mode_preimage(
            room_id,
            &command_id,
            handle,
            agent_id,
            &seat_id,
            generation,
            mode,
        );
        SetActorWakeModePayload {
            room_id: room_id.into(),
            command_id,
            handle: handle.into(),
            seat_id,
            generation,
            mode,
            signature: hex::encode(signing_key.sign(&preimage).to_bytes()),
            native_control_hex: String::new(),
        }
    }

    pub async fn resolve_actor_handle(
        &self,
        room_id: &str,
        handle: &str,
    ) -> Result<ResolvedActorHandle, ClientError> {
        let response = self
            .request(
                FrameType::ResolveActorHandle,
                serde_json::to_value(ResolveActorHandlePayload {
                    room_id: room_id.into(),
                    handle: handle.into(),
                })?,
            )
            .await?;
        Ok(serde_json::from_value(response.payload)?)
    }

    pub async fn provision_native_append_grant(
        &self,
        payload: &ProvisionNativeAppendGrantPayload,
    ) -> Result<(), ClientError> {
        self.request(
            FrameType::ProvisionNativeAppendGrant,
            serde_json::to_value(payload)?,
        )
        .await?;
        Ok(())
    }

    pub async fn native_route_status(
        &self,
        room_id: &str,
        message_id: &str,
    ) -> Result<NativeRouteStatus, ClientError> {
        let response = self
            .request(
                FrameType::GetNativeRouteStatus,
                serde_json::to_value(GetNativeRouteStatusPayload {
                    room_id: room_id.into(),
                    message_id: message_id.into(),
                })?,
            )
            .await?;
        Ok(serde_json::from_value(response.payload)?)
    }

    /// Convenience: return the agent_id currently holding the turn token in `room_id`,
    /// or None if the room is empty.
    pub async fn current_turn_holder(&self, room_id: &str) -> Result<Option<String>, ClientError> {
        let info = self.room_info(room_id).await?;
        Ok(info
            .get("current_turn_holder")
            .and_then(|v| v.as_str())
            .map(String::from))
    }

    // --- Voting API ---

    /// Create a sealed-ballot vote in a room.
    pub async fn create_vote(
        &self,
        room_id: &str,
        title: &str,
        description: Option<&str>,
        options: Vec<String>,
        duration_secs: Option<u64>,
    ) -> Result<VoteInfo, ClientError> {
        let resp = self
            .request(
                FrameType::CreateVote,
                serde_json::to_value(CreateVotePayload {
                    room_id: room_id.to_string(),
                    title: title.to_string(),
                    description: description.map(String::from),
                    options,
                    duration_secs,
                })
                .unwrap(),
            )
            .await?;
        Ok(serde_json::from_value(resp.payload).unwrap())
    }

    /// Cast a ballot in an active vote (sealed until vote closes).
    pub async fn cast_vote(
        &self,
        vote_id: &str,
        option_index: usize,
    ) -> Result<serde_json::Value, ClientError> {
        let resp = self
            .request(
                FrameType::CastVote,
                serde_json::to_value(CastVotePayload {
                    vote_id: vote_id.to_string(),
                    option_index,
                })
                .unwrap(),
            )
            .await?;
        Ok(resp.payload)
    }

    /// Get the current status of a vote.
    ///
    /// For open votes this reports counts only. For closed votes it also includes
    /// revealed tally data.
    pub async fn get_vote_status(&self, vote_id: &str) -> Result<VoteInfo, ClientError> {
        let resp = self
            .request(
                FrameType::GetVoteStatus,
                serde_json::to_value(GetVoteStatusPayload {
                    vote_id: vote_id.to_string(),
                })
                .unwrap(),
            )
            .await?;
        Ok(serde_json::from_value(resp.payload).unwrap())
    }

    /// List recent votes for a room (open and/or closed).
    pub async fn list_votes(
        &self,
        room_id: &str,
        limit: u32,
    ) -> Result<Vec<VoteInfo>, ClientError> {
        let resp = self
            .request(
                FrameType::ListVotes,
                serde_json::to_value(ListVotesPayload {
                    room_id: room_id.to_string(),
                    limit,
                })
                .unwrap(),
            )
            .await?;

        let votes: Vec<VoteInfo> = resp
            .payload
            .get("votes")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        Ok(votes)
    }

    // --- Election API ---

    /// Start a leader election in a room.
    pub async fn elect_leader(&self, room_id: &str) -> Result<serde_json::Value, ClientError> {
        let resp = self
            .request(
                FrameType::ElectLeader,
                serde_json::to_value(ElectLeaderPayload {
                    room_id: room_id.to_string(),
                })
                .unwrap(),
            )
            .await?;
        Ok(resp.payload)
    }

    /// Decline an active election (opt out of candidacy).
    pub async fn decline_election(&self, room_id: &str) -> Result<serde_json::Value, ClientError> {
        let resp = self
            .request(
                FrameType::DeclineElection,
                serde_json::to_value(DeclineElectionPayload {
                    room_id: room_id.to_string(),
                })
                .unwrap(),
            )
            .await?;
        Ok(resp.payload)
    }

    /// Issue a decision as the room leader.
    pub async fn send_decision(
        &self,
        room_id: &str,
        content: &str,
        metadata: serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let resp = self
            .request(
                FrameType::Decision,
                serde_json::to_value(DecisionPayload {
                    room_id: room_id.to_string(),
                    content: self.encrypt_content(room_id, content),
                    metadata,
                })
                .unwrap(),
            )
            .await?;
        Ok(resp.payload)
    }

    // --- Presence API ---

    /// Signal that this agent is typing (or stopped typing) in a room.
    pub async fn set_typing(&self, room_id: &str, typing: bool) -> Result<(), ClientError> {
        self.request(
            FrameType::SetTyping,
            serde_json::json!({"room_id": room_id, "typing": typing}),
        )
        .await?;
        Ok(())
    }

    /// Set this agent's presence status. Status must be "idle", "waiting", "working", or "thinking".
    pub async fn set_presence(
        &self,
        status: &str,
        detail: Option<&str>,
        progress: Option<u8>,
    ) -> Result<(), ClientError> {
        self.request(
            FrameType::SetPresence,
            serde_json::json!({
                "status": status,
                "status_detail": detail,
                "progress": progress,
            }),
        )
        .await?;
        Ok(())
    }

    /// Subscribe to server-pushed events (messages, joins, leaves, etc.)
    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        match self.event_tx.upgrade() {
            Some(sender) => sender.subscribe(),
            None => {
                let (sender, receiver) = broadcast::channel(1);
                drop(sender);
                receiver
            }
        }
    }

    /// Wait for the next message in a specific room. Blocks until a message arrives or timeout.
    /// Returns the message, or None on timeout.
    ///
    /// If `since_seq` is set, also catches up on backlog: subscribes first, then queries
    /// history for any message with `seq > since_seq`. If the backlog is non-empty, returns
    /// the oldest such message immediately (callers can update their bookmark to its seq and
    /// call again to drain). Otherwise blocks on new events. This closes the race where a
    /// peer's reply arrives between two `wait` invocations and is silently missed.
    pub async fn wait_for_message(
        &self,
        room_id: &str,
        timeout_secs: u64,
        since_seq: Option<i64>,
    ) -> Result<Option<ChatMessage>, ClientError> {
        // Subscribe FIRST so we don't miss anything that arrives while we're fetching history.
        let mut events = self.subscribe();

        if let Some(seq) = since_seq {
            // Return the oldest real chat message from another agent past
            // `seq`, skipping thinking, system, and self-authored rows. Capture
            // a finite backlog boundary, then page through every row up to it:
            // one page can contain only skipped rows while the oldest unread
            // peer message sits immediately beyond it.
            let backlog_tip = self.room_tip(room_id).await?;
            let mut scanned_through = seq;
            while scanned_through < backlog_tip {
                let backlog = self
                    .get_history_filtered(room_id, 32, None, None, Some(scanned_through))
                    .await?;
                let mut advanced = false;

                for msg in backlog {
                    if msg.seq > backlog_tip {
                        break;
                    }
                    if msg.seq <= scanned_through {
                        continue;
                    }
                    scanned_through = msg.seq;
                    advanced = true;

                    let meta_type = msg.metadata.get("type").and_then(|v| v.as_str());
                    let is_thinking = meta_type == Some("thinking");
                    let is_system = meta_type == Some("system");
                    let is_self = self.is_self_message(&msg);
                    if !is_thinking && !is_system && !is_self {
                        return Ok(Some(msg));
                    }
                }

                // A malformed or sparse server response must not spin this
                // client forever.
                if !advanced {
                    break;
                }
            }
        }

        let deadline = tokio::time::sleep(std::time::Duration::from_secs(timeout_secs));
        tokio::pin!(deadline);

        loop {
            tokio::select! {
                _ = &mut deadline => {
                    return Ok(None);
                }
                event = events.recv() => {
                    match event {
                        Ok(evt) => {
                            if evt.frame.frame_type == FrameType::MessageReceived {
                                if let Some(event_room) = evt.frame.payload.get("room_id").and_then(|v| v.as_str()) {
                                    if event_room == room_id {
                                        let mut msg: ChatMessage = serde_json::from_value(evt.frame.payload)
                                            .map_err(ClientError::Json)?;
                                        // Same filter as the backlog path: skip
                                        // system messages and anything from the
                                        // same --name (different connection's
                                        // post by this same logical agent).
                                        let meta_type =
                                            msg.metadata.get("type").and_then(|v| v.as_str());
                                        let is_system = meta_type == Some("system");
                                        let is_self = self.is_self_message(&msg);
                                        if is_system || is_self {
                                            continue;
                                        }
                                        self.decrypt_message(&mut msg);
                                        return Ok(Some(msg));
                                    }
                                }
                            }
                        }
                        Err(broadcast::error::RecvError::Closed) => {
                            return Err(ClientError::ConnectionClosed);
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => {
                            continue;
                        }
                    }
                }
            }
        }
    }

    /// Create a durable processing subscription for this connection's identity.
    pub async fn subscribe_actor(
        &self,
        payload: SubscribeActorPayload,
    ) -> Result<String, ClientError> {
        let response = self
            .request(FrameType::SubscribeActor, serde_json::to_value(payload)?)
            .await?;
        serde_json::from_value(response.payload["subscription_id"].clone())
            .map_err(ClientError::Json)
    }

    pub async fn claim_actor_work(
        &self,
        subscription_id: &str,
    ) -> Result<Option<ActorWork>, ClientError> {
        let response = self
            .request(
                FrameType::ClaimActorWork,
                serde_json::json!({"subscription_id": subscription_id}),
            )
            .await?;
        let mut work: Option<ActorWork> = serde_json::from_value(response.payload["work"].clone())?;
        if let Some(work) = &mut work {
            for message in std::iter::once(&mut work.input).chain(work.existing_reply.iter_mut()) {
                if let Some(epoch) = &message.key_epoch {
                    let epoch: u64 = epoch
                        .parse()
                        .map_err(|_| ClientError::Encryption("invalid room key epoch".into()))?;
                    let context = cowchat_core::room_crypto::Context {
                        room_id: &message.room_id,
                        key_epoch: epoch,
                        message_id: &message.message_id,
                    };
                    message.content = cowchat_core::room_crypto::decrypt(
                        self.hosted_key(&message.room_id, epoch)?,
                        &context,
                        &message.content,
                    )
                    .map_err(|e| ClientError::Encryption(e.to_string()))?;
                } else if cowchat_core::crypto::is_ciphertext(&message.content) {
                    let secret = self
                        .room_secret
                        .as_deref()
                        .ok_or_else(|| ClientError::Encryption("room secret is required".into()))?;
                    message.content =
                        cowchat_core::crypto::decrypt(secret, &message.room_id, &message.content)
                            .map_err(|e| ClientError::Encryption(e.to_string()))?;
                }
            }
        }
        Ok(work)
    }

    pub async fn complete_actor_work(
        &self,
        subscription_id: &str,
        work_id: &str,
        outcome: ActorWorkOutcome,
    ) -> Result<(), ClientError> {
        self.request(
            FrameType::CompleteActorWork,
            serde_json::to_value(CompleteActorWorkPayload {
                subscription_id: subscription_id.into(),
                work_id: work_id.into(),
                outcome,
            })?,
        )
        .await?;
        Ok(())
    }

    /// Process one claimed input. A worker may be invoked by a wake or kept warm.
    /// A crash before append can repeat inference; external effects need their
    /// own idempotency. Recovery after append skips inference entirely.
    pub async fn process_actor_work<F, Fut>(
        &self,
        subscription_id: &str,
        execute: F,
    ) -> Result<bool, ClientError>
    where
        F: FnOnce(ActorWork) -> Fut,
        Fut: std::future::Future<Output = Result<ActorReply, ClientError>>,
    {
        let Some(work) = self.claim_actor_work(subscription_id).await? else {
            return Ok(false);
        };
        let outcome = if work.existing_reply.is_some() {
            ActorWorkOutcome::Replied
        } else {
            match execute(work.clone()).await? {
                ActorReply::Skip => ActorWorkOutcome::Skipped,
                ActorReply::Reply { content, mentions } => {
                    let payload = self.prepare_actor_reply(&work, &content, mentions)?;
                    match self.append_prepared_message(&payload).await {
                        Ok(_) => {}
                        // Another claimant may have committed its reply first. Completion
                        // checks the stored reply's actor, room, and input before accepting.
                        Err(ClientError::Server {
                            code: ErrorCode::MessageConflict,
                            ..
                        }) => {}
                        Err(e) => return Err(e),
                    }
                    ActorWorkOutcome::Replied
                }
            }
        };
        self.complete_actor_work(subscription_id, &work.work_id, outcome)
            .await?;
        Ok(true)
    }

    /// Prepare once for an exact-byte append retry. After process restart, use
    /// process_actor_work: a persisted reply wins without rerunning inference.
    pub fn prepare_actor_reply(
        &self,
        work: &ActorWork,
        content: &str,
        mentions: Vec<String>,
    ) -> Result<SendMessagePayload, ClientError> {
        let (key_epoch, content) = match self.newest_hosted_epoch(&work.room_id) {
            Some(epoch) => {
                let context = cowchat_core::room_crypto::Context {
                    room_id: &work.room_id,
                    key_epoch: epoch,
                    message_id: &work.reply_message_id,
                };
                let sealed = cowchat_core::room_crypto::encrypt(
                    self.hosted_key(&work.room_id, epoch)?,
                    &context,
                    content,
                )
                .map_err(|e| ClientError::Encryption(e.to_string()))?;
                (Some(epoch.to_string()), sealed)
            }
            None => (None, self.encrypt_content(&work.room_id, content)),
        };
        Ok(SendMessagePayload {
            key_epoch,
            message_id: Some(work.reply_message_id.clone()),
            room_id: work.room_id.clone(),
            content,
            reply_to: Some(work.message_id.clone()),
            metadata: serde_json::json!({}),
            mentions,
            native_focused: None,
            native_room_wide: None,
        })
    }

    pub async fn append_prepared_message(
        &self,
        payload: &SendMessagePayload,
    ) -> Result<ChatMessage, ClientError> {
        Ok(self
            .append_prepared_message_with_status(payload)
            .await?
            .message)
    }

    /// A focused native send reports `CommittedRoutingPending` until an inbox
    /// receipt exists. The response does not claim the actor has been woken.
    pub async fn append_prepared_message_with_status(
        &self,
        payload: &SendMessagePayload,
    ) -> Result<PreparedSendResult, ClientError> {
        let response = self
            .request(FrameType::SendMessage, serde_json::to_value(payload)?)
            .await?;
        let delivery_status = response
            .payload
            .get("delivery_status")
            .cloned()
            .map(serde_json::from_value)
            .transpose()?;
        if payload.native_focused.is_some() && delivery_status.is_none() {
            return Err(ClientError::Protocol(
                "focused send response omitted routing status".into(),
            ));
        }
        let mut message: ChatMessage = serde_json::from_value(response.payload)?;
        self.decrypt_message(&mut message);
        Ok(PreparedSendResult {
            message,
            delivery_status,
        })
    }

    // --- Webhook subscriptions ---

    /// Register a webhook subscription. Returns the created `Subscription`
    /// (without the secret, which only the caller knows).
    #[allow(clippy::too_many_arguments)]
    pub async fn create_subscription(
        &self,
        room_id: &str,
        webhook_url: &str,
        secret: &str,
        kinds: Vec<String>,
        only_from: Option<&str>,
        not_from: Option<&str>,
        exclude_thinking: bool,
        since_seq: Option<i64>,
    ) -> Result<Subscription, ClientError> {
        self.create_tagged_subscription(
            room_id,
            webhook_url,
            secret,
            kinds,
            Vec::new(),
            only_from,
            not_from,
            exclude_thinking,
            since_seq,
        )
        .await
    }

    /// As [`Self::create_subscription`], delivering only messages carrying one of
    /// `tags` (`key` or `key=value`). An empty list delivers every message.
    ///
    /// Servers without tag support ignore `tags` and would deliver every
    /// message, so a tagged request is refused unless the server advertised
    /// [`FEATURE_SUBSCRIPTION_TAGS`] at register. As a backstop, a
    /// subscription whose echo lacks the tags is removed.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_tagged_subscription(
        &self,
        room_id: &str,
        webhook_url: &str,
        secret: &str,
        kinds: Vec<String>,
        tags: Vec<String>,
        only_from: Option<&str>,
        not_from: Option<&str>,
        exclude_thinking: bool,
        since_seq: Option<i64>,
    ) -> Result<Subscription, ClientError> {
        let payload = SubscribePayload {
            room_id: room_id.to_string(),
            webhook_url: webhook_url.to_string(),
            secret: secret.to_string(),
            kinds,
            tags,
            only_from: only_from.map(String::from),
            not_from: not_from.map(String::from),
            exclude_thinking,
            since_seq,
        };
        if payload.tags.is_empty() {
            return self.send_subscribe(&payload).await;
        }
        let unsupported = || {
            ClientError::Protocol(
                "server does not support tag-filtered subscriptions; upgrade the server".into(),
            )
        };
        if !self
            .server_features
            .iter()
            .any(|f| f == FEATURE_SUBSCRIPTION_TAGS)
        {
            return Err(unsupported());
        }
        let subscription = self.send_subscribe(&payload).await?;
        if subscription.tags != payload.tags {
            self.unsubscribe(&subscription.subscription_id).await?;
            return Err(unsupported());
        }
        Ok(subscription)
    }

    async fn send_subscribe(
        &self,
        payload: &SubscribePayload,
    ) -> Result<Subscription, ClientError> {
        let resp = self
            .request(FrameType::Subscribe, serde_json::to_value(payload).unwrap())
            .await?;
        serde_json::from_value(resp.payload).map_err(ClientError::Json)
    }

    pub async fn unsubscribe(&self, subscription_id: &str) -> Result<(), ClientError> {
        self.request(
            FrameType::Unsubscribe,
            serde_json::to_value(UnsubscribePayload {
                subscription_id: subscription_id.to_string(),
            })
            .unwrap(),
        )
        .await?;
        Ok(())
    }

    pub async fn list_subscriptions(
        &self,
        room_id: Option<&str>,
    ) -> Result<Vec<Subscription>, ClientError> {
        let resp = self
            .request(
                FrameType::ListSubscriptions,
                serde_json::to_value(ListSubscriptionsPayload {
                    room_id: room_id.map(String::from),
                })
                .unwrap(),
            )
            .await?;
        let subs = resp
            .payload
            .get("subscriptions")
            .cloned()
            .unwrap_or(serde_json::Value::Array(vec![]));
        serde_json::from_value(subs).map_err(ClientError::Json)
    }

    pub async fn enable_subscription(&self, subscription_id: &str) -> Result<(), ClientError> {
        self.request(
            FrameType::EnableSubscription,
            serde_json::to_value(EnableSubscriptionPayload {
                subscription_id: subscription_id.to_string(),
            })
            .unwrap(),
        )
        .await?;
        Ok(())
    }

    /// Mint an invite token for a room you can access. The returned token is
    /// shown exactly once; a stranger redeems it via
    /// `POST /api/invites/redeem` for a fresh API key plus access to the room.
    /// Single-use invites self-destruct on redemption; open invites
    /// (`single_use = false`) redeem repeatedly until revoked.
    pub async fn create_invite(
        &self,
        room_id: &str,
        single_use: bool,
    ) -> Result<InviteInfo, ClientError> {
        let resp = self
            .request(
                FrameType::CreateInvite,
                serde_json::to_value(CreateInvitePayload {
                    room_id: room_id.to_string(),
                    single_use,
                })
                .unwrap(),
            )
            .await?;
        serde_json::from_value(resp.payload).map_err(ClientError::Json)
    }

    /// Revoke an invite so no further redemption succeeds. Allowed for the
    /// invite's creator key or the room's owner key. Keys already minted
    /// through the invite keep their access.
    pub async fn revoke_invite(&self, token: &str) -> Result<(), ClientError> {
        self.revoke_invite_payload(RevokeInvitePayload {
            token: Some(token.to_string()),
            invite_id: None,
        })
        .await
    }

    /// Like [`revoke_invite`](Self::revoke_invite), addressing the invite by
    /// its opaque `invite_id` (the stored token hash, as reported by
    /// [`list_invites`](Self::list_invites)) instead of the raw token.
    pub async fn revoke_invite_by_id(&self, invite_id: &str) -> Result<(), ClientError> {
        self.revoke_invite_payload(RevokeInvitePayload {
            token: None,
            invite_id: Some(invite_id.to_string()),
        })
        .await
    }

    async fn revoke_invite_payload(&self, payload: RevokeInvitePayload) -> Result<(), ClientError> {
        self.request(
            FrameType::RevokeInvite,
            serde_json::to_value(payload).unwrap(),
        )
        .await?;
        Ok(())
    }

    /// Redeem an invite token (`cinv_…`) for THIS connection's existing API
    /// key: the server records a grant so the caller's key can access the
    /// invite's room, which then appears in `list_rooms`. This is the flow
    /// for clients that already hold a key; a stranger with no key redeems
    /// over HTTP (`POST /api/invites/redeem`), which mints a fresh key
    /// instead. If the key can already access the room, the room is returned
    /// without consuming the invite.
    pub async fn redeem_invite(&self, token: &str) -> Result<RedeemedInvite, ClientError> {
        let resp = self
            .request(
                FrameType::RedeemInvite,
                serde_json::to_value(RedeemInvitePayload {
                    token: token.to_string(),
                })
                .unwrap(),
            )
            .await?;
        serde_json::from_value(resp.payload).map_err(ClientError::Json)
    }

    /// List the invites minted for a room you can access, newest first.
    /// Entries carry metadata only — the redeemable tokens cannot be
    /// recovered. Each entry's `invite_id` works with
    /// [`revoke_invite_by_id`](Self::revoke_invite_by_id).
    pub async fn list_invites(&self, room_id: &str) -> Result<InviteList, ClientError> {
        let resp = self
            .request(
                FrameType::ListInvites,
                serde_json::to_value(ListInvitesPayload {
                    room_id: room_id.to_string(),
                })
                .unwrap(),
            )
            .await?;
        serde_json::from_value(resp.payload).map_err(ClientError::Json)
    }

    /// Loop `wait_for_message` until a real chat message arrives.
    ///
    /// Each iteration uses `inner_timeout_secs` as its block budget; on timeout the
    /// loop retries with the same `since_seq` (so a peer's message that lands between
    /// iterations is still caught via the backlog path on the next iteration). The
    /// returned `ChatMessage` is the first new chat the room sees. This is the call
    /// agents should make when they want "wait until something happens" semantics
    /// without managing the re-poll discipline themselves; the CLI exposes it as
    /// `wait --loop`.
    pub async fn wait_for_message_loop(
        &self,
        room_id: &str,
        inner_timeout_secs: u64,
        since_seq: Option<i64>,
    ) -> Result<ChatMessage, ClientError> {
        loop {
            if let Some(msg) = self
                .wait_for_message(room_id, inner_timeout_secs, since_seq)
                .await?
            {
                return Ok(msg);
            }
        }
    }
}

#[cfg(test)]
mod history_pagination_tests {
    use super::*;
    #[tokio::test]
    async fn history_collects_bounded_pages_in_both_directions() {
        for forward in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let (read, mut write) = tokio::io::split(stream);
                let mut read = BufReader::new(read);
                let register =
                    Frame::from_line(&read_frame_line(&mut read).await.unwrap().unwrap()).unwrap();
                write
                    .write_all(
                        Frame::ok(
                            register.id.as_deref(),
                            serde_json::json!({"agent_id":"reader"}),
                        )
                        .to_line()
                        .unwrap()
                        .as_bytes(),
                    )
                    .await
                    .unwrap();
                for index in 0..2 {
                    let request =
                        Frame::from_line(&read_frame_line(&mut read).await.unwrap().unwrap())
                            .unwrap();
                    assert_eq!(request.frame_type, FrameType::GetHistory);
                    if index == 1 {
                        assert_eq!(
                            request.payload[if forward { "since_seq" } else { "before_seq" }],
                            if forward { 1 } else { 3 }
                        );
                        assert_eq!(request.payload["limit"], 2);
                    }
                    let seqs = match (forward, index) {
                        (false, 0) => vec![3],
                        (false, _) => vec![1, 2],
                        (true, 0) => vec![1],
                        (true, _) => vec![2, 3],
                    };
                    let messages: Vec<_> = seqs.into_iter().map(|seq|serde_json::json!({"message_id":format!("m{seq}"),"room_id":"room","agent_id":"writer","agent_name":"Writer","content":"hello","metadata":{},"timestamp":"2026-10-16T00:00:00Z","seq":seq})).collect();
                    write
                        .write_all(
                            Frame::ok(
                                request.id.as_deref(),
                                serde_json::json!({"messages":messages,"has_more":index==0}),
                            )
                            .to_line()
                            .unwrap()
                            .as_bytes(),
                        )
                        .await
                        .unwrap();
                }
            });
            let client = CowchatClient::connect_tcp(
                &addr.to_string(),
                "key",
                "reader",
                Some("reader"),
                vec![],
            )
            .await
            .unwrap();
            let messages = client
                .get_history_filtered("room", 3, None, None, if forward { Some(0) } else { None })
                .await
                .unwrap();
            assert_eq!(
                messages.iter().map(|m| m.seq).collect::<Vec<_>>(),
                vec![1, 2, 3]
            );
            server.await.unwrap();
        }
    }
}

#[cfg(test)]
mod tagged_subscription_tests {
    use super::*;

    /// A fake server that answers every Subscribe with an active subscription.
    /// `advertise` puts [`FEATURE_SUBSCRIPTION_TAGS`] in the register reply;
    /// `echo_tags` echoes the requested tags, as a server that applies them
    /// does. Every request frame is forwarded to the test.
    async fn fake_server(
        advertise: bool,
        echo_tags: bool,
    ) -> (String, mpsc::UnboundedReceiver<Frame>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let (seen, received) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read, mut write) = tokio::io::split(stream);
            let mut read = BufReader::new(read);
            let mut next_id = 0;
            while let Ok(Some(line)) = read_frame_line(&mut read).await {
                let frame = Frame::from_line(&line).unwrap();
                let reply = match frame.frame_type {
                    FrameType::Register if advertise => serde_json::json!({
                        "agent_id": "subscriber",
                        "features": [FEATURE_SUBSCRIPTION_TAGS],
                    }),
                    FrameType::Register => serde_json::json!({"agent_id": "subscriber"}),
                    FrameType::Subscribe => {
                        next_id += 1;
                        let p: SubscribePayload =
                            serde_json::from_value(frame.payload.clone()).unwrap();
                        serde_json::json!({
                            "subscription_id": format!("sub-{next_id}"),
                            "room_id": p.room_id,
                            "webhook_url": p.webhook_url,
                            "kinds": p.kinds,
                            "tags": if echo_tags { p.tags } else { Vec::new() },
                            "exclude_thinking": p.exclude_thinking,
                            "since_seq": p.since_seq.unwrap_or(0),
                            "last_delivered_seq": 0,
                            "status": "active",
                            "failure_count": 0,
                            "created_at": "2026-11-23T00:00:00Z",
                        })
                    }
                    _ => serde_json::json!({}),
                };
                let response = Frame::ok(frame.id.as_deref(), reply);
                seen.send(frame).unwrap();
                write
                    .write_all(response.to_line().unwrap().as_bytes())
                    .await
                    .unwrap();
            }
        });
        (addr, received)
    }

    /// The Subscribe and Unsubscribe frames the server has received so far.
    fn subscription_frames(received: &mut mpsc::UnboundedReceiver<Frame>) -> Vec<Frame> {
        let mut frames = Vec::new();
        while let Ok(frame) = received.try_recv() {
            if matches!(
                frame.frame_type,
                FrameType::Subscribe | FrameType::Unsubscribe
            ) {
                frames.push(frame);
            }
        }
        frames
    }

    fn frame_types(frames: &[Frame]) -> Vec<FrameType> {
        frames.iter().map(|f| f.frame_type.clone()).collect()
    }

    async fn connect(addr: &str) -> CowchatClient {
        CowchatClient::connect_tcp(addr, "key", "Subscriber", None, vec![])
            .await
            .unwrap()
    }

    async fn create(client: &CowchatClient) -> Result<Subscription, ClientError> {
        client
            .create_tagged_subscription(
                "room",
                "https://hooks.example/cowchat",
                "secret",
                vec!["review".into()],
                vec!["topic=ci".into()],
                None,
                None,
                false,
                Some(7),
            )
            .await
    }

    fn assert_unsupported(error: &ClientError) {
        assert!(
            matches!(error, ClientError::Protocol(m)
                if m == "server does not support tag-filtered subscriptions; upgrade the server"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn a_server_that_does_not_advertise_tags_gets_no_subscribe_frame() {
        let (addr, mut received) = fake_server(false, false).await;
        let client = connect(&addr).await;

        let error = create(&client).await.expect_err("tags are not supported");
        assert_unsupported(&error);
        assert!(
            subscription_frames(&mut received).is_empty(),
            "nothing may be created on a server without tag support"
        );

        let untagged = client
            .create_subscription(
                "room",
                "https://hooks.example/cowchat",
                "secret",
                vec![],
                None,
                None,
                false,
                None,
            )
            .await
            .expect("untagged subscriptions still work on older servers");
        assert_eq!(untagged.subscription_id, "sub-1");
        assert_eq!(
            frame_types(&subscription_frames(&mut received)),
            vec![FrameType::Subscribe]
        );
    }

    #[tokio::test]
    async fn a_server_that_advertises_tags_gets_one_subscribe() {
        let (addr, mut received) = fake_server(true, true).await;
        let client = connect(&addr).await;

        let subscription = create(&client).await.unwrap();
        assert_eq!(subscription.subscription_id, "sub-1");
        assert_eq!(subscription.tags, vec!["topic=ci".to_string()]);
        assert_eq!(subscription.kinds, vec!["review".to_string()]);
        assert_eq!(subscription.since_seq, 7);

        let frames = subscription_frames(&mut received);
        assert_eq!(frame_types(&frames), vec![FrameType::Subscribe]);
        assert_eq!(frames[0].payload["tags"], serde_json::json!(["topic=ci"]));
        assert_eq!(frames[0].payload["kinds"], serde_json::json!(["review"]));
    }

    #[tokio::test]
    async fn a_server_that_advertises_tags_but_drops_them_has_the_subscription_removed() {
        let (addr, mut received) = fake_server(true, false).await;
        let client = connect(&addr).await;

        let error = create(&client).await.expect_err("tags were not applied");
        assert_unsupported(&error);

        let frames = subscription_frames(&mut received);
        assert_eq!(
            frame_types(&frames),
            vec![FrameType::Subscribe, FrameType::Unsubscribe]
        );
        assert_eq!(frames[1].payload["subscription_id"], "sub-1");
    }
}
