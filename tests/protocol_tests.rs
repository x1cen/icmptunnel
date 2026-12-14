use std::net::Ipv4Addr;

use bytes::Bytes;
use icmptunnel::auth::{
    compute_auth_mac, compute_diag_mac, compute_resume_mac, derive_session_keys, generate_nonce16,
    generate_nonce32, generate_token, verify_resume_mac, TokenValidator,
};
use icmptunnel::config::{EncryptionConfig, EvasionConfig, IcmpConfig};
use icmptunnel::crypto::{generate_key, CipherMethod, CryptoEngine};
use icmptunnel::evasion::EvasionManager;
use icmptunnel::icmp::{SpoofHeader, ROUTE_VIA_RELAY};
use icmptunnel::protocol::{
    decode_frames, decompress_bounded, encode_frames, maybe_compress, split_wire_packet, Frame,
    PacketKind, StreamProto, FLAG_COMPRESSED,
};
use icmptunnel::tunnel::{compute_max_body_bytes, seal_handshake_packet, seal_session_packet};

#[test]
fn end_to_end_wire_seal_unseal_with_evasion_fragmentation_and_spoof() {
    let key = generate_key(CipherMethod::ChaCha20Poly1305).unwrap();
    let crypto = CryptoEngine::from_config(&EncryptionConfig {
        enabled: true,
        method: "chacha20-poly1305".into(),
        key,
    })
    .unwrap();

    let ev_cfg = EvasionConfig {
        enabled: true,
        padding: true,
        padding_min: 16,
        padding_max: 64,
        adaptive_size: true,
        adaptive_min: 200,
        adaptive_max: 600,
        adaptive_step: 64,
        fragment: true,
        fragment_size: 120,
        ..Default::default()
    };
    let ev_client = EvasionManager::from_config(&ev_cfg);
    let ev_server = EvasionManager::from_config(&ev_cfg);

    let keys = derive_session_keys(
        crypto.psk(),
        b"my-secret-token",
        &generate_nonce32(),
        &generate_nonce32(),
        777,
    );
    let c_cipher = crypto.session_cipher(&keys, false).unwrap();
    let s_cipher = crypto.session_cipher(&keys, true).unwrap();

    let spoof = SpoofHeader {
        real_client_ip: Ipv4Addr::new(10, 10, 1, 5),
        route_flag: ROUTE_VIA_RELAY,
        relay_ip: Ipv4Addr::new(10, 10, 2, 1),
    };

    let frames = vec![
        Frame::StreamOpen {
            stream_id: 1,
            proto: StreamProto::Tcp,
            dest: "example.com:443".into(),
        },
        Frame::StreamData {
            stream_id: 1,
            offset: 0,
            data: Bytes::from(vec![0x5Au8; 600]),
        },
        Frame::Ack {
            largest_acked: 50,
            ack_delay_us: 1200,
            ranges: vec![(1, 30), (35, 50)],
        },
    ];
    let body = encode_frames(&frames).unwrap();

    let mut wire_frags = seal_session_packet(
        777,
        42,
        0,
        &body,
        true,
        true,
        &c_cipher,
        &ev_client,
        Some(&spoof),
        false,
    )
    .unwrap();
    assert!(wire_frags.len() >= 2);
    // Reorder fragments to simulate internet path reordering
    wire_frags.reverse();

    let mut reassembled = None;
    for raw in &wire_frags {
        let (decoded_spoof, after_spoof) = SpoofHeader::decode(raw).unwrap();
        assert_eq!(decoded_spoof, spoof);
        if let Some(pkt) = ev_server
            .transform_inbound(spoof.real_client_ip, after_spoof)
            .unwrap()
        {
            reassembled = Some(pkt);
        }
    }

    let unframed = reassembled.expect("fragments must reassemble");
    let (hdr, aad, enc_body) = split_wire_packet(&unframed).unwrap();
    assert_eq!(hdr.kind, PacketKind::Data);
    assert_eq!(hdr.session_id, 777);
    assert_eq!(hdr.pkt_num, 42);

    let mut pt = s_cipher.decrypt(0, hdr.pkt_num, &aad, enc_body).unwrap();
    if hdr.has_flag(FLAG_COMPRESSED) {
        pt = decompress_bounded(&pt).unwrap();
    }
    let decoded = decode_frames(&pt).unwrap();
    assert_eq!(decoded, frames);
}

#[test]
fn handshake_seal_and_hmac_verification() {
    let tok = generate_token();
    let validator = TokenValidator::new(std::slice::from_ref(&tok)).unwrap();
    let key = generate_key(CipherMethod::Aes256Gcm).unwrap();
    let crypto = CryptoEngine::from_config(&EncryptionConfig {
        enabled: true,
        method: "aes-256-gcm".into(),
        key,
    })
    .unwrap();
    let evasion = EvasionManager::from_config(&EvasionConfig::default());

    let cn = generate_nonce32();
    let sn = generate_nonce32();
    let sid = 9001u32;
    let auth_mac = compute_auth_mac(tok.as_bytes(), &cn, &sn, sid);
    let cookie = validator.compute_cookie([1, 2, 3, 4], &cn, &sn, sid, 5000);

    let body = encode_frames(&[Frame::AuthVerify {
        client_nonce: cn,
        server_nonce: sn,
        assigned_session_id: sid,
        cookie_ts: 5000,
        cookie_mac: cookie,
        auth_mac,
    }])
    .unwrap();

    let pkts = seal_handshake_packet(
        PacketKind::Handshake,
        sid,
        0,
        0,
        &body,
        true,
        &crypto,
        &evasion,
        None,
        false,
    )
    .unwrap();
    assert_eq!(pkts.len(), 1);
    let (hdr, aad, ct) = split_wire_packet(&pkts[0]).unwrap();
    assert_eq!(hdr.kind, PacketKind::Handshake);
    let pt = crypto.decrypt_handshake(&aad, ct).unwrap();
    let frames = decode_frames(&pt).unwrap();
    assert_eq!(frames.len(), 1);

    // Resume MAC and Diag MAC checks
    let keys = derive_session_keys(crypto.psk(), tok.as_bytes(), &cn, &sn, sid);
    let rnonce = generate_nonce16();
    let rmac = compute_resume_mac(&keys.resume_key, sid, &rnonce);
    assert!(verify_resume_mac(&keys.resume_key, sid, &rnonce, &rmac));
    assert!(!verify_resume_mac(
        &keys.resume_key,
        sid + 1,
        &rnonce,
        &rmac
    ));

    let dnonce = generate_nonce16();
    let dmac = compute_diag_mac(tok.as_bytes(), &dnonce, b"status-v2");
    assert!(validator.verify_diag_mac(&dnonce, b"status-v2", &dmac));
    assert!(!validator.verify_diag_mac(&dnonce, b"tampered", &dmac));
}

#[test]
fn fuzz_malformed_frames_and_compression_never_panic() {
    let inputs: &[&[u8]] = &[
        &[],
        &[0xFF],
        &[0x13, 0x00, 0x01, 0xFF, 0xFF, 0xFF, 0xFF],
        &[0x20, 0, 0, 0, 5, 0, 99],   // > MAX_SACK_RANGES
        &[0x10, 0, 1, 0, 0xFF, 0xFF], // huge dest len
        &[0x05, 0xFF, 0xFF, b'a'],    // huge reason len
    ];
    for inp in inputs {
        let _ = decode_frames(inp);
        let _ = split_wire_packet(inp);
        let _ = decompress_bounded(inp);
    }

    let (comp, did) = maybe_compress(&vec![0x77; 1200], true);
    assert!(did);
    assert_eq!(decompress_bounded(&comp).unwrap().len(), 1200);
}

#[test]
fn mtu_budget_stays_safe_for_all_configs() {
    let crypto = CryptoEngine::from_config(&EncryptionConfig {
        enabled: true,
        method: "aes-256-gcm".into(),
        key: generate_key(CipherMethod::Aes256Gcm).unwrap(),
    })
    .unwrap();
    let ev = EvasionConfig {
        enabled: true,
        padding: true,
        padding_min: 10,
        padding_max: 200,
        adaptive_size: true,
        ..Default::default()
    };
    let budget = compute_max_body_bytes(&IcmpConfig::default(), &crypto, &ev, true, true);
    assert!((128..=1472).contains(&budget));
}
