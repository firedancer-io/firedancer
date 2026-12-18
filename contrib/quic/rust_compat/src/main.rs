use bytes::Bytes;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

const FD_SLOW_CONN_STATE_ACTIVE: u32 = 2;
const FD_SLOW_CONN_STATE_CLOSING: u32 = 3;
const FD_SLOW_CONN_STATE_DRAINING: u32 = 4;
const FD_SLOW_CONN_STATE_DEAD: u32 = 5;

#[repr(C)]
struct FdSlowShimEp {
    _private: [u8; 0],
}

#[repr(C)]
#[derive(Clone, Debug, Default)]
struct FdSlowShimStats {
    conn_created_cnt: u64,
    hs_complete_cnt: u64,
    conn_closed_cnt: u64,
    conn_retry_cnt: u64,
    conn_err_retry_fail_cnt: u64,
    pkt_rx_cnt: u64,
    pkt_tx_cnt: u64,
    key_update_tx_cnt: u64,
    key_update_rx_cnt: u64,
    key_update_err_cnt: u64,
    aead_limit_err_cnt: u64,
    stream_rx_frames: u64,
    stream_rx_bytes: u64,
    dgram_rx_cnt: u64,
    dgram_rx_bytes: u64,
    last_conn_our_cid: u64,
    last_retry_rscid: u64,
    close_err_code: u64,
    conn_state: u32,
    hs_confirmed: u32,
    has_peer_pubkey: u32,
    inflight_cnt: u32,
    peer_pubkey: [u8; 32],
    self_pubkey: [u8; 32],
}

extern "C" {
    fn fd_slow_shim_boot();
    fn fd_slow_shim_ep_new(
        is_server: i32,
        retry_enabled: i32,
        max_dgram_sz: u64,
        idle_timeout_ms: u64,
    ) -> *mut FdSlowShimEp;
    fn fd_slow_shim_ep_port(ep: *const FdSlowShimEp) -> u16;
    fn fd_slow_shim_ep_connect(
        ep: *mut FdSlowShimEp,
        peer_port: u16,
        opt_pin_pubkey: *const u8,
    ) -> i32;
    fn fd_slow_shim_ep_send_stream(
        ep: *mut FdSlowShimEp,
        data: *const u8,
        sz: u64,
        out_stream_id: *mut u64,
    ) -> i32;
    fn fd_slow_shim_ep_send_dgram(ep: *mut FdSlowShimEp, data: *const u8, sz: u64) -> i32;
    fn fd_slow_shim_ep_key_update(ep: *mut FdSlowShimEp) -> i32;
    fn fd_slow_shim_ep_close(ep: *mut FdSlowShimEp, err_code: u64, is_app: i32) -> i32;
    fn fd_slow_shim_ep_stats(ep: *mut FdSlowShimEp, out: *mut FdSlowShimStats);
    fn fd_slow_shim_ep_stream_cnt(ep: *mut FdSlowShimEp) -> u32;
    fn fd_slow_shim_ep_get_stream(
        ep: *mut FdSlowShimEp,
        idx: u32,
        out_stream_id: *mut u64,
        out_buf: *mut u8,
        out_cap: u64,
        out_sz: *mut u64,
        out_fin: *mut i32,
    ) -> i32;
    fn fd_slow_shim_ep_dgram_cnt(ep: *mut FdSlowShimEp) -> u32;
    fn fd_slow_shim_ep_get_dgram(
        ep: *mut FdSlowShimEp,
        idx: u32,
        out_buf: *mut u8,
        out_cap: u64,
        out_sz: *mut u64,
    ) -> i32;
    fn fd_slow_shim_ep_free(ep: *mut FdSlowShimEp);
}

struct SlowEp {
    raw: *mut FdSlowShimEp,
}

impl SlowEp {
    fn new(is_server: bool, retry_enabled: bool, max_dgram_sz: u64) -> Self {
        let raw = unsafe {
            fd_slow_shim_ep_new(
                if is_server { 1 } else { 0 },
                if retry_enabled { 1 } else { 0 },
                max_dgram_sz,
                10_000,
            )
        };
        assert!(!raw.is_null(), "fd_slow_shim_ep_new failed");
        Self { raw }
    }

    fn port(&self) -> u16 {
        unsafe { fd_slow_shim_ep_port(self.raw) }
    }

    fn connect(&self, peer_port: u16, pin_pubkey: Option<&[u8; 32]>) {
        let ptr = match pin_pubkey {
            Some(pk) => pk.as_ptr(),
            None => std::ptr::null(),
        };
        let rc = unsafe { fd_slow_shim_ep_connect(self.raw, peer_port, ptr) };
        assert_eq!(rc, 0, "fd_slow_shim_ep_connect failed: {}", rc);
    }

    fn send_stream(&self, data: &[u8]) -> u64 {
        let mut sid = 0u64;
        let rc = unsafe {
            fd_slow_shim_ep_send_stream(self.raw, data.as_ptr(), data.len() as u64, &mut sid)
        };
        assert_eq!(rc, 0, "fd_slow_shim_ep_send_stream failed: {}", rc);
        sid
    }

    fn send_dgram(&self, data: &[u8]) {
        let rc =
            unsafe { fd_slow_shim_ep_send_dgram(self.raw, data.as_ptr(), data.len() as u64) };
        assert_eq!(rc, 0, "fd_slow_shim_ep_send_dgram failed: {}", rc);
    }

    fn key_update(&self) {
        let rc = unsafe { fd_slow_shim_ep_key_update(self.raw) };
        assert_eq!(rc, 0, "fd_slow_shim_ep_key_update failed: {}", rc);
    }

    fn close(&self, err_code: u64, is_app: bool) {
        let rc = unsafe { fd_slow_shim_ep_close(self.raw, err_code, if is_app { 1 } else { 0 }) };
        assert_eq!(rc, 0, "fd_slow_shim_ep_close failed: {}", rc);
    }

    fn stats(&self) -> FdSlowShimStats {
        let mut st = FdSlowShimStats::default();
        unsafe { fd_slow_shim_ep_stats(self.raw, &mut st) };
        st
    }

    fn streams(&self) -> Vec<(u64, Vec<u8>, bool)> {
        let cnt = unsafe { fd_slow_shim_ep_stream_cnt(self.raw) };
        let mut out = Vec::with_capacity(cnt as usize);
        let mut buf = vec![0u8; 16384];
        for i in 0..cnt {
            let mut sid = 0u64;
            let mut sz = 0u64;
            let mut fin = 0i32;
            let rc = unsafe {
                fd_slow_shim_ep_get_stream(
                    self.raw,
                    i,
                    &mut sid,
                    buf.as_mut_ptr(),
                    buf.len() as u64,
                    &mut sz,
                    &mut fin,
                )
            };
            assert_eq!(rc, 0);
            out.push((sid, buf[..sz as usize].to_vec(), fin != 0));
        }
        out
    }

    fn dgrams(&self) -> Vec<Vec<u8>> {
        let cnt = unsafe { fd_slow_shim_ep_dgram_cnt(self.raw) };
        let mut out = Vec::with_capacity(cnt as usize);
        let mut buf = vec![0u8; 1500];
        for i in 0..cnt {
            let mut sz = 0u64;
            let rc = unsafe {
                fd_slow_shim_ep_get_dgram(
                    self.raw,
                    i,
                    buf.as_mut_ptr(),
                    buf.len() as u64,
                    &mut sz,
                )
            };
            assert_eq!(rc, 0);
            out.push(buf[..sz as usize].to_vec());
        }
        out
    }
}

impl Drop for SlowEp {
    fn drop(&mut self) {
        unsafe { fd_slow_shim_ep_free(self.raw) };
    }
}

async fn wait_until<F: Fn() -> bool>(timeout: Duration, desc: &str, pred: F) {
    let start = Instant::now();
    while !pred() {
        assert!(
            start.elapsed() < timeout,
            "timed out after {:?} waiting for: {}",
            timeout,
            desc
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

fn make_payload(tag: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| tag.wrapping_add(((i * 31) ^ (i >> 3)) as u8))
        .collect()
}

/* Custom ServerCertVerifier for quinn client -> fd_slow server:
   pins the server's Ed25519 public key and cryptographically verifies
   the TLS 1.3 CertificateVerify Ed25519 signature. */
#[derive(Debug)]
struct PinEd25519Verifier {
    expected_pubkey: [u8; 32],
}

impl ServerCertVerifier for PinEd25519Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let der = end_entity.as_ref();
        if der
            .windows(32)
            .any(|w| w == self.expected_pubkey.as_slice())
        {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "server cert does not contain expected Ed25519 pubkey".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 not supported".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        _cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if dss.scheme != SignatureScheme::ED25519 {
            return Err(rustls::Error::General(format!(
                "expected ED25519 signature scheme, got {:?}",
                dss.scheme
            )));
        }
        let pk = ring::signature::UnparsedPublicKey::new(
            &ring::signature::ED25519,
            &self.expected_pubkey,
        );
        pk.verify(message, dss.signature()).map_err(|_| {
            rustls::Error::General("invalid Ed25519 TLS 1.3 CertificateVerify signature".into())
        })?;
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

/* Minimal DER encoder for a valid self-signed X.509 v3 Ed25519 cert
   (used by quinn server so fd_slow client verifies Ed25519 SPKI + CV). */
fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(tag);
    if body.len() < 128 {
        out.push(body.len() as u8);
    } else if body.len() < 256 {
        out.push(0x81);
        out.push(body.len() as u8);
    } else {
        out.push(0x82);
        out.push((body.len() >> 8) as u8);
        out.push((body.len() & 0xff) as u8);
    }
    out.extend_from_slice(body);
    out
}

fn generate_ed25519_cert_and_key() -> (CertificateDer<'static>, PrivateKeyDer<'static>, [u8; 32]) {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("Ed25519 keygen failed");
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("Ed25519 parse failed");
    let mut pubkey = [0u8; 32];
    pubkey.copy_from_slice(kp.public_key().as_ref());

    // OID 1.3.101.112 (id-Ed25519)
    let ed25519_alg = der_tlv(0x30, &[0x06, 0x03, 0x2b, 0x65, 0x70]);

    // Name: CN=localhost
    let cn_oid = [0x06, 0x03, 0x55, 0x04, 0x03];
    let cn_val = der_tlv(0x13, b"localhost");
    let mut atv = Vec::new();
    atv.extend_from_slice(&cn_oid);
    atv.extend_from_slice(&cn_val);
    let rdn = der_tlv(0x31, &der_tlv(0x30, &atv));
    let name = der_tlv(0x30, &rdn);

    // Validity: 2020-01-01 to 2049-12-31 (UTCTime)
    let mut validity_body = Vec::new();
    validity_body.extend_from_slice(&der_tlv(0x17, b"200101000000Z"));
    validity_body.extend_from_slice(&der_tlv(0x17, b"491231235959Z"));
    let validity = der_tlv(0x30, &validity_body);

    // SubjectPublicKeyInfo
    let mut spki_bits = Vec::with_capacity(33);
    spki_bits.push(0x00);
    spki_bits.extend_from_slice(&pubkey);
    let mut spki_body = Vec::new();
    spki_body.extend_from_slice(&ed25519_alg);
    spki_body.extend_from_slice(&der_tlv(0x03, &spki_bits));
    let spki = der_tlv(0x30, &spki_body);

    // TBSCertificate
    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&der_tlv(0xa0, &der_tlv(0x02, &[0x02]))); // v3
    tbs_body.extend_from_slice(&der_tlv(0x02, &[0x01])); // serial 1
    tbs_body.extend_from_slice(&ed25519_alg);
    tbs_body.extend_from_slice(&name);
    tbs_body.extend_from_slice(&validity);
    tbs_body.extend_from_slice(&name);
    tbs_body.extend_from_slice(&spki);
    let tbs = der_tlv(0x30, &tbs_body);

    let sig = kp.sign(&tbs);
    let mut sig_bits = Vec::with_capacity(65);
    sig_bits.push(0x00);
    sig_bits.extend_from_slice(sig.as_ref());

    let mut cert_body = Vec::new();
    cert_body.extend_from_slice(&tbs);
    cert_body.extend_from_slice(&ed25519_alg);
    cert_body.extend_from_slice(&der_tlv(0x03, &sig_bits));
    let cert_der = der_tlv(0x30, &cert_body);

    (
        CertificateDer::from(cert_der),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec())),
        pubkey,
    )
}

fn quinn_transport_config() -> Arc<quinn::TransportConfig> {
    let mut transport = quinn::TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(65536));
    transport.datagram_send_buffer_size(65536);
    transport.max_concurrent_uni_streams(32u32.into());
    transport.max_idle_timeout(Some(Duration::from_secs(10).try_into().unwrap()));
    Arc::new(transport)
}

fn quinn_client_endpoint(server_pubkey: [u8; 32]) -> quinn::Endpoint {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut client_crypto = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinEd25519Verifier {
            expected_pubkey: server_pubkey,
        }))
        .with_no_client_auth();
    client_crypto.alpn_protocols = vec![b"solana-tpu".to_vec()];

    let mut client_cfg = quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(client_crypto).unwrap(),
    ));
    client_cfg.transport_config(quinn_transport_config());

    let mut ep =
        quinn::Endpoint::client(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
    ep.set_default_client_config(client_cfg);
    ep
}

fn quinn_server_endpoint() -> (quinn::Endpoint, [u8; 32], u16) {
    let (cert, key, pubkey) = generate_ed25519_cert_and_key();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server_crypto = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    server_crypto.alpn_protocols = vec![b"solana-tpu".to_vec()];

    let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(server_crypto).unwrap(),
    ));
    server_cfg.transport_config(quinn_transport_config());

    let ep = quinn::Endpoint::server(
        server_cfg,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    )
    .unwrap();
    let port = ep.local_addr().unwrap().port();
    (ep, pubkey, port)
}

/* Scenario 1a & 1b: quinn client -> fd_slow server (Retry OFF / Retry ON) */
async fn test_quinn_client_to_fd_slow_server(retry_enabled: bool) {
    let label = if retry_enabled {
        "quinn-client -> fd_slow-server (Retry ON)"
    } else {
        "quinn-client -> fd_slow-server (Retry OFF)"
    };
    let server = SlowEp::new(true, retry_enabled, 1200);
    let server_port = server.port();
    let server_pk = server.stats().self_pubkey;

    let client_ep = quinn_client_endpoint(server_pk);
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), server_port);
    let conn = tokio::time::timeout(
        Duration::from_secs(5),
        client_ep.connect(addr, "localhost").unwrap(),
    )
    .await
    .expect("handshake timed out")
    .expect("handshake failed");

    wait_until(Duration::from_secs(5), "server ACTIVE", || {
        let st = server.stats();
        st.hs_complete_cnt == 1 && st.conn_state == FD_SLOW_CONN_STATE_ACTIVE
    })
    .await;

    let st_hs = server.stats();
    if retry_enabled {
        assert_eq!(st_hs.conn_retry_cnt, 1, "{}: expected 1 Retry", label);
        assert_eq!(st_hs.conn_err_retry_fail_cnt, 0);
        assert_ne!(st_hs.last_retry_rscid, 0);
        assert_ne!(
            st_hs.last_conn_our_cid, st_hs.last_retry_rscid,
            "{}: our_cid must differ from tok_rscid",
            label
        );
    } else {
        assert_eq!(st_hs.conn_retry_cnt, 0);
    }

    // Send multiple unidirectional streams including a 0B FIN-only stream and a multi-packet 6144B payload.
    let stream_specs: Vec<(u8, usize)> = vec![
        (0x10, 0),
        (0x11, 16),
        (0x22, 512),
        (0x33, 1400),
        (0x44, 6144),
    ];
    let mut expected_streams: HashMap<u64, Vec<u8>> = HashMap::new();
    for &(tag, len) in &stream_specs {
        let payload = make_payload(tag, len);
        let mut send = conn.open_uni().await.expect("open_uni failed");
        let sid = send.id().index() * 4 + 2; // client-initiated uni stream ID
        send.write_all(&payload).await.expect("write_all failed");
        send.finish().expect("finish failed");
        expected_streams.insert(sid, payload);
    }

    wait_until(Duration::from_secs(5), "all streams received on fd_slow", || {
        let rx = server.streams();
        rx.len() == expected_streams.len() && rx.iter().all(|(_, _, fin)| *fin)
    })
    .await;

    let rx_streams = server.streams();
    assert_eq!(rx_streams.len(), expected_streams.len());
    for (sid, data, fin) in rx_streams {
        assert!(fin, "{}: stream {} missing FIN", label, sid);
        let exp = expected_streams
            .get(&sid)
            .unwrap_or_else(|| panic!("unexpected stream id {}", sid));
        assert_eq!(
            data, *exp,
            "{}: stream {} payload mismatch (got {}B, expected {}B)",
            label,
            sid,
            data.len(),
            exp.len()
        );
    }

    // Client -> Server RFC 9221 datagrams.
    assert!(
        conn.max_datagram_size().unwrap_or(0) >= 1000,
        "{}: peer did not advertise datagram support",
        label
    );
    let c2s_dgrams = vec![
        make_payload(0xA0, 1),
        make_payload(0xA1, 32),
        make_payload(0xA2, 256),
        make_payload(0xA3, 1000),
    ];
    for dg in &c2s_dgrams {
        conn.send_datagram(Bytes::from(dg.clone()))
            .expect("client send_datagram failed");
    }
    wait_until(Duration::from_secs(5), "c2s datagrams received", || {
        server.dgrams().len() == c2s_dgrams.len()
    })
    .await;
    assert_eq!(server.dgrams(), c2s_dgrams, "{}: c2s datagram mismatch", label);

    // Server -> Client RFC 9221 datagrams.
    let s2c_dgrams = vec![
        make_payload(0xB0, 1),
        make_payload(0xB1, 48),
        make_payload(0xB2, 300),
        make_payload(0xB3, 900),
    ];
    for dg in &s2c_dgrams {
        server.send_dgram(dg);
    }
    for exp in &s2c_dgrams {
        let got = tokio::time::timeout(Duration::from_secs(5), conn.read_datagram())
            .await
            .expect("read_datagram timed out")
            .expect("read_datagram failed");
        assert_eq!(got.as_ref(), exp.as_slice(), "{}: s2c datagram mismatch", label);
    }

    // Graceful close from quinn client.
    conn.close(0u32.into(), b"done");
    wait_until(Duration::from_secs(5), "server enters draining/dead", || {
        let st = server.stats();
        st.conn_state == FD_SLOW_CONN_STATE_DRAINING
            || st.conn_state == FD_SLOW_CONN_STATE_CLOSING
            || st.conn_state == FD_SLOW_CONN_STATE_DEAD
    })
    .await;

    let st = server.stats();
    assert_eq!(st.close_err_code, 0, "{}: expected clean close err_code 0", label);
    assert_eq!(st.key_update_err_cnt, 0);
    assert_eq!(st.aead_limit_err_cnt, 0);
    client_ep.wait_idle().await;

    println!(
        "PASS: {} (pkts rx={} tx={}, streams={}, dgrams_rx={}, retry={})",
        label,
        st.pkt_rx_cnt,
        st.pkt_tx_cnt,
        stream_specs.len(),
        st.dgram_rx_cnt,
        st.conn_retry_cnt
    );
}

/* Scenario 1c: Key Update (both directions) on quinn client -> fd_slow server */
async fn test_quinn_client_to_fd_slow_server_key_update() {
    let label = "quinn-client -> fd_slow-server (Key Update both dirs)";
    let server = SlowEp::new(true, false, 1200);
    let server_port = server.port();
    let server_pk = server.stats().self_pubkey;

    let client_ep = quinn_client_endpoint(server_pk);
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), server_port);
    let conn = tokio::time::timeout(
        Duration::from_secs(5),
        client_ep.connect(addr, "localhost").unwrap(),
    )
    .await
    .expect("handshake timed out")
    .expect("handshake failed");

    // Exchange one datagram each way so handshake is confirmed on both sides.
    let init_dg = make_payload(0x50, 64);
    conn.send_datagram(Bytes::from(init_dg.clone())).unwrap();
    wait_until(Duration::from_secs(5), "hs_confirmed + init dg", || {
        let st = server.stats();
        st.hs_confirmed == 1 && st.dgram_rx_cnt == 1
    })
    .await;

    // Phase 1: quinn client initiates Key Update (phase 0 -> 1).
    conn.force_key_update();
    let ku1_stream = make_payload(0x61, 1500);
    {
        let mut send = conn.open_uni().await.unwrap();
        send.write_all(&ku1_stream).await.unwrap();
        send.finish().unwrap();
    }
    let ku1_dg = make_payload(0x62, 128);
    conn.send_datagram(Bytes::from(ku1_dg.clone())).unwrap();

    wait_until(Duration::from_secs(5), "server processes peer key update", || {
        let st = server.stats();
        let streams = server.streams();
        st.key_update_rx_cnt >= 1
            && st.dgram_rx_cnt >= 2
            && streams.len() == 1
            && streams[0].2
    })
    .await;
    assert_eq!(server.streams()[0].1, ku1_stream);
    assert_eq!(server.dgrams()[1], ku1_dg);

    // Per RFC 9001 §6.2, complete Phase 1 by having fd_slow send an ack-eliciting
    // packet in the rotated key phase and receive quinn's ACK for it.
    let ku1_ack_dg = make_payload(0x66, 64);
    server.send_dgram(&ku1_ack_dg);
    let got_ku1_ack = tokio::time::timeout(Duration::from_secs(5), conn.read_datagram())
        .await
        .expect("read_datagram in Phase 1 timed out")
        .expect("read_datagram in Phase 1 failed");
    assert_eq!(got_ku1_ack.as_ref(), ku1_ack_dg.as_slice());
    wait_until(Duration::from_secs(5), "server Phase 1 packet ACKed", || {
        server.stats().inflight_cnt == 0
    })
    .await;

    // Phase 2: fd_slow server initiates Key Update (phase 1 -> 0) and sends datagram + uni stream.
    server.key_update();
    let ku2_dg = make_payload(0x63, 200);
    let ku2_stream = make_payload(0x64, 2400);
    server.send_dgram(&ku2_dg);
    server.send_stream(&ku2_stream);

    let got_dg = tokio::time::timeout(Duration::from_secs(5), conn.read_datagram())
        .await
        .expect("read_datagram after server KU timed out")
        .expect("read_datagram after server KU failed");
    assert_eq!(got_dg.as_ref(), ku2_dg.as_slice());

    let mut recv_uni = tokio::time::timeout(Duration::from_secs(5), conn.accept_uni())
        .await
        .expect("accept_uni after server KU timed out")
        .expect("accept_uni after server KU failed");
    let got_stream = recv_uni.read_to_end(16384).await.unwrap();
    assert_eq!(got_stream, ku2_stream);

    // Send one more datagram from quinn after server KU to verify bidirectional traffic.
    let ku3_dg = make_payload(0x65, 96);
    conn.send_datagram(Bytes::from(ku3_dg.clone())).unwrap();
    wait_until(Duration::from_secs(5), "post-KU3 datagram received", || {
        server.dgrams().len() == 3
    })
    .await;
    assert_eq!(server.dgrams()[2], ku3_dg);

    let st = server.stats();
    assert!(st.key_update_rx_cnt >= 1, "expected key_update_rx_cnt >= 1");
    assert!(st.key_update_tx_cnt >= 1, "expected key_update_tx_cnt >= 1");
    assert_eq!(st.key_update_err_cnt, 0);
    assert_eq!(st.aead_limit_err_cnt, 0);

    conn.close(0u32.into(), b"ku-done");
    client_ep.wait_idle().await;
    println!(
        "PASS: {} (ku_rx={}, ku_tx={}, pkts rx={} tx={})",
        label, st.key_update_rx_cnt, st.key_update_tx_cnt, st.pkt_rx_cnt, st.pkt_tx_cnt
    );
}

/* Scenario 2a & 2b: fd_slow client -> quinn server (Retry OFF / Retry ON) */
async fn test_fd_slow_client_to_quinn_server(retry_enabled: bool) {
    let label = if retry_enabled {
        "fd_slow-client -> quinn-server (Retry ON)"
    } else {
        "fd_slow-client -> quinn-server (Retry OFF)"
    };
    let (server_ep, server_pk, server_port) = quinn_server_endpoint();

    let server_task = tokio::spawn(async move {
        let mut retried = false;
        let conn = loop {
            let incoming = tokio::time::timeout(Duration::from_secs(5), server_ep.accept())
                .await
                .expect("server accept timed out")
                .expect("server endpoint closed");
            if retry_enabled && !incoming.remote_address_validated() {
                incoming.retry().expect("quinn incoming.retry() failed");
                retried = true;
                continue;
            }
            if retry_enabled {
                assert!(
                    incoming.remote_address_validated(),
                    "expected validated Incoming after Retry"
                );
            }
            break incoming.await.expect("server handshake failed");
        };
        if retry_enabled {
            assert!(retried, "expected server to issue Retry");
        }
        (server_ep, conn)
    });

    let client = SlowEp::new(false, false, 1200);
    client.connect(server_port, Some(&server_pk));

    let (server_ep, server_conn) = server_task.await.unwrap();
    wait_until(Duration::from_secs(5), "client ACTIVE", || {
        let st = client.stats();
        st.hs_complete_cnt == 1 && st.conn_state == FD_SLOW_CONN_STATE_ACTIVE
    })
    .await;

    let st_hs = client.stats();
    assert_eq!(st_hs.has_peer_pubkey, 1);
    assert_eq!(st_hs.peer_pubkey, server_pk);
    if retry_enabled {
        assert_eq!(st_hs.conn_retry_cnt, 1, "{}: expected client to handle 1 Retry", label);
    } else {
        assert_eq!(st_hs.conn_retry_cnt, 0);
    }

    // Send 5 unidirectional streams from fd_slow client -> quinn server (incl. 0B FIN-only and 6144B multi-packet).
    let stream_specs: Vec<(u8, usize)> = vec![
        (0x70, 0),
        (0x71, 24),
        (0x72, 500),
        (0x73, 1300),
        (0x74, 6144),
    ];
    let mut expected: HashMap<u64, Vec<u8>> = HashMap::new();
    for &(tag, len) in &stream_specs {
        let payload = make_payload(tag, len);
        let sid = client.send_stream(&payload);
        expected.insert(sid, payload);
    }

    let mut rx_map: HashMap<u64, Vec<u8>> = HashMap::new();
    for _ in 0..stream_specs.len() {
        let mut recv = tokio::time::timeout(Duration::from_secs(5), server_conn.accept_uni())
            .await
            .expect("accept_uni timed out")
            .expect("accept_uni failed");
        let sid = recv.id().index() * 4 + 2;
        let data = recv.read_to_end(16384).await.expect("read_to_end failed");
        rx_map.insert(sid, data);
    }
    assert_eq!(rx_map, expected, "{}: uni stream payload mismatch", label);

    // Client -> Server RFC 9221 datagrams.
    let c2s_dgrams = vec![
        make_payload(0xC0, 1),
        make_payload(0xC1, 32),
        make_payload(0xC2, 256),
        make_payload(0xC3, 1000),
    ];
    for dg in &c2s_dgrams {
        client.send_dgram(dg);
    }
    for exp in &c2s_dgrams {
        let got = tokio::time::timeout(Duration::from_secs(5), server_conn.read_datagram())
            .await
            .expect("server read_datagram timed out")
            .expect("server read_datagram failed");
        assert_eq!(got.as_ref(), exp.as_slice(), "{}: c2s datagram mismatch", label);
    }

    // Server -> Client RFC 9221 datagrams.
    assert!(
        server_conn.max_datagram_size().unwrap_or(0) >= 1000,
        "{}: fd_slow client did not advertise datagram support",
        label
    );
    let s2c_dgrams = vec![
        make_payload(0xD0, 1),
        make_payload(0xD1, 48),
        make_payload(0xD2, 300),
        make_payload(0xD3, 900),
    ];
    for dg in &s2c_dgrams {
        server_conn
            .send_datagram(Bytes::from(dg.clone()))
            .expect("server send_datagram failed");
    }
    wait_until(Duration::from_secs(5), "s2c datagrams received on fd_slow", || {
        client.dgrams().len() == s2c_dgrams.len()
    })
    .await;
    assert_eq!(client.dgrams(), s2c_dgrams, "{}: s2c datagram mismatch", label);

    // Wait for client inflight packets to be ACKed before graceful close.
    wait_until(Duration::from_secs(5), "client inflight drained", || {
        client.stats().inflight_cnt == 0
    })
    .await;

    // Graceful close from fd_slow client.
    client.close(0, false);
    let close_err = tokio::time::timeout(Duration::from_secs(5), server_conn.closed())
        .await
        .expect("server_conn.closed() timed out");
    match close_err {
        quinn::ConnectionError::ConnectionClosed(ref frame)
            if frame.error_code == quinn::TransportErrorCode::NO_ERROR => {}
        other => panic!("{}: expected clean NO_ERROR close, got {:?}", label, other),
    }

    let st = client.stats();
    assert_eq!(st.key_update_err_cnt, 0);
    assert_eq!(st.aead_limit_err_cnt, 0);
    server_ep.close(0u32.into(), b"done");
    server_ep.wait_idle().await;

    println!(
        "PASS: {} (pkts rx={} tx={}, streams={}, dgrams_rx={}, retry={})",
        label,
        st.pkt_rx_cnt,
        st.pkt_tx_cnt,
        stream_specs.len(),
        st.dgram_rx_cnt,
        st.conn_retry_cnt
    );
}

/* Scenario 2c: Key Update (both directions) on fd_slow client -> quinn server */
async fn test_fd_slow_client_to_quinn_server_key_update() {
    let label = "fd_slow-client -> quinn-server (Key Update both dirs)";
    let (server_ep, server_pk, server_port) = quinn_server_endpoint();

    let server_task = tokio::spawn(async move {
        let incoming = tokio::time::timeout(Duration::from_secs(5), server_ep.accept())
            .await
            .expect("server accept timed out")
            .expect("server endpoint closed");
        let conn = incoming.await.expect("server handshake failed");
        (server_ep, conn)
    });

    let client = SlowEp::new(false, false, 1200);
    client.connect(server_port, Some(&server_pk));

    let (server_ep, server_conn) = server_task.await.unwrap();
    wait_until(Duration::from_secs(5), "client hs_confirmed", || {
        let st = client.stats();
        st.conn_state == FD_SLOW_CONN_STATE_ACTIVE && st.hs_confirmed == 1
    })
    .await;

    // Phase 1: quinn server initiates Key Update (phase 0 -> 1), sends datagram + server uni stream.
    server_conn.force_key_update();
    let ku1_dg = make_payload(0x83, 192);
    server_conn
        .send_datagram(Bytes::from(ku1_dg.clone()))
        .unwrap();
    let ku1_stream = make_payload(0x84, 2200);
    {
        let mut send = server_conn.open_uni().await.unwrap();
        send.write_all(&ku1_stream).await.unwrap();
        send.finish().unwrap();
    }

    wait_until(Duration::from_secs(5), "client processes server KU", || {
        let st = client.stats();
        let streams = client.streams();
        st.key_update_rx_cnt >= 1
            && st.dgram_rx_cnt >= 1
            && streams.len() == 1
            && streams[0].2
    })
    .await;
    assert_eq!(client.dgrams()[0], ku1_dg);
    assert_eq!(client.streams()[0].1, ku1_stream);

    // Per RFC 9001 §6.2, complete Phase 1 by having fd_slow send an ack-eliciting
    // packet in the rotated key phase and receive quinn's ACK for it.
    let ku1_ack_dg = make_payload(0x86, 64);
    client.send_dgram(&ku1_ack_dg);
    let got_ku1_ack = tokio::time::timeout(Duration::from_secs(5), server_conn.read_datagram())
        .await
        .expect("server read_datagram in Phase 1 timed out")
        .expect("server read_datagram in Phase 1 failed");
    assert_eq!(got_ku1_ack.as_ref(), ku1_ack_dg.as_slice());
    wait_until(Duration::from_secs(5), "client Phase 1 packet ACKed", || {
        client.stats().inflight_cnt == 0
    })
    .await;

    // Phase 2: fd_slow client initiates Key Update (phase 1 -> 0), sends stream + datagram.
    client.key_update();
    let ku2_stream = make_payload(0x81, 2048);
    let ku2_dg = make_payload(0x82, 160);
    client.send_stream(&ku2_stream);
    client.send_dgram(&ku2_dg);

    let mut recv_uni = tokio::time::timeout(Duration::from_secs(5), server_conn.accept_uni())
        .await
        .expect("server accept_uni after client KU timed out")
        .expect("server accept_uni failed");
    let got_stream = recv_uni.read_to_end(16384).await.unwrap();
    assert_eq!(got_stream, ku2_stream);

    let got_dg = tokio::time::timeout(Duration::from_secs(5), server_conn.read_datagram())
        .await
        .expect("server read_datagram after client KU timed out")
        .expect("server read_datagram failed");
    assert_eq!(got_dg.as_ref(), ku2_dg.as_slice());

    // Send one more datagram from quinn server after KU2 to verify bidirectional traffic.
    let ku3_dg = make_payload(0x85, 80);
    server_conn
        .send_datagram(Bytes::from(ku3_dg.clone()))
        .unwrap();
    wait_until(Duration::from_secs(5), "post-KU2 datagram received on client", || {
        client.dgrams().len() == 2
    })
    .await;
    assert_eq!(client.dgrams()[1], ku3_dg);

    let st = client.stats();
    assert!(st.key_update_tx_cnt >= 1, "expected key_update_tx_cnt >= 1");
    assert!(st.key_update_rx_cnt >= 1, "expected key_update_rx_cnt >= 1");
    assert_eq!(st.key_update_err_cnt, 0);
    assert_eq!(st.aead_limit_err_cnt, 0);

    client.close(0, false);
    let _ = tokio::time::timeout(Duration::from_secs(5), server_conn.closed()).await;
    server_ep.close(0u32.into(), b"done");
    server_ep.wait_idle().await;

    println!(
        "PASS: {} (ku_tx={}, ku_rx={}, pkts rx={} tx={})",
        label, st.key_update_tx_cnt, st.key_update_rx_cnt, st.pkt_rx_cnt, st.pkt_tx_cnt
    );
}

fn main() {
    unsafe { fd_slow_shim_boot() };

    let filter = std::env::args().nth(1);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap();

    rt.block_on(async {
        match filter.as_deref() {
            None | Some("all") => {
                test_quinn_client_to_fd_slow_server(false).await;
                test_quinn_client_to_fd_slow_server(true).await;
                test_quinn_client_to_fd_slow_server_key_update().await;
                test_fd_slow_client_to_quinn_server(false).await;
                test_fd_slow_client_to_quinn_server(true).await;
                test_fd_slow_client_to_quinn_server_key_update().await;
                println!("ALL 6 LIVE QUINN <-> FD_SLOW INTEROP SCENARIOS PASSED");
            }
            Some("q2f-std") => test_quinn_client_to_fd_slow_server(false).await,
            Some("q2f-retry") => test_quinn_client_to_fd_slow_server(true).await,
            Some("q2f-ku") => test_quinn_client_to_fd_slow_server_key_update().await,
            Some("f2q-std") => test_fd_slow_client_to_quinn_server(false).await,
            Some("f2q-retry") => test_fd_slow_client_to_quinn_server(true).await,
            Some("f2q-ku") => test_fd_slow_client_to_quinn_server_key_update().await,
            Some(other) => {
                eprintln!(
                    "Unknown scenario '{}'. Expected one of: all, q2f-std, q2f-retry, q2f-ku, f2q-std, f2q-retry, f2q-ku",
                    other
                );
                std::process::exit(2);
            }
        }
    });
}
