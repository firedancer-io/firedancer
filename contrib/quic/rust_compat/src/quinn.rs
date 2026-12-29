use crate::bindings::{
    fd_halt, fd_log_wallclock, fd_slow_udp_cfg_t, fd_slow_udp_create, fd_slow_udp_destroy,
    fd_slow_udp_local_port, fd_slow_udp_metrics, fd_slow_udp_metrics_t, fd_slow_udp_service,
    fd_slow_udp_t, FD_SLOW_UDP_ROLE_SERVER,
};
use quinn::crypto::rustls::QuicClientConfig;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::ffi::{c_char, CString};
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

#[derive(Debug)]
struct IgnoreServerCert;

impl ServerCertVerifier for IgnoreServerCert {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

pub(crate) unsafe fn quinn_to_fdslow(crypto_provider: CryptoProvider) {
    let pcap = std::env::var("PCAP").unwrap_or_default();
    let pcap_cstr = if pcap.is_empty() {
        None
    } else {
        Some(CString::new(pcap).unwrap())
    };

    let mut cfg: fd_slow_udp_cfg_t = MaybeUninit::zeroed().assume_init();
    cfg.role = FD_SLOW_UDP_ROLE_SERVER as i32;
    cfg.retry = 1;
    cfg.alpn = b"solana-tpu\0".as_ptr() as *const c_char;
    cfg.pcap_path = pcap_cstr.as_ref().map_or(std::ptr::null(), |s| s.as_ptr());

    let ep = fd_slow_udp_create(&cfg, fd_log_wallclock());
    assert!(!ep.is_null(), "fd_slow_udp_create failed");
    let listen_port = fd_slow_udp_local_port(ep);
    assert!(listen_port != 0);

    let ep2 = ep as usize;
    let stop_ptr = Box::leak(Box::new(AtomicU32::new(0))) as *mut AtomicU32 as usize;
    let fd_slow_thread = std::thread::spawn(move || {
        let stop = stop_ptr as *mut AtomicU32;
        let ep3 = ep2 as *mut fd_slow_udp_t;
        while (*stop).load(Ordering::Relaxed) == 0 {
            fd_slow_udp_service(ep3, fd_log_wallclock());
        }
        let mut metrics: fd_slow_udp_metrics_t = MaybeUninit::zeroed().assume_init();
        fd_slow_udp_metrics(ep3, &mut metrics);
        eprintln!("Sent {} packets", metrics.pkt_tx_cnt);
        eprintln!("Received {} packets", metrics.pkt_rx_cnt);
        assert!(metrics.pkt_rx_cnt > 0 && metrics.pkt_rx_cnt < 64);
        assert!(metrics.pkt_tx_cnt > 0 && metrics.pkt_tx_cnt < 64);
        assert!(metrics.pkt_tx_bytes < metrics.pkt_rx_bytes);
        assert!(metrics.conn_active_cnt <= 1);
        assert!(metrics.conn_created_cnt == 1);
        assert!(metrics.conn_closed_cnt <= 1);
        assert!(metrics.conn_retry_cnt >= 1);
        assert!(metrics.conn_err_retry_fail_cnt == 0);
        assert!(metrics.hs_created_cnt == 1);
        assert!(metrics.hs_err_alloc_fail_cnt == 0);
        eprintln!("Shutting down fd_slow");
    });

    // Set up quinn components
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap();
    rt.block_on(async {
        let mut client_crypto =
            rustls::ClientConfig::builder_with_provider(Arc::new(crypto_provider))
                .with_protocol_versions(rustls::ALL_VERSIONS)
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(IgnoreServerCert))
                .with_no_client_auth();

        client_crypto.alpn_protocols = vec![b"solana-tpu".to_vec()];

        let client_config =
            quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(client_crypto).unwrap()));
        let mut endpoint =
            quinn::Endpoint::client(SocketAddr::from_str("127.0.0.1:0").unwrap()).unwrap();
        endpoint.set_default_client_config(client_config);

        let sa = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), listen_port);
        let conn = endpoint.connect(sa, "node").unwrap().await.unwrap();
        drop(conn);
    });

    let stop = stop_ptr as *mut AtomicU32;
    (*stop).store(1, Ordering::Relaxed);
    fd_slow_thread.join().unwrap();
    fd_slow_udp_destroy(ep);
    fd_halt();
}
