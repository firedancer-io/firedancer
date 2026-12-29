#![allow(non_camel_case_types)]

use agave_votor_messages::{
    consensus_message::ConsensusMessage, vote::Vote, wire::VersionedWireConsensusMessage,
};
use rand::RngExt;
use solana_bls_signatures::{Signature as BLSSignature, BLS_SIGNATURE_AFFINE_SIZE};
use solana_keypair::Keypair;
use solana_pubkey::Pubkey;
use solana_streamer::nonblocking::simple_qos::SimpleQosConfig;
use solana_streamer::nonblocking::swqos::SwQosConfig;
use solana_streamer::streamer::StakedNodes;
use std::collections::HashMap;
use std::ffi::{c_char, c_void, CString};
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

mod blaster;
mod tpu_client;

use crate::tpu_client::TpuClient;

#[allow(non_upper_case_globals)]
#[allow(non_camel_case_types)]
#[allow(non_snake_case)]
#[allow(unused)]
#[allow(clippy::all)]
mod bindings {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

use crate::bindings::{
    fd_boot, fd_halt, fd_log_wallclock, fd_slow_udp_cfg_t, fd_slow_udp_conn_state,
    fd_slow_udp_connect, fd_slow_udp_create, fd_slow_udp_destroy, fd_slow_udp_identity_pubkey,
    fd_slow_udp_local_port, fd_slow_udp_metrics, fd_slow_udp_metrics_t,
    fd_slow_udp_send_uni_stream, fd_slow_udp_service, fd_slow_udp_t, FD_SLOW_UDP_CONN_ACTIVE,
    FD_SLOW_UDP_CONN_DEAD, FD_SLOW_UDP_CONN_INVALID, FD_SLOW_UDP_IDX_NULL, FD_SLOW_UDP_ROLE_CLIENT,
    FD_SLOW_UDP_ROLE_SERVER,
};

struct StreamRxState {
    buf: Vec<u8>,
    fin: bool,
}

unsafe extern "C" fn fd_stream_rx_collect(
    ctx: *mut c_void,
    _conn_idx: u32,
    _stream_id: u64,
    offset: u64,
    data: *const u8,
    data_sz: u64,
    fin: i32,
) {
    if ctx.is_null() {
        return;
    }
    let state = &*(ctx as *const Mutex<StreamRxState>);
    let mut state = state.lock().unwrap();
    let offset = offset as usize;
    let data_sz = data_sz as usize;
    let end = offset + data_sz;
    if state.buf.len() < end {
        state.buf.resize(end, 0);
    }
    if data_sz > 0 {
        state.buf[offset..end].copy_from_slice(std::slice::from_raw_parts(data, data_sz));
    }
    if fin != 0 {
        state.fin = true;
    }
}

fn alpenglow_test_message() -> ConsensusMessage {
    ConsensusMessage::new_vote(
        Vote::new_skip_vote(5),
        BLSSignature([0; BLS_SIGNATURE_AFFINE_SIZE]),
        1,
    )
}

fn alpenglow_test_wire_message() -> VersionedWireConsensusMessage {
    VersionedWireConsensusMessage::new(alpenglow_test_message(), 1)
}

fn alpenglow_test_wire() -> Vec<u8> {
    wincode::serialize(&alpenglow_test_wire_message())
        .expect("failed to serialize Alpenglow message")
}

fn fd_ip4(ip: Ipv4Addr) -> u32 {
    u32::from_ne_bytes(ip.octets())
}

fn local_ipv4_for(dst: SocketAddrV4) -> Ipv4Addr {
    let probe = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    probe.connect(dst).unwrap();
    match probe.local_addr().unwrap() {
        SocketAddr::V4(addr) => *addr.ip(),
        SocketAddr::V6(_) => panic!("IPv6 local address selected for IPv4 destination"),
    }
}

unsafe fn agave_to_fdslow() {
    let rx_state = Box::leak(Box::new(Mutex::new(StreamRxState {
        buf: Vec::new(),
        fin: false,
    })));

    let mut cfg: fd_slow_udp_cfg_t = MaybeUninit::zeroed().assume_init();
    cfg.role = FD_SLOW_UDP_ROLE_SERVER as i32;
    cfg.retry = 1;
    cfg.idle_timeout_ns = 10_000_000_000;
    cfg.alpn = b"solana-tpu\0".as_ptr() as *const c_char;
    cfg.stream_rx_fn = Some(fd_stream_rx_collect);
    cfg.stream_rx_ctx = rx_state as *const Mutex<StreamRxState> as *mut c_void;

    let ep = fd_slow_udp_create(&cfg, fd_log_wallclock());
    assert!(!ep.is_null(), "fd_slow_udp_create failed");
    let listen_port = fd_slow_udp_local_port(ep);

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
        println!("fd_slow server received {} packets", metrics.pkt_rx_cnt);
        println!("fd_slow server transmitted {} packets", metrics.pkt_tx_cnt);
        assert!(metrics.pkt_rx_cnt > 0 && metrics.pkt_rx_cnt < 64);
        assert!(metrics.pkt_tx_cnt <= metrics.pkt_rx_cnt);
        assert!(metrics.pkt_tx_bytes < metrics.pkt_rx_bytes);
        assert!(metrics.conn_active_cnt <= 1);
        assert!(metrics.conn_created_cnt == 1);
        assert!(metrics.conn_closed_cnt <= 1);
        assert!(metrics.conn_retry_cnt == 1);
        assert!(metrics.conn_err_retry_fail_cnt == 0);
        assert!(metrics.hs_created_cnt == 1);
        assert!(metrics.hs_err_alloc_fail_cnt == 0);
        eprintln!("Shutting down fd_slow");
    });

    let client = TpuClient::new(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        listen_port,
    ));
    client.send_batch(vec![b"Hello"]);

    let start = Instant::now();
    loop {
        if rx_state.lock().unwrap().fin {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "timed out waiting for tpu-client-next stream"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(rx_state.lock().unwrap().buf, b"Hello");
    client.shutdown();

    let stop = stop_ptr as *mut AtomicU32;
    (*stop).store(1, Ordering::Relaxed);
    fd_slow_thread.join().unwrap();
    fd_slow_udp_destroy(ep);
    fd_halt();
}

unsafe fn agave_alpenglow_to_fdslow() {
    let rx_state = Box::leak(Box::new(Mutex::new(StreamRxState {
        buf: Vec::new(),
        fin: false,
    })));

    let mut cfg: fd_slow_udp_cfg_t = MaybeUninit::zeroed().assume_init();
    cfg.role = FD_SLOW_UDP_ROLE_SERVER as i32;
    cfg.retry = 1;
    cfg.idle_timeout_ns = 10_000_000_000;
    cfg.alpn = b"solana-tpu\0".as_ptr() as *const c_char;
    cfg.stream_rx_fn = Some(fd_stream_rx_collect);
    cfg.stream_rx_ctx = rx_state as *const Mutex<StreamRxState> as *mut c_void;

    let ep = fd_slow_udp_create(&cfg, fd_log_wallclock());
    assert!(!ep.is_null(), "fd_slow_udp_create failed");
    let listen_port = fd_slow_udp_local_port(ep);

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
        println!("fd_slow server received {} packets", metrics.pkt_rx_cnt);
        println!(
            "fd_slow server received {} stream bytes",
            metrics.stream_rx_bytes
        );
        assert!(metrics.stream_rx_bytes > 0);
    });

    let expected = alpenglow_test_wire_message();
    let wire = alpenglow_test_wire();
    let client = TpuClient::new(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        listen_port,
    ));
    client.send_batch(vec![wire]);

    let start = Instant::now();
    loop {
        if rx_state.lock().unwrap().fin {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "timed out waiting for fd_slow Alpenglow stream"
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    let received = rx_state.lock().unwrap().buf.clone();
    let actual: VersionedWireConsensusMessage =
        wincode::deserialize_exact(&received).expect("failed to deserialize Alpenglow message");
    assert_eq!(actual, expected);
    println!("fd_slow server received valid Alpenglow message");
    client.shutdown();

    let stop = stop_ptr as *mut AtomicU32;
    (*stop).store(1, Ordering::Relaxed);
    fd_slow_thread.join().unwrap();
    fd_slow_udp_destroy(ep);
    fd_halt();
}

unsafe fn agave_to_fdslow_bench() {
    let pcap = std::env::var("PCAP").unwrap_or_default();
    let pcap_cstr = if pcap.is_empty() {
        None
    } else {
        Some(CString::new(pcap).unwrap())
    };

    let mut cfg: fd_slow_udp_cfg_t = MaybeUninit::zeroed().assume_init();
    cfg.role = FD_SLOW_UDP_ROLE_SERVER as i32;
    cfg.retry = 1;
    cfg.conn_cnt = 4;
    cfg.handshake_cnt = 4;
    cfg.inflight_page_cnt = 512;
    cfg.alpn = b"solana-tpu\0".as_ptr() as *const c_char;
    cfg.pcap_path = pcap_cstr.as_ref().map_or(std::ptr::null(), |s| s.as_ptr());

    let ep = fd_slow_udp_create(&cfg, fd_log_wallclock());
    assert!(!ep.is_null(), "fd_slow_udp_create failed");
    let listen_port = fd_slow_udp_local_port(ep);

    let ep2 = ep as usize;
    std::thread::spawn(move || {
        let ep3 = ep2 as *mut fd_slow_udp_t;
        std::thread::spawn(move || {
            let ep4 = ep2 as *mut fd_slow_udp_t;
            let mut last_rx_pkts = 0u64;
            let mut last_rx_bytes = 0u64;
            let mut last_stream_bytes = 0u64;
            loop {
                let mut metrics: fd_slow_udp_metrics_t = MaybeUninit::zeroed().assume_init();
                fd_slow_udp_metrics(ep4, &mut metrics);
                let net_rx_pkt_d = metrics.pkt_rx_cnt.saturating_sub(last_rx_pkts);
                let net_rx_byte_d = metrics.pkt_rx_bytes.saturating_sub(last_rx_bytes);
                let stream_rx_byte_d = metrics.stream_rx_bytes.saturating_sub(last_stream_bytes);
                let net_rx_gbps = ((8 * net_rx_byte_d) as f64) / 1e9f64;
                let net_rx_mpps = (net_rx_pkt_d as f64) / 1e6f64;
                let stream_rx_gbps = ((8 * stream_rx_byte_d) as f64) / 1e9f64;
                last_rx_pkts = metrics.pkt_rx_cnt;
                last_rx_bytes = metrics.pkt_rx_bytes;
                last_stream_bytes = metrics.stream_rx_bytes;
                std::thread::sleep(Duration::from_secs(1));
                println!(
                    "data={:.3} Gbps  net_rx=({:.3} Gbps {:.3} Mpps)",
                    stream_rx_gbps, net_rx_gbps, net_rx_mpps
                );
            }
        });

        loop {
            fd_slow_udp_service(ep3, fd_log_wallclock());
        }
    });

    const BUF: [u8; 1232] = [0u8; 1232];
    let client = TpuClient::new(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        listen_port,
    ));

    let mut rng = rand::rng();
    loop {
        let cnt: usize = rng.random_range(1..1024);
        let batch = (0..cnt)
            .map(|_| BUF[0..rng.random_range(1..BUF.len())].to_vec())
            .collect();
        client.send_batch(batch);
    }
}

unsafe fn fdslow_to_agave() {
    let udp_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let listen_port = udp_socket.local_addr().unwrap().port();
    let keypair = Keypair::new();
    let (agave_tx, _agave_rx) = crossbeam_channel::bounded(16);
    let cancel = CancellationToken::new();
    let agave_server_handle = solana_streamer::quic::spawn_stake_weighted_qos_server(
        "agave_server",
        "agave_server",
        [udp_socket.into()],
        &keypair,
        agave_tx,
        Arc::new(RwLock::new(StakedNodes::default())),
        solana_streamer::quic::QuicStreamerConfig::default(),
        SwQosConfig::default(),
        cancel.clone(),
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(500));

    let mut cfg: fd_slow_udp_cfg_t = MaybeUninit::zeroed().assume_init();
    cfg.role = FD_SLOW_UDP_ROLE_CLIENT as i32;
    cfg.alpn = b"solana-tpu\0".as_ptr() as *const c_char;
    let ep = fd_slow_udp_create(&cfg, fd_log_wallclock());
    assert!(!ep.is_null(), "fd_slow_udp_create failed");
    let client_port = fd_slow_udp_local_port(ep);

    eprintln!(
        "Connecting from 127.0.0.1:{} to 127.0.0.1:{}",
        client_port, listen_port
    );
    let conn = fd_slow_udp_connect(
        ep,
        fd_ip4(Ipv4Addr::new(127, 0, 0, 1)),
        listen_port,
        fd_log_wallclock(),
    );
    assert_ne!(conn, FD_SLOW_UDP_IDX_NULL);
    let conn_start = Instant::now();
    loop {
        fd_slow_udp_service(ep, fd_log_wallclock());
        let st = fd_slow_udp_conn_state(ep, conn);
        if st == FD_SLOW_UDP_CONN_ACTIVE
            || st == FD_SLOW_UDP_CONN_DEAD
            || st == FD_SLOW_UDP_CONN_INVALID
        {
            assert_eq!(st, FD_SLOW_UDP_CONN_ACTIVE);
            break;
        }
        assert!(conn_start.elapsed() < Duration::from_secs(3));
    }

    fd_slow_udp_destroy(ep);
    fd_halt();
    cancel.cancel();
    agave_server_handle.thread.join().unwrap();
}

unsafe fn fdslow_to_agave_alpenglow() {
    let udp_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let listen_port = udp_socket.local_addr().unwrap().port();
    let keypair = Keypair::new();
    let (agave_tx, agave_rx) = crossbeam_channel::bounded(16);
    let cancel = CancellationToken::new();
    let staked_nodes = Arc::new(RwLock::new(StakedNodes::default()));
    let (agave_server_handle, _banlist) = solana_streamer::quic::spawn_simple_qos_server(
        "agave_alpenglow_server",
        "agave_alpenglow_server",
        [udp_socket.into()],
        &keypair,
        agave_tx,
        staked_nodes.clone(),
        solana_streamer::quic::QuicStreamerConfig::default(),
        SimpleQosConfig::default(),
        cancel.clone(),
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(500));

    let mut cfg: fd_slow_udp_cfg_t = MaybeUninit::zeroed().assume_init();
    cfg.role = FD_SLOW_UDP_ROLE_CLIENT as i32;
    cfg.alpn = b"solana-tpu\0".as_ptr() as *const c_char;
    let ep = fd_slow_udp_create(&cfg, fd_log_wallclock());
    assert!(!ep.is_null(), "fd_slow_udp_create failed");
    let client_port = fd_slow_udp_local_port(ep);

    let mut pubkey_bytes = [0u8; 32];
    fd_slow_udp_identity_pubkey(ep, pubkey_bytes.as_mut_ptr());
    let client_pubkey = Pubkey::from(pubkey_bytes);
    *staked_nodes.write().unwrap() = StakedNodes::new(
        Arc::new(HashMap::from([(client_pubkey, 1_000_000u64)])),
        HashMap::default(),
    );

    eprintln!(
        "Connecting from 127.0.0.1:{} to 127.0.0.1:{}",
        client_port, listen_port
    );
    let conn = fd_slow_udp_connect(
        ep,
        fd_ip4(Ipv4Addr::new(127, 0, 0, 1)),
        listen_port,
        fd_log_wallclock(),
    );
    assert_ne!(conn, FD_SLOW_UDP_IDX_NULL);
    let conn_start = Instant::now();
    loop {
        fd_slow_udp_service(ep, fd_log_wallclock());
        let st = fd_slow_udp_conn_state(ep, conn);
        if st == FD_SLOW_UDP_CONN_ACTIVE
            || st == FD_SLOW_UDP_CONN_DEAD
            || st == FD_SLOW_UDP_CONN_INVALID
        {
            break;
        }
        assert!(conn_start.elapsed() < Duration::from_secs(3));
    }
    assert_eq!(fd_slow_udp_conn_state(ep, conn), FD_SLOW_UDP_CONN_ACTIVE);

    let wire = alpenglow_test_wire();
    let stream_start = Instant::now();
    while fd_slow_udp_send_uni_stream(
        ep,
        conn,
        wire.as_ptr(),
        wire.len() as u64,
        1,
        fd_log_wallclock(),
    ) != 0
    {
        fd_slow_udp_service(ep, fd_log_wallclock());
        assert!(
            stream_start.elapsed() < Duration::from_secs(3),
            "fd_slow_udp_send_uni_stream failed: state={}",
            fd_slow_udp_conn_state(ep, conn)
        );
    }

    let receive_start = Instant::now();
    let received = loop {
        fd_slow_udp_service(ep, fd_log_wallclock());
        if let Ok(packets) = agave_rx.try_recv() {
            if let Some(packet) = packets.iter().next() {
                break packet.data(..).expect("discarded packet").to_vec();
            }
        }
        assert!(
            receive_start.elapsed() < Duration::from_secs(3),
            "timed out waiting for Agave Alpenglow packet"
        );
    };

    let expected = alpenglow_test_wire_message();
    let actual: VersionedWireConsensusMessage =
        wincode::deserialize_exact(&received).expect("failed to deserialize Alpenglow message");
    assert_eq!(actual, expected);
    println!("Agave Alpenglow server received valid fd_slow message");

    fd_slow_udp_destroy(ep);
    fd_halt();
    cancel.cancel();
    agave_server_handle.thread.join().unwrap();
}

unsafe fn fdslow_to_remote_agave_alpenglow(dst: SocketAddrV4, requested_local_port: u16) {
    let local_ip = local_ipv4_for(dst);

    let mut cfg: fd_slow_udp_cfg_t = MaybeUninit::zeroed().assume_init();
    cfg.role = FD_SLOW_UDP_ROLE_CLIENT as i32;
    cfg.bind_ip4 = fd_ip4(local_ip);
    cfg.bind_port = requested_local_port;
    cfg.alpn = b"solana-tpu\0".as_ptr() as *const c_char;
    let ep = fd_slow_udp_create(&cfg, fd_log_wallclock());
    assert!(!ep.is_null(), "fd_slow_udp_create failed");
    let client_port = fd_slow_udp_local_port(ep);

    eprintln!("Connecting from {}:{} to {}", local_ip, client_port, dst);
    let conn = fd_slow_udp_connect(ep, fd_ip4(*dst.ip()), dst.port(), fd_log_wallclock());
    assert_ne!(conn, FD_SLOW_UDP_IDX_NULL);

    let wire = alpenglow_test_wire();
    let mut next_send = Instant::now();
    let mut sent = 0u64;
    let start = Instant::now();
    loop {
        fd_slow_udp_service(ep, fd_log_wallclock());
        let st = fd_slow_udp_conn_state(ep, conn);

        if st == FD_SLOW_UDP_CONN_ACTIVE && Instant::now() >= next_send {
            if fd_slow_udp_send_uni_stream(
                ep,
                conn,
                wire.as_ptr(),
                wire.len() as u64,
                1,
                fd_log_wallclock(),
            ) == 0
            {
                sent += 1;
                eprintln!("Sent Alpenglow message {}", sent);
            } else {
                eprintln!("fd_slow_udp_send_uni_stream failed");
            }
            next_send += Duration::from_millis(200);
        }

        if st == FD_SLOW_UDP_CONN_DEAD || st == FD_SLOW_UDP_CONN_INVALID {
            eprintln!("Connection died after sending {} messages", sent);
            break;
        }
        if start.elapsed() > Duration::from_secs(20) {
            eprintln!("Timed out after 20s: state={} sent={}", st, sent);
            break;
        }
    }

    fd_slow_udp_destroy(ep);
    fd_halt();
}

fn agave_votor_to_remote(dst: SocketAddr) {
    let wire = alpenglow_test_wire();
    let client = TpuClient::new(dst);
    let start = Instant::now();
    let mut next_send = Instant::now();
    let mut sent = 0u64;

    while start.elapsed() < Duration::from_secs(20) {
        if Instant::now() >= next_send {
            client.send_batch(vec![wire.clone()]);
            sent += 1;
            eprintln!("Queued Agave votor message {}", sent);
            next_send += Duration::from_millis(200);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    client.shutdown();
    eprintln!("Finished Agave votor remote send: queued={sent}");
}

static USAGE: &str = r"Usage: ./firedancer-agave-quic-test <command>

Available commands are:

  blast:                     Flood target with MTU-size QUIC streams
  ping-server:               Ping tpu-client-next to fd_slow server
  ping-client:               Ping fd_slow client to solana_streamer server
  spam-server:               Benchmark single tpu-client-next client to fd_slow server
  alpenglow-ping-server:     Ping tpu-client-next Alpenglow client to fd_slow server
  alpenglow-ping-client:     Ping fd_slow client to Agave Alpenglow server
  alpenglow-remote-client:   Ping remote QUIC endpoint with fd_slow Alpenglow payload
  agave-votor-remote-client: Ping remote QUIC endpoint with Agave votor send path";

fn main() {
    env_logger::init();
    let arg = if let Some(arg) = std::env::args().nth(1) {
        arg
    } else {
        eprintln!("{}", USAGE);
        std::process::exit(1);
    };

    std::env::set_var("FD_LOG_PATH", "");
    std::env::set_var("FD_LOG_LEVEL_LOGFILE", "0");
    std::env::set_var("FD_LOG_LEVEL_STDERR", "0");
    let mut argc = 1;
    let mut argv = vec![b"test\0".as_ptr() as *mut c_char, std::ptr::null_mut()];
    let mut argv_ptr = argv.as_mut_ptr();
    unsafe {
        fd_boot(&mut argc, &mut argv_ptr);
    }

    match arg.as_str() {
        "blast" => {
            let arg = if let Some(arg) = std::env::args().nth(2) {
                arg
            } else {
                eprintln!("Usage firedancer-agave-quic-test blast <endpoint:port>");
                std::process::exit(1);
            };
            blaster::blast(arg);
        }
        "ping-server" => unsafe { agave_to_fdslow() },
        "ping-client" => unsafe { fdslow_to_agave() },
        "spam-server" => unsafe { agave_to_fdslow_bench() },
        "alpenglow-ping-server" => unsafe { agave_alpenglow_to_fdslow() },
        "alpenglow-ping-client" => unsafe { fdslow_to_agave_alpenglow() },
        "alpenglow-remote-client" => {
            let endpoint = std::env::args()
                .nth(2)
                .unwrap_or_else(|| "64.130.37.11:8011".to_string());
            let dst: SocketAddrV4 = endpoint
                .parse()
                .unwrap_or_else(|_| panic!("expected IPv4 endpoint, got {}", endpoint));
            let local_port = std::env::args()
                .nth(3)
                .map(|arg| arg.parse().expect("local port must be u16"))
                .unwrap_or(0);
            unsafe { fdslow_to_remote_agave_alpenglow(dst, local_port) }
        }
        "agave-votor-remote-client" => {
            let endpoint = std::env::args()
                .nth(2)
                .unwrap_or_else(|| "64.130.37.11:8011".to_string());
            let dst: SocketAddr = endpoint
                .parse()
                .unwrap_or_else(|_| panic!("expected endpoint, got {}", endpoint));
            agave_votor_to_remote(dst);
        }
        _ => panic!("Unknown arg"),
    }
}
