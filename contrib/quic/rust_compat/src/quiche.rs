use crate::bindings::{
    fd_halt, fd_log_wallclock, fd_slow_udp_cfg_t, fd_slow_udp_create, fd_slow_udp_destroy,
    fd_slow_udp_local_port, fd_slow_udp_metrics, fd_slow_udp_metrics_t, fd_slow_udp_service,
    fd_slow_udp_t, FD_SLOW_UDP_ROLE_SERVER,
};
use quiche::{ConnectionId, QlogLevel};
use std::ffi::{c_char, CString};
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

pub(crate) unsafe fn quiche_to_fdslow() {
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

    // Set up quiche components
    let mut config = quiche::Config::new(1).unwrap();
    config.verify_peer(false);
    config.set_application_protos(&[b"solana-tpu"]).unwrap();
    config.set_max_idle_timeout(5_000);
    config.set_max_recv_udp_payload_size(1232);
    config.set_max_send_udp_payload_size(1232);
    config.set_initial_max_data(10_000_000);
    config.set_initial_max_stream_data_uni(1_000_000);
    config.set_initial_max_streams_uni(100);
    config.set_disable_active_migration(true);

    let socket2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket2
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let local = socket2.local_addr().unwrap();

    let mut conn = quiche::connect(
        Some("node"),
        &ConnectionId::from_ref(&[0x77]),
        local,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), listen_port),
        &mut config,
    )
    .expect("quiche::connect failed");

    conn.set_qlog_with_level(
        Box::new(crate::StdoutWriter::new()),
        "".to_string(),
        "".to_string(),
        QlogLevel::Extra,
    );

    let mut buf = [0u8; 1232];
    while !conn.is_established() {
        loop {
            let (write, send_info) = match conn.send(&mut buf) {
                Ok(v) => v,
                Err(quiche::Error::Done) => break,
                Err(e) => panic!("quiche Error {:?}", e),
            };
            socket2.send_to(&buf[..write], send_info.to).unwrap();
        }

        let (read, from) = socket2.recv_from(&mut buf).unwrap();
        let recv_info = quiche::RecvInfo { from, to: local };

        match conn.recv(&mut buf[..read], recv_info) {
            Ok(_) | Err(quiche::Error::Done) => {}
            Err(e) => panic!("quiche Error {:?}", e),
        };
    }
    conn.close(true, 0, b"bye")
        .expect("quiche::Connection::close failed");
    if let Ok((write, send_info)) = conn.send(&mut buf) {
        let _ = socket2.send_to(&buf[..write], send_info.to);
    }

    let stop = stop_ptr as *mut AtomicU32;
    (*stop).store(1, Ordering::Relaxed);
    fd_slow_thread.join().unwrap();
    fd_slow_udp_destroy(ep);
    fd_halt();
}
