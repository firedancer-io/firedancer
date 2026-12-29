package main

// Build dir is compiler-keyed; from this directory (cgo needs absolute paths):
//   R=$(cd ../../.. && pwd)
//   O=$R/$(make --silent --no-print-directory -C ../../.. CC=clang objdir)
//   F=$(grep -oE '(-DFD_HAS_[A-Z0-9_]+=[^ ]+|-march=[^ ]+)' "$O/.flags" | tr '\n' ' ')
//   CC=clang CGO_CFLAGS="$F -isystem $O/include" CGO_LDFLAGS="-L$O/lib" go build

// #cgo CFLAGS: -std=gnu17

// #cgo LDFLAGS: -lfd_waltz
// #cgo LDFLAGS: -lfd_tls
// #cgo LDFLAGS: -lfd_ballet
// #cgo LDFLAGS: -lfd_util_extra
// #cgo LDFLAGS: -lfd_util
// #cgo LDFLAGS: -lpthread
// #cgo LDFLAGS: -lm
// #cgo LDFLAGS: -ldl
// #include <stdlib.h>
// #include <firedancer/util/fd_util.h>
// #include "../fd_slow_udp.h"
// extern void fd_slow_udp_go_tx_trampoline(void *, uint, ushort, uint, ushort, uchar const *, ulong);
import "C"
import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/qlog"
)

var enableQlog bool

type qlogWriter struct{}

func (qlogWriter) Write(p []byte) (n int, err error) {
	str := strings.Trim(string(p), "\x00\r\n\t \x1e")
	if str != "" {
		log.Print("  qlog: ", str)
	}
	return len(p), nil
}

func (qlogWriter) Close() error {
	return nil
}

var globFdToGo chan []byte

//export fdSlowTxCallback
func fdSlowTxCallback(
	_ctx unsafe.Pointer,
	_srcIP4 C.uint,
	_srcPort C.ushort,
	_dstIP4 C.uint,
	_dstPort C.ushort,
	data *C.uchar,
	dataSz C.ulong,
) {
	pkt := C.GoBytes(unsafe.Pointer(data), C.int(dataSz))
	select {
	case globFdToGo <- pkt:
	default:
	}
}

func clientTest(pcapPath string) {
	log.Print("Testing fd_slow client => quic-go server")

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	addrFd := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8000}
	addrGo := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8001}

	var cfg C.fd_slow_udp_cfg_t
	cfg.role = C.FD_SLOW_UDP_ROLE_CLIENT
	cfg.bind_ip4 = 0x0100007f
	cfg.bind_port = C.ushort(addrFd.Port)
	cfg.conn_cnt = 4
	cfg.handshake_cnt = 4
	cfg.inflight_page_cnt = 64
	cfg.tx_fn = (C.fd_slow_udp_tx_fn)(C.fd_slow_udp_go_tx_trampoline)
	var pcapCStr *C.char
	if pcapPath != "" {
		pcapCStr = C.CString(pcapPath + ".client")
		defer C.free(unsafe.Pointer(pcapCStr))
		cfg.pcap_path = pcapCStr
	}

	ep := C.fd_slow_udp_create(&cfg, C.fd_log_wallclock())
	if ep == nil {
		log.Fatal("fd_slow_udp_create failed")
	}
	defer C.fd_slow_udp_destroy(ep)

	netFdToGo := make(chan []byte, 128)
	netGoToFd := make(chan []byte, 128)
	defer close(netFdToGo)

	_, udpConnGo := makeLoopbackPacketConnPair(addrFd, addrGo, netFdToGo, netGoToFd)
	udpConnGo.log = true

	var wg sync.WaitGroup
	wg.Add(2)
	defer wg.Wait()

	var streamRcvd uint32

	go func() {
		defer wg.Done()
		defer close(netGoToFd)
		defer udpConnGo.Close()
		cert := genSolanaCert()
		tlsConf := &tls.Config{
			NextProtos:         []string{"solana-tpu"},
			InsecureSkipVerify: true,
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				return &cert, nil
			},
		}
		quicConfig := &quic.Config{}
		if enableQlog {
			quicConfig.Tracer = qlog.DefaultConnectionTracer
		}
		udpConnGo.SetDeadline(time.Now().Add(3 * time.Second))

		listener, err := quic.Listen(udpConnGo, tlsConf, quicConfig)
		if err != nil {
			log.Fatal("QUIC listener failed: ", err)
		}

		conn, err := listener.Accept(ctx)
		if err != nil {
			log.Fatal("QUIC accept failed: ", err)
		}
		log.Print("quic-go server: connected")
		for {
			var appErr *quic.ApplicationError
			stream, err := conn.AcceptUniStream(ctx)
			if errors.As(err, &appErr) {
				break
			} else if err != nil {
				log.Fatal("QUIC accept stream failed: ", err)
			}
			atomic.AddUint32(&streamRcvd, 1)
			buf, err := io.ReadAll(stream)
			if err != nil {
				log.Fatal("QUIC read stream failed: ", err)
			}
			log.Print("quic-go server: received stream: ", string(buf))
		}
		log.Print("quic-go server: done")
	}()

	globFdToGo = netFdToGo
	go func() {
		defer wg.Done()

		service := func(cond func() bool) bool {
			for !cond() {
				ts := C.fd_log_wallclock()
				select {
				case pkt, ok := <-netGoToFd:
					if !ok {
						return false
					}
					var pin runtime.Pinner
					pin.Pin(&pkt[0])
					C.fd_slow_udp_rx_pkt(
						ep, 0x0100007f, C.ushort(addrGo.Port),
						0x0100007f, C.ushort(addrFd.Port),
						(*C.uchar)(unsafe.SliceData(pkt)), C.ulong(len(pkt)), ts,
					)
					pin.Unpin()
				case <-ctx.Done():
					return false
				default:
					time.Sleep(100 * time.Microsecond)
				}

				C.fd_slow_udp_service(ep, C.fd_log_wallclock())
			}
			return true
		}

		connIdx := C.fd_slow_udp_connect(ep, 0x0100007f, C.ushort(addrGo.Port), C.fd_log_wallclock())
		if connIdx == C.FD_SLOW_UDP_IDX_NULL {
			log.Fatal("fd_slow_udp_connect failed")
		}
		if !service(func() bool {
			return C.fd_slow_udp_conn_state(ep, connIdx) != C.FD_SLOW_UDP_CONN_HANDSHAKING
		}) {
			log.Fatal("Timed out waiting for connection")
		}
		if C.fd_slow_udp_conn_state(ep, connIdx) != C.FD_SLOW_UDP_CONN_ACTIVE {
			log.Fatal("fd_slow_udp_connect failed")
		}
		log.Print("fd_slow client: connected")

		data := []byte("hello")
		var pin runtime.Pinner
		pin.Pin(&data[0])
		rc := C.fd_slow_udp_send_uni_stream(ep, connIdx, (*C.uchar)(unsafe.SliceData(data)), C.ulong(len(data)), 1, C.fd_log_wallclock())
		pin.Unpin()
		if rc != 0 {
			log.Fatal("fd_slow_udp_send_uni_stream failed: ", rc)
		}
		service(func() bool {
			return atomic.LoadUint32(&streamRcvd) == 1
		})
		C.fd_slow_udp_close_conn(ep, connIdx, 0, 1, C.fd_log_wallclock())
		service(func() bool {
			return C.fd_slow_udp_conn_state(ep, connIdx) == C.FD_SLOW_UDP_CONN_INVALID
		})
	}()
}

func serverTest(pcapPath string) {
	log.Print("Testing quic-go client => fd_slow server")

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	addrFd := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8000}
	addrGo := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8001}

	var cfg C.fd_slow_udp_cfg_t
	cfg.role = C.FD_SLOW_UDP_ROLE_SERVER
	cfg.retry = 1
	cfg.idle_timeout_ns = 1e9
	cfg.bind_ip4 = 0x0100007f
	cfg.bind_port = C.ushort(addrFd.Port)
	cfg.conn_cnt = 4
	cfg.handshake_cnt = 4
	cfg.inflight_page_cnt = 64
	cfg.tx_fn = (C.fd_slow_udp_tx_fn)(C.fd_slow_udp_go_tx_trampoline)
	var pcapCStr *C.char
	if pcapPath != "" {
		pcapCStr = C.CString(pcapPath)
		defer C.free(unsafe.Pointer(pcapCStr))
		cfg.pcap_path = pcapCStr
	}

	ep := C.fd_slow_udp_create(&cfg, C.fd_log_wallclock())
	if ep == nil {
		log.Fatal("fd_slow_udp_create failed")
	}
	defer C.fd_slow_udp_destroy(ep)

	netFdToGo := make(chan []byte, 128)
	netGoToFd := make(chan []byte, 128)

	_, udpConnGo := makeLoopbackPacketConnPair(addrFd, addrGo, netFdToGo, netGoToFd)
	udpConnGo.log = true

	var wg sync.WaitGroup
	wg.Add(2)

	globFdToGo = netFdToGo
	go func() {
		defer wg.Done()
		defer close(netFdToGo)
		for {
			ts := C.fd_log_wallclock()
			select {
			case pkt, ok := <-netGoToFd:
				if !ok {
					return
				}
				var pin runtime.Pinner
				pin.Pin(&pkt[0])
				C.fd_slow_udp_rx_pkt(
					ep, 0x0100007f, C.ushort(addrGo.Port),
					0x0100007f, C.ushort(addrFd.Port),
					(*C.uchar)(unsafe.SliceData(pkt)), C.ulong(len(pkt)), ts,
				)
				pin.Unpin()
			case <-ctx.Done():
				return
			default:
				time.Sleep(100 * time.Microsecond)
			}

			C.fd_slow_udp_service(ep, C.fd_log_wallclock())
		}
	}()

	go func() {
		defer wg.Done()
		defer close(netGoToFd)
		defer udpConnGo.Close()
		tlsConf := &tls.Config{
			NextProtos:         []string{"solana-tpu"},
			InsecureSkipVerify: true,
		}
		quicConfig := &quic.Config{}
		if enableQlog {
			quicConfig.Tracer = qlog.DefaultConnectionTracer
		}
		udpConnGo.SetDeadline(time.Now().Add(3 * time.Second))
		quicConn, err := quic.Dial(ctx, udpConnGo, addrFd, tlsConf, quicConfig)
		if err != nil {
			log.Fatal("QUIC dial failed: ", err)
		}
		log.Print("quic-go client: connected")
		stream, err := quicConn.OpenUniStream()
		if err != nil {
			panic(err)
		}
		if n, err := stream.Write([]byte("hello")); err != nil || n != 5 {
			panic(err)
		}
		if err := stream.Close(); err != nil {
			panic(err)
		}
		time.Sleep(100 * time.Millisecond)
		quicConn.CloseWithError(0, "bye")
		time.Sleep(100 * time.Millisecond)
		log.Print("quic-go client: done")
	}()

	wg.Wait()
	var m C.fd_slow_udp_metrics_t
	C.fd_slow_udp_metrics(ep, &m)
	log.Printf("fd_slow server metrics: rx_pkts=%d tx_pkts=%d conn=%d retry=%d stream_bytes=%d",
		m.pkt_rx_cnt, m.pkt_tx_cnt, m.conn_created_cnt, m.conn_retry_cnt, m.stream_rx_bytes)
	if m.conn_created_cnt != 1 || m.conn_retry_cnt < 1 || m.conn_err_retry_fail_cnt != 0 || m.stream_rx_bytes != 5 {
		log.Fatalf("unexpected server metrics: %+v", m)
	}
}

func main() {
	flag.BoolVar(&enableQlog, "qlog", false, "enable qlog")
	pcapPath := flag.String("pcap", "", "write pcap file")
	flag.Parse()

	var argc C.int = 1
	argv0 := C.CString("go_compat")
	defer C.free(unsafe.Pointer(argv0))
	var argvArr = []*C.char{argv0, nil}
	var argv **C.char = (**C.char)(unsafe.Pointer(&argvArr[0]))
	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(&argc)
	pinner.Pin(&argvArr[0])
	pinner.Pin(&argv)
	C.fd_boot(&argc, &argv)
	C.fd_log_level_logfile_set(0)
	C.fd_log_level_stderr_set(0)

	clientTest(*pcapPath)
	serverTest(*pcapPath)
	C.fd_halt()
}
