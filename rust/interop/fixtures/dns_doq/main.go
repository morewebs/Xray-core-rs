// Independent DNS-over-QUIC fixture server built from the pinned Go module.
//
// It speaks only RFC 9250: ALPN "doq", one bidirectional stream per query, a
// two-byte length prefix before the DNS message. The original compared Go
// runtime is never modified.
package main

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/apernet/quic-go"
)

var printLock sync.Mutex

func event(value any) {
	printLock.Lock()
	defer printLock.Unlock()
	json.NewEncoder(os.Stdout).Encode(value)
}

// answer echoes the request question section and appends one A record.
func answer(query []byte) []byte {
	end := 12
	for end < len(query) && query[end] != 0 {
		end += int(query[end]) + 1
	}
	end += 5 // root terminator, QTYPE, QCLASS
	b := append([]byte{}, query[:end]...)
	binary.BigEndian.PutUint16(b[2:4], 0x8180) // response, RD, RA
	binary.BigEndian.PutUint16(b[4:6], 1)      // QDCOUNT
	binary.BigEndian.PutUint16(b[6:8], 1)      // ANCOUNT
	binary.BigEndian.PutUint16(b[8:10], 0)     // NSCOUNT
	binary.BigEndian.PutUint16(b[10:12], 0)    // ARCOUNT
	return append(b, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 24)
}

func main() {
	if len(os.Args) < 4 {
		panic("usage: dns-doq-fixture <cert.pem> <key.pem> <good|stall>")
	}
	certificate, err := tls.LoadX509KeyPair(os.Args[1], os.Args[2])
	if err != nil {
		panic(err)
	}
	mode := os.Args[3]
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{certificate},
		NextProtos:   []string{"doq"},
	}
	listener, err := quic.ListenAddr("127.0.0.1:0", tlsConfig, &quic.Config{
		HandshakeIdleTimeout: 8 * time.Second,
	})
	if err != nil {
		panic(err)
	}
	defer listener.Close()
	var connections atomic.Int64
	var streams atomic.Int64
	event(map[string]any{"port": listener.Addr().(*net.UDPAddr).Port})
	for {
		conn, err := listener.Accept(context.Background())
		if err != nil {
			return
		}
		number := connections.Add(1)
		event(map[string]any{"event": "connection", "connection": number})
		go serve(conn, number, mode, &streams)
	}
}

func serve(conn *quic.Conn, connection int64, mode string, streams *atomic.Int64) {
	defer conn.CloseWithError(0, "")
	for {
		stream, err := conn.AcceptStream(context.Background())
		if err != nil {
			return
		}
		go func() {
			defer stream.Close()
			var prefix [2]byte
			if _, err := io.ReadFull(stream, prefix[:]); err != nil {
				return
			}
			message := make([]byte, int(binary.BigEndian.Uint16(prefix[:])))
			if _, err := io.ReadFull(stream, message); err != nil {
				return
			}
			number := streams.Add(1)
			event(map[string]any{
				"event":      "request",
				"connection": connection,
				"stream":     int64(stream.StreamID()),
				"index":      number,
				"query":      hex.EncodeToString(message),
			})
			if mode == "stall" {
				// Never answer: observe whether the client gives up on the stream
				// (its own budget must cancel the exchange rather than hang).
				select {
				case <-stream.Context().Done():
					event(map[string]any{"event": "stream-cancelled", "connection": connection,
						"stream": int64(stream.StreamID())})
				case <-time.After(30 * time.Second):
					event(map[string]any{"event": "stream-timeout", "connection": connection,
						"stream": int64(stream.StreamID())})
				}
				return
			}
			reply := answer(message)
			_ = binary.Write(stream, binary.BigEndian, uint16(len(reply)))
			if _, err := stream.Write(reply); err != nil {
				event(map[string]any{"event": "reply-failed", "connection": connection, "error": err.Error()})
				return
			}
			event(map[string]any{"event": "reply", "connection": connection, "stream": int64(stream.StreamID()), "length": len(reply)})
		}()
	}
}
