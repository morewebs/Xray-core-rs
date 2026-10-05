// Independent fixture server: original pinned Go resolver/runtime is unchanged.
package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"sync/atomic"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

var printLock sync.Mutex
func event(value any) { printLock.Lock(); defer printLock.Unlock(); json.NewEncoder(os.Stdout).Encode(value) }
func answer(q []byte) []byte {
	end := 12
	for end < len(q) && q[end] != 0 { end += int(q[end])+1 }
	end += 5
	if end > len(q) { panic("invalid DNS fixture query") }
	b := append([]byte{}, q[:end]...)
	binary.BigEndian.PutUint16(b[2:4], 0x8180); binary.BigEndian.PutUint16(b[6:8], 1)
	binary.BigEndian.PutUint16(b[8:10], 0); binary.BigEndian.PutUint16(b[10:12], 0)
	return append(b, []byte{0xc0,0x0c,0,1,0,1,0,0,0,60,0,4,192,0,2,24}...)
}

func main() {
	mode := os.Args[1]
	first, err := net.Listen("tcp", "127.0.0.1:0"); if err != nil { panic(err) }
	second, err := net.Listen("tcp", "127.0.0.1:0"); if err != nil { panic(err) }
	event(map[string]any{"first_port": first.Addr().(*net.TCPAddr).Port, "second_port": second.Addr().(*net.TCPAddr).Port})
	var queryLock sync.Mutex; var original []byte
	serve := func(origin string, listener net.Listener) {
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q, err := io.ReadAll(r.Body); if err != nil { return }
			event(map[string]any{"origin":origin,"authority":r.Host,"method":r.Method,"query":fmt.Sprintf("%x",q),"padding":r.Header.Get("X-Padding"),"content_type":r.Header.Get("Content-Type"),"referer":r.Header.Get("Referer"),"source":r.RemoteAddr})
			if origin == "first" {
				queryLock.Lock(); original=append([]byte{},q...);queryLock.Unlock()
				location := "https://redirected.parity.test:"+strconv.Itoa(second.Addr().(*net.TCPAddr).Port)+"/answer"
				status := 307; if mode == "redirect302" { status=302 }
				w.Header().Set("Location",location)
				if mode == "redirect_large" { w.Header().Set("Content-Length","1000000");w.WriteHeader(status);w.(http.Flusher).Flush(); <-r.Context().Done();return }
				w.WriteHeader(status);return
			}
			if len(q)==0 { queryLock.Lock();q=append([]byte{},original...);queryLock.Unlock() }
			w.Header().Set("Content-Type","application/dns-message");w.Write(answer(q))
		})
		if err := (&http.Server{Handler:h2c.NewHandler(handler,&http2.Server{})}).Serve(listener);err!=nil {panic(err)}
	}
	if mode == "refused" || mode == "goaway" {
		var requests atomic.Uint32
		for {
			conn,err:=first.Accept();if err!=nil {panic(err)}
			go func() {
				defer conn.Close();preface:=make([]byte,len(http2.ClientPreface));if _,err:=io.ReadFull(conn,preface);err!=nil{return}
				if string(preface)!=http2.ClientPreface {return}
				framer:=http2.NewFramer(conn,conn);framer.WriteSettings()
				streams:=map[uint32][]byte{}
				for {
					frame,err:=framer.ReadFrame();if err!=nil{return}
					switch f:=frame.(type) {
					case *http2.SettingsFrame: if !f.IsAck() {framer.WriteSettingsAck()}
					case *http2.HeadersFrame: streams[f.StreamID]=nil
					case *http2.DataFrame:
						streams[f.StreamID]=append(streams[f.StreamID],f.Data()...)
						if !f.StreamEnded(){continue}
						q:=streams[f.StreamID];number:=requests.Add(1)
						event(map[string]any{"origin":"retry","request":number,"query":fmt.Sprintf("%x",q),"source":conn.RemoteAddr().String()})
						if number==1 {if mode=="refused" {framer.WriteRSTStream(f.StreamID,http2.ErrCodeRefusedStream);continue};framer.WriteGoAway(0,http2.ErrCodeNo,nil);return}
						payload:=answer(q)
						// HPACK static index8=:status200; dynamic-free literal content-type.
						block:=[]byte{0x88,0x0f,0x10,0x17};block=append(block,[]byte("application/dns-message")...)
						framer.WriteHeaders(http2.HeadersFrameParam{StreamID:f.StreamID,BlockFragment:block,EndHeaders:true})
						framer.WriteData(f.StreamID,true,payload)
					}
				}
			}()
		}
	}
	go serve("second",second)
	serve("first",first)
}
