// Fixture-only configuration maker. The compared peer executable is unchanged.
package main

import (
 "os"
 "fmt"
 "github.com/xtls/xray-core/infra/conf/serial"
 "google.golang.org/protobuf/proto"
)

func main() {
 if len(os.Args) != 4 { panic("usage: sender-presence INPUT.json OUTPUT.pb absent|present") }
 input, err := os.Open(os.Args[1]); if err != nil { panic(err) }; defer input.Close()
 config, err := serial.LoadJSONConfig(input); if err != nil { panic(err) }
 if len(config.Outbound) < 1 { panic("expected primary Freedom outbound") }
 switch os.Args[3] {
 case "absent": config.Outbound[0].SenderSettings = nil
 case "present": if config.Outbound[0].SenderSettings == nil { panic("JSON Build must supply SenderSettings") }
 default: panic("unknown presence")
 }
 wire, err := proto.Marshal(config); if err != nil { panic(err) }
 if err := os.WriteFile(os.Args[2],wire,0600); err != nil { panic(err) }
 fmt.Printf("sender=%s bytes=%d\n",os.Args[3],len(wire))
}
