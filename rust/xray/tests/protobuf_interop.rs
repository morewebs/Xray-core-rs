//! Fresh bidirectional config conversion against the pinned Go reference.
//! Run with XRAY_GO_BINARY and --ignored; absence is an error, never a skip.

use std::{
    fs,
    path::PathBuf,
    process::{Command, Output, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "xray-pb-interop-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn execute(mut command: Command) -> Output {
    command
        .env_remove("XRAY_LOCATION_CONFDIR")
        .env_remove("xray.location.confdir");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000);
    }
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let output = child.wait_with_output().unwrap();
            panic!(
                "configuration command timed out: {} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "configuration command failed: {} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn exchange(config: &str, rust_encodes: bool) {
    let go = std::env::var_os("XRAY_GO_BINARY")
        .expect("XRAY_GO_BINARY is required for an actual protobuf interoperability test");
    assert!(PathBuf::from(&go).is_file());
    let rust = std::ffi::OsStr::new(env!("CARGO_BIN_EXE_xray"));
    let fixture = Fixture::new();
    let source = fixture.0.join("config.json");
    let output = fixture.0.join("config.pb");
    fs::write(&source, config).unwrap();
    let (encoder, decoder) = if rust_encodes {
        (rust, go.as_os_str())
    } else {
        (go.as_os_str(), rust)
    };
    let mut encode = Command::new(encoder);
    encode
        .args(["convert", "pb", "-o"])
        .arg(&output)
        .arg(&source);
    execute(encode);
    assert!(fs::metadata(&output).unwrap().len() > 0);
    let mut validate = Command::new(decoder);
    validate
        .args(["run", "-test", "-format", "protobuf", "-c"])
        .arg(&output);
    let output = execute(validate);
    assert!(String::from_utf8_lossy(&output.stdout).contains("Configuration OK."));
}

const ROUTING: &str = r#"{
    "log":{"access":"none","error":"none"},
    "api":{"tag":"api","listen":"127.0.0.1:10085","services":["HandlerService","RoutingService","ReflectionService"]},
    "dns":{"servers":[{"address":"1.1.1.1","queryStrategy":"UseIPv4","disableCache":false}],"hosts":{"a.example.test":"192.0.2.1"}},
    "inbounds":[{"tag":"socks","listen":"127.0.0.1","port":"10800-10802","protocol":"socks","settings":{},
        "sniffing":{"enabled":true,"destOverride":["http","tls"],"domainsExcluded":["full:excluded.example"],"ipsExcluded":["10.0.0.0/8"]}}],
    "outbounds":[{"tag":"proxy","protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":10808}]},"mux":{"enabled":true,"concurrency":4,"xudpConcurrency":2,"xudpProxyUDP443":"allow"}}],
    "routing":{"domainStrategy":"IPIfNonMatch","balancers":[{"tag":"pool","selector":["proxy"],"strategy":{"type":"roundrobin"}}],"rules":[{"balancerTag":"pool","protocol":["http","tls"],"attrs":{"method":"^GET$","host":"example"}}]}
}"#;

const APPS: &str = r#"{
    "log":{"access":"none","error":"none"},
    "dns":{"servers":["fakedns","1.1.1.1"]},
    "fakeDns":[{"ipPool":"198.18.0.0/15","poolSize":32768}],
    "burstObservatory":{"subjectSelector":["proxy"],"pingConfig":{"destination":"http://probe.example/","interval":"30s","sampling":3,"timeout":"4s","httpMethod":"GET"}},
    "outbounds":[{"tag":"proxy","protocol":"freedom"}],
    "routing":{"balancers":[{"tag":"pool","selector":["proxy"],"strategy":{"type":"leastload","settings":{"expected":2,"baselines":["10ms","50ms"],"maxRTT":"1s","tolerance":0.25}}}],"rules":[{"balancerTag":"pool","network":"tcp,udp"}]}
}"#;

#[test]
#[ignore = "requires the pinned XRAY_GO_BINARY; exercised by rust/interop/run.py"]
fn rust_protobuf_dns_routing_loads_in_go() {
    exchange(ROUTING, true);
}
#[test]
#[ignore = "requires the pinned XRAY_GO_BINARY; exercised by rust/interop/run.py"]
fn go_protobuf_dns_routing_loads_in_rust() {
    exchange(ROUTING, false);
}
#[test]
#[ignore = "requires the pinned XRAY_GO_BINARY; exercised by rust/interop/run.py"]
fn rust_protobuf_burst_fakedns_loads_in_go() {
    exchange(APPS, true);
}
#[test]
#[ignore = "requires the pinned XRAY_GO_BINARY; exercised by rust/interop/run.py"]
fn go_protobuf_burst_fakedns_loads_in_rust() {
    exchange(APPS, false);
}

// The pinned Go JSON builder removed legacy reverse, while its protobuf
// runtime still accepts it. Exercise this direction separately rather than
// claiming a bidirectional JSON conversion that the reference cannot build.
#[test]
#[ignore = "requires the pinned XRAY_GO_BINARY; exercised by rust/interop/run.py"]
fn rust_protobuf_legacy_reverse_loads_in_go() {
    let mut config: serde_json::Value = serde_json::from_str(APPS).unwrap();
    config["reverse"] = serde_json::json!({
        "portals": [{"tag":"portal","domain":"reverse.example"}]
    });
    exchange(&config.to_string(), true);
}

const DNS_LOOPBACK: &str = r#"{
    "log":{"access":"none","error":"none"},
    "dns":{"enableParallelQuery":true,"useSystemHosts":true,"servers":[
        {"address":"1.1.1.1","queryStrategy":"UseIPv4","domains":["full:example.test"]},
        {"address":"8.8.8.8","queryStrategy":"UseIPv4","domains":["full:example.test"]}]},
    "inbounds":[{"listen":"127.0.0.1","port":10800,"tag":"entry","protocol":"socks"}],
    "outbounds":[{"protocol":"dns","settings":{"rewriteNetwork":"tcp","rewriteAddress":"127.0.0.1","rewritePort":5353,
        "rules":[{"action":"return","qType":"15-16,255","domain":["domain:blocked.test"],"rCode":5},
                 {"action":"hijack","qType":"1,28"},{"action":"direct"}]}},
        {"tag":"reenter","protocol":"loopback","settings":{"inboundTag":"entry",
            "sniffing":{"enabled":true,"destOverride":["http","fakedns+others"],"routeOnly":true,"domainsExcluded":["full:excluded.test"]}}}]
}"#;

const DNS_LEGACY: &str = r#"{
    "log":{"access":"none","error":"none"},"dns":{"servers":["1.1.1.1"]},
    "outbounds":[{"protocol":"dns","settings":{"network":"udp","address":"127.0.0.1","port":5353,
        "nonIPQuery":"skip","blockTypes":[0,15,16]}}]
}"#;

const WIREGUARD: &str = r#"{
    "log":{"access":"none","error":"none"},
    "inbounds":[{"listen":"127.0.0.1","port":51820,"protocol":"wireguard","settings":{
        "noKernelTun":true,"secretKey":"1111111111111111111111111111111111111111111111111111111111111111",
        "address":["10.8.0.1"],"mtu":1400,"peers":[{"publicKey":"2222222222222222222222222222222222222222222222222222222222222222",
            "allowedIPs":["10.8.0.2/32"],"email":"peer@example.test","level":2}]}}],
    "outbounds":[{"protocol":"wireguard","settings":{
        "noKernelTun":true,"secretKey":"3333333333333333333333333333333333333333333333333333333333333333",
        "address":["10.9.0.2","fd00:9::2"],"reserved":[1,2,3],"remoteDNS":["1.1.1.1"],
        "peers":[{"publicKey":"4444444444444444444444444444444444444444444444444444444444444444",
            "preSharedKey":"5555555555555555555555555555555555555555555555555555555555555555",
            "endpoint":"127.0.0.1:51821","keepAlive":25}]}}]
}"#;

const MASQUE: &str = r#"{
    "log":{"access":"none","error":"none"},
    "outbounds":[{"protocol":"masque","settings":{"address":"proxy.example.test","port":443,"remoteDNS":["1.1.1.1","2001:db8::53"]},
        "streamSettings":{"network":"masque","security":"tls","tlsSettings":{"serverName":"proxy.example.test","alpn":["h2"]},
            "masqueSettings":{"host":"proxy.example.test","path":"/.well-known/masque/ip/{target}/{ipproto}/","headers":{"X-Fixture":"protobuf"}}}}]
}"#;

const TCP_HEADERS_SOCKET: &str = r#"{
    "log":{"access":"none","error":"none"},
    "inbounds":[{"listen":"127.0.0.1","port":10800,"protocol":"socks","settings":{},
        "streamSettings":{"network":"tcp","tcpSettings":{"acceptProxyProtocol":true,"header":{"type":"http",
            "request":{"version":"1.1","method":"POST","path":["/wire","/secondary"],"headers":{"Host":["wire.example.test"],"X-Choice":["one","two"]}},
            "response":{"version":"1.1","status":"201","reason":"Created","headers":{"Content-Type":["application/octet-stream"],"X-Response":["fixture"]}}}},
            "sockopt":{"tcpFastOpen":false,"tcpKeepAliveIdle":17,"tcpKeepAliveInterval":13}}}],
    "outbounds":[{"protocol":"socks","settings":{"servers":[{"address":"127.0.0.1","port":10808}]},
        "streamSettings":{"network":"tcp","tcpSettings":{"header":{"type":"none"}},
            "sockopt":{"tcpKeepAliveIdle":23,"tcpKeepAliveInterval":11,"happyEyeballs":{"interleave":1,"maxConcurrentTry":4}}}}]
}"#;

const SHADOWSOCKS_USERS: &str = r#"{
    "log":{"access":"none","error":"none"},
    "inbounds":[{"listen":"127.0.0.1","port":10800,"protocol":"shadowsocks","settings":{
        "method":"2022-not-a-cipher","network":"tcp,udp","clients":[
            {"method":"aes-128-gcm","password":"aes-first","email":"first@example.test","level":1},
            {"method":"aes-256-gcm","password":"aes-second","email":"second@example.test","level":2},
            {"method":"chacha20-ietf-poly1305","password":"chacha-third","email":"third@example.test"},
            {"method":"xchacha20-poly1305","password":"xchacha-fourth","email":"fourth@example.test"}]}}],
    "outbounds":[{"protocol":"shadowsocks","settings":{"address":"127.0.0.1","port":10808,
        "method":"xchacha20-poly1305","password":"xchacha-fourth"}}]
}"#;

const SHADOWSOCKS_EMPTY: &str = r#"{
    "log":{"access":"none","error":"none"},
    "inbounds":[{"listen":"127.0.0.1","port":10800,"protocol":"shadowsocks","settings":{"clients":[]}}],
    "outbounds":[{"protocol":"freedom"}]
}"#;

const SHADOWSOCKS_NETWORK_LISTS: &str = r#"{
 "log":{"access":"none","error":"none"},
 "inbounds":[
 {"protocol":"shadowsocks","port":10800,"settings":{"clients":[],"network":null}},
 {"protocol":"shadowsocks","port":10801,"settings":{"clients":[],"network":[]}},
 {"protocol":"shadowsocks","port":10802,"settings":{"clients":[],"network":["UDP","tcp","udp"]}},
 {"protocol":"shadowsocks","port":10803,"settings":{"method":"2022-blake3-aes-128-gcm","password":"AAAAAAAAAAAAAAAAAAAAAA==","network":[]}},
 {"protocol":"shadowsocks","port":10804,"settings":{"method":"2022-blake3-chacha20-poly1305","password":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","network":"UDP"}}],
 "outbounds":[{"protocol":"freedom"}]
}"#;

fn geodata_no_cron_fixture() -> (Fixture, String) {
    let fixture = Fixture::new();
    fs::write(
        fixture.0.join("asset.dat"),
        b"no-cron app never loads or downloads the asset",
    )
    .unwrap();
    let config=serde_json::json!({"env":{"XRAY_LOCATION_ASSET":fixture.0},"log":{"access":"none","error":"none"},
        "geodata":{"outbound":"missing-unused-outbound","assets":[{"url":"https://asset.example.test/data","file":"asset.dat"}]},
        "outbounds":[{"protocol":"freedom"}]}).to_string();
    (fixture, config)
}

#[test]
#[ignore = "requires pinnedGo; strictdriver selects protobuf suite"]
fn rust_protobuf_geodata_no_cron_loads_in_go() {
    let (_fixture, config) = geodata_no_cron_fixture();
    exchange(&config, true);
}
#[test]
#[ignore = "requires pinnedGo; strictdriver selects protobuf suite"]
fn go_protobuf_geodata_no_cron_loads_in_rust() {
    let (_fixture, config) = geodata_no_cron_fixture();
    exchange(&config, false);
}

fn hysteria_config() -> String {
    let key = rcgen::KeyPair::generate().unwrap();
    let params = rcgen::CertificateParams::new(vec!["hysteria.example.test".into()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    serde_json::json!({
        "log":{"access":"none","error":"none"},
        "inbounds":[{"listen":"127.0.0.1","port":10443,"protocol":"hysteria","settings":{"version":2,
            "clients":[{"auth":"account-secret","email":"hy@example.test","level":2}]},
            "streamSettings":{"network":"hysteria","security":"tls","tlsSettings":{"alpn":["h3"],"certificates":[{
                "certificate":cert.pem().lines().collect::<Vec<_>>(),"key":key.serialize_pem().lines().collect::<Vec<_>>()}]},
                "hysteriaSettings":{"version":2,"auth":"transport-secret","udpIdleTimeout":17,
                    "masquerade":{"type":"string","content":"fixture","statusCode":200,"headers":{"Content-Type":"text/plain"}}},
                "finalmask":{"quicParams":{"congestion":"reno","maxIdleTimeout":20,"keepAlivePeriod":5,
                    "initStreamReceiveWindow":65536,"maxStreamReceiveWindow":65536,
                    "initConnectionReceiveWindow":131072,"maxConnectionReceiveWindow":131072,"maxIncomingStreams":16}}}}],
        "outbounds":[{"protocol":"hysteria","settings":{"version":2,"address":"hysteria.example.test","port":443},
            "streamSettings":{"network":"hysteria","security":"tls","tlsSettings":{"serverName":"hysteria.example.test","alpn":["h3"]},
                "hysteriaSettings":{"version":2,"auth":"account-secret","udpIdleTimeout":19},
                "finalmask":{"quicParams":{"congestion":"reno","disableChromeParrot":true}}}}]
    }).to_string()
}

macro_rules! paired_cases {
    ($rust:ident, $go:ident, $config:expr) => {
        #[test]
        #[ignore = "requires the pinned XRAY_GO_BINARY; exercised by rust/interop/run.py"]
        fn $rust() {
            exchange($config, true);
        }
        #[test]
        #[ignore = "requires the pinned XRAY_GO_BINARY; exercised by rust/interop/run.py"]
        fn $go() {
            exchange($config, false);
        }
    };
}
paired_cases!(
    rust_protobuf_shadowsocks_network_lists_loads_in_go,
    go_protobuf_shadowsocks_network_lists_loads_in_rust,
    SHADOWSOCKS_NETWORK_LISTS
);
paired_cases!(
    rust_protobuf_dns_policy_loopback_loads_in_go,
    go_protobuf_dns_policy_loopback_loads_in_rust,
    DNS_LOOPBACK
);
paired_cases!(
    rust_protobuf_legacy_dns_policy_loads_in_go,
    go_protobuf_legacy_dns_policy_loads_in_rust,
    DNS_LEGACY
);
paired_cases!(
    rust_protobuf_wireguard_roles_loads_in_go,
    go_protobuf_wireguard_roles_loads_in_rust,
    WIREGUARD
);
paired_cases!(
    rust_protobuf_masque_loads_in_go,
    go_protobuf_masque_loads_in_rust,
    MASQUE
);
paired_cases!(
    rust_protobuf_hysteria_loads_in_go,
    go_protobuf_hysteria_loads_in_rust,
    &hysteria_config()
);
paired_cases!(
    rust_protobuf_tcp_headers_socket_loads_in_go,
    go_protobuf_tcp_headers_socket_loads_in_rust,
    TCP_HEADERS_SOCKET
);
paired_cases!(
    rust_protobuf_legacy_ss_users_loads_in_go,
    go_protobuf_legacy_ss_users_loads_in_rust,
    SHADOWSOCKS_USERS
);
paired_cases!(
    rust_protobuf_legacy_ss_empty_loads_in_go,
    go_protobuf_legacy_ss_empty_loads_in_rust,
    SHADOWSOCKS_EMPTY
);

const FALLBACKS: &str = r#"{"log":{"access":"none","error":"none"},"inbounds":[
{"listen":"127.0.0.1","port":10083,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":"3f28f03e-2e0d-4dc9-a42e-1ea2f6d2d4ee"}],"fallbacks":[{"dest":8080},{"name":"example.test","alpn":"http/1.1","path":"/api","dest":"127.0.0.1:8081","xver":2}]}},
{"listen":"127.0.0.1","port":10084,"protocol":"trojan","settings":{"clients":[{"password":"fixture-only"}],"fallbacks":[{"dest":"8082"},{"path":"/one","dest":"127.0.0.1:8083","xver":1}]}}
],"outbounds":[{"protocol":"freedom"}]}"#;
paired_cases!(
    rust_protobuf_fallbacks_loads_in_go,
    go_protobuf_fallbacks_loads_in_rust,
    FALLBACKS
);

const FALLBACK_SERVE: &str = r#"{"inbounds":[{"listen":"127.0.0.1","port":10085,"protocol":"vless","settings":{"decryption":"none","clients":[],"fallbacks":[{"dest":"serve-ws-none"}]}},{"listen":"127.0.0.1","port":10086,"protocol":"trojan","settings":{"clients":[],"fallbacks":[{"dest":"serve-ws-none"}]}}],"outbounds":[{"protocol":"freedom"}]}"#;
paired_cases!(
    rust_protobuf_fallback_serve_loads_in_go,
    go_protobuf_fallback_serve_loads_in_rust,
    FALLBACK_SERVE
);

const FALLBACK_SERVICE_PORTS: &str = r#"{"inbounds":[{"listen":"127.0.0.1","port":10087,"protocol":"vless","settings":{"decryption":"none","clients":[],"fallbacks":[{"dest":"127.0.0.1:http"},{"path":"/signed","dest":"127.0.0.1:+80"},{"path":"/empty","dest":":http"}]}},{"listen":"127.0.0.1","port":10088,"protocol":"trojan","settings":{"clients":[],"fallbacks":[{"dest":"127.0.0.1:HTTP","type":"tcp4"},{"path":"/numeric","dest":"127.0.0.1:00080"}]}}],"outbounds":[{"protocol":"freedom"}]}"#;
paired_cases!(
    rust_protobuf_fallback_service_ports_loads_in_go,
    go_protobuf_fallback_service_ports_loads_in_rust,
    FALLBACK_SERVICE_PORTS
);

const ROUTING_WEBHOOK: &str = r#"{"outbounds":[{"tag":"blocked","protocol":"blackhole"}],"routing":{"rules":[{"ruleTag":"event","network":"tcp","outboundTag":"blocked","webhook":{"url":"http://127.0.0.1:10091/fixture","deduplication":7,"headers":{"Content-Type":"application/fixture","X-Fixture":"owned"}}},{"network":"udp","outboundTag":"blocked","webhook":{"url":""}}]}}"#;
paired_cases!(
    rust_protobuf_routing_webhook_loads_in_go,
    go_protobuf_routing_webhook_loads_in_rust,
    ROUTING_WEBHOOK
);

// A `fakedns` nameserver with no root `fakeDns` object: Go's `Build` runs
// `PostProcessConfigureFile`, whose only stage synthesises the default pools,
// so the marshaled config carries a `FakeDnsPoolMulti` app. The encoder must
// write it too, or both runtimes reject the result with an unresolved
// FakeDNSEngine dependency.
const FAKEDNS_DEFAULT_POOL: &str = r#"{
    "log":{"access":"none","error":"none"},
    "dns":{"servers":["fakedns","1.1.1.1"]},
    "inbounds":[{"listen":"127.0.0.1","port":10800,"tag":"entry","protocol":"socks","settings":{}}],
    "outbounds":[{"tag":"direct","protocol":"freedom"}]
}"#;
paired_cases!(
    rust_protobuf_fakedns_default_pool_loads_in_go,
    go_protobuf_fakedns_default_pool_loads_in_rust,
    FAKEDNS_DEFAULT_POOL
);
