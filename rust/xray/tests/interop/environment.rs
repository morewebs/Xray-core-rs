//! Source environment values affect actual builders without mutating the harness.
use super::*;
use prost::Message;
use xray_proto::xray::common::geodata;

fn command(binary: &Path, arguments: &[&str], files: &[PathBuf]) -> std::process::Output {
    let mut command = Command::new(binary);
    command
        .args(arguments)
        .args(files)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_remove("XRAY_LOCATION_CONFDIR")
        .env_remove("xray.location.confdir")
        .env_remove("XRAY_LOCATION_ASSET")
        .env_remove("xray.location.asset");
    let mut process = command.spawn().unwrap();
    let deadline = Instant::now() + CASE_TIMEOUT;
    while process.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            let _ = process.kill();
            let output = process.wait_with_output().unwrap();
            panic!(
                "environment command timed out: {} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        thread::sleep(Duration::from_millis(10));
    }
    process.wait_with_output().unwrap()
}

fn engines() -> Option<[PathBuf; 2]> {
    let Some(go) = env::var_os("XRAY_GO_BINARY") else {
        eprintln!("SKIPPED config environment: XRAY_GO_BINARY absent");
        return None;
    };
    let go = PathBuf::from(go);
    assert!(go.is_file());
    Some([go, PathBuf::from(env!("CARGO_BIN_EXE_xray"))])
}

#[test]
fn configuration_environment_asset_lookup_and_conversion_match_go() {
    let Some(engines) = engines() else { return };
    let fixture = Fixture::new().unwrap();
    let assets = fixture.root.join("assets");
    let unrelated = fixture.root.join("not-loaded-confdir");
    fs::create_dir(&assets).unwrap();
    fs::create_dir(&unrelated).unwrap();
    fs::write(
        unrelated.join("broken.json"),
        b"must not reload after env application",
    )
    .unwrap();
    let geosite = geodata::GeoSiteList {
        entry: vec![geodata::GeoSite {
            code: "ENVFIXTURE".into(),
            domain: vec![geodata::Domain {
                r#type: 3,
                value: "env.example.test".into(),
                ..Default::default()
            }],
        }],
    };
    fs::write(assets.join("geosite.dat"), geosite.encode_to_vec()).unwrap();
    let first = fixture.root.join("first.json");
    let second = fixture.root.join("second.json");
    fs::write(&first, serde_json::to_vec(&json!({
        "env":{"XRAY_LOCATION_ASSET":fixture.root.join("missing"),"XRAY_ENV_NULL":null},
        "log":{"access":"none","error":"none"},"outbounds":[{"tag":"direct","protocol":"freedom"}],
        "routing":{"rules":[{"domain":["geosite:envfixture"],"outboundTag":"direct"}]}
    })).unwrap()).unwrap();
    fs::write(
        &second,
        serde_json::to_vec(&json!({"env":{
            "XRAY_LOCATION_ASSET":assets,"XRAY_LOCATION_CONFDIR":unrelated
        }}))
        .unwrap(),
    )
    .unwrap();
    for (index, binary) in engines.iter().enumerate() {
        let result = command(
            binary,
            &["run", "-test", "-c"],
            &[first.clone(), PathBuf::from("-c"), second.clone()],
        );
        assert!(
            result.status.success(),
            "{} run: {} {}",
            binary.display(),
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(String::from_utf8_lossy(&result.stdout).contains("Configuration OK."));
        let output = fixture.root.join(format!("environment-{index}.pb"));
        let result = command(
            binary,
            &["convert", "pb", "-o"],
            &[output.clone(), first.clone(), second.clone()],
        );
        assert!(
            result.status.success(),
            "{} convert: {} {}",
            binary.display(),
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(fs::metadata(output).unwrap().len() > 0);
    }
    eprintln!(
        "INTEROP PASSED config env: merged asset lookup, null value, post-load confdir and protobuf build"
    );
}

#[test]
fn configuration_environment_invalid_os_names_and_values_match_go() {
    let Some(engines) = engines() else { return };
    let fixture = Fixture::new().unwrap();
    for (index, (name, value)) in [("", "x"), ("bad=name", "x"), ("bad", "x\0")]
        .into_iter()
        .enumerate()
    {
        let path = fixture.root.join(format!("invalid-{index}.json"));
        fs::write(
            &path,
            serde_json::to_vec(&json!({"env":std::collections::BTreeMap::from([(name,value)]),"outbounds":[{"protocol":"freedom"}]}))
                .unwrap(),
        )
        .unwrap();
        for binary in &engines {
            let output = command(binary, &["run", "-test", "-c"], std::slice::from_ref(&path));
            assert_eq!(
                output.status.code(),
                Some(23),
                "{} invalid env: {} {}",
                binary.display(),
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
    eprintln!(
        "INTEROP PASSED config env: invalid OS keys/values reject before build in both cores"
    );
}

#[test]
fn configuration_environment_native_parent_death_releases_listener() {
    let mut fixture = Fixture::new().unwrap();
    let reservation = ports::acquire("native parent-death reservation", || {
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
    })
    .unwrap();
    let address = reservation.local_addr().unwrap();
    let config = json!({"env":{"XRAY_ENV_PARENT_LIFETIME":"owned-fixture"},
        "log":{"access":"none","error":"none"},
        "inbounds":[{"listen":"127.0.0.1","port":address.port(),"protocol":"socks"}],
        "outbounds":[{"protocol":"freedom"}]});
    drop(reservation);
    fixture
        .spawn("parent", Path::new(env!("CARGO_BIN_EXE_xray")), &config)
        .unwrap();
    fixture
        .wait_ready(address, Instant::now() + CASE_TIMEOUT)
        .unwrap_or_else(|error| panic!("{error}{}", fixture.diagnostics()));
    let child = &mut fixture.children[0].1;
    child.kill().unwrap();
    child.wait().unwrap();
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        if TcpStream::connect_timeout(&address, Duration::from_millis(50)).is_err() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "native environment child kept its listener after parent death{}",
            fixture.diagnostics()
        );
        thread::sleep(Duration::from_millis(20));
    }
    eprintln!(
        "INTEROP PASSED native env child lifecycle: abrupt parent termination releases the listener"
    );
}
