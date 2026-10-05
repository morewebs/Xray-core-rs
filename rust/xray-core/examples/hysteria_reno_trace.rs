use serde::Deserialize;
use std::io::{self, BufRead};
use xray_core::transport::hysteria_congestion::reno;

#[derive(Deserialize)]
struct Input {
    mtu: i64,
    events: Vec<Event>,
}
#[derive(Default, Deserialize)]
#[serde(default)]
struct Packet {
    number: i64,
    bytes: i64,
}
#[derive(Default, Deserialize)]
#[serde(default)]
struct Event {
    kind: String,
    now: i64,
    number: i64,
    bytes: i64,
    in_flight: i64,
    retransmittable: bool,
    mtu: i64,
    rtt: i64,
    ack_delay: i64,
    has_rtt: bool,
    ecn: Option<i64>,
    acked: Vec<Packet>,
    lost: Vec<Packet>,
    retransmitted: bool,
}
fn run(input: Input) -> Vec<reno::Snapshot> {
    let mut engine = reno::Reno::new(input.mtu);
    let mut now = 3_600_000_000_000;
    let mut out = vec![engine.snapshot(now, 0)];
    for event in input.events {
        if event.now != 0 {
            now = event.now;
        }
        match event.kind.as_str() {
            "send" => engine.sent(now, event.number, event.bytes, event.retransmittable),
            "event" => {
                if event.has_rtt {
                    engine.rtt.update(event.rtt, event.ack_delay);
                    engine.maybe_exit_slow_start();
                }
                if let Some(number) = event.ecn {
                    engine.lost(number, 0);
                }
                for packet in event.lost {
                    engine.lost(packet.number, packet.bytes);
                }
                for packet in event.acked {
                    engine.acked(packet.number, event.in_flight);
                }
            }
            "rtt" => engine.rtt.update(event.rtt, event.ack_delay),
            "initial_rtt" => engine.rtt.set_initial(event.rtt),
            "exit" => engine.maybe_exit_slow_start(),
            "mtu" => engine.set_mtu(event.mtu).unwrap(),
            "timeout" => engine.timeout(event.retransmitted),
            "migration" => engine.migrate(),
            "query" => {}
            other => panic!("unknown event {other}"),
        }
        out.push(engine.snapshot(now, event.in_flight));
    }
    out
}
fn main() {
    for line in io::stdin().lock().lines() {
        let input: Input = serde_json::from_str(&line.unwrap()).unwrap();
        println!("{}", serde_json::to_string(&run(input)).unwrap());
    }
}
