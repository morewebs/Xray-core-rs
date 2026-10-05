//! Independent controller-event fixture driver over the actual production engine.
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::{self, Read};
use xray_core::transport::hysteria_congestion::{brutal::Brutal, pacer::Pacer};
#[derive(Deserialize)]
struct Case {
    #[serde(default)]
    profile: String,
    kind: String,
    bps: u64,
    #[serde(default)]
    disable: bool,
    rtt_ns: Option<i64>,
    events: Vec<Event>,
}
#[derive(Deserialize, Default)]
#[serde(default)]
struct Event {
    kind: String,
    now: i64,
    bytes: i64,
    in_flight: i64,
    packet: i64,
    ack: u64,
    loss: u64,
    mtu: i64,
    rtt_ns: Option<i64>,
    rate: Option<i64>,
    acked: Vec<xray_core::transport::hysteria_congestion::sampler::Packet>,
    lost: Vec<xray_core::transport::hysteria_congestion::sampler::Packet>,
    random_draw: u32,
}
fn run(case: Case) -> Vec<Value> {
    if case.kind == "bbr" {
        let mut engine = xray_core::transport::hysteria_congestion::bbr::Bbr::new(
            xray_core::transport::hysteria_congestion::bbr::Profile::parse(&case.profile).unwrap(),
            1280,
            1_000_000_000,
        );
        engine.set_min_rtt_provider(case.rtt_ns.unwrap_or(100_000_000));
        return case.events.into_iter().map(|e|{
            if let Some(rtt)=e.rtt_ns {engine.set_min_rtt_provider(rtt);}
            match e.kind.as_str(){
                "sent"=>engine.sent(e.now,e.in_flight,e.packet,e.bytes,true),
                "batch"=>engine.event(e.now,e.in_flight,&e.acked,&e.lost,e.random_draw),
                "mtu"=>engine.set_mtu(e.mtu).unwrap(),
                _=>{}
            }
            json!({"budget":null,"deadline":engine.deadline().unwrap().unwrap_or(0),"has_budget":engine.has_budget(e.now),"window":engine.window(),"can_send":engine.can_send(e.in_flight),"ack_rate":1.0,"mode":engine.mode,"pacing_rate":engine.pacing_rate(),"cycle":engine.cycle_offset,"bandwidth":engine.bandwidth_estimate(),"state":engine.trace_state()})
        }).collect();
    }
    if case.kind == "filter" {
        let compare: fn(u64, u64) -> std::cmp::Ordering = if case.profile == "min" {
            |a, b| b.cmp(&a)
        } else {
            |a, b| a.cmp(&b)
        };
        let mut filter =
            xray_core::transport::hysteria_congestion::window_filter::WindowFilter::new(
                case.bps, compare,
            );
        return case
            .events
            .into_iter()
            .map(|e| {
                match e.kind.as_str() {
                    "update" => filter.update(e.bytes as u64, e.now as u64),
                    "reset" => filter.reset(e.bytes as u64, e.now as u64),
                    "clear" => filter.clear(),
                    "window" => filter.window(e.bytes as u64),
                    _ => {}
                }
                json!({"best":filter.best(),"second":filter.second(),"third":filter.third()})
            })
            .collect();
    }
    let mut rate = case.bps as i64;
    let mut pacer = Pacer::new();
    let mut brutal = Brutal::new(case.bps, case.disable);
    brutal.set_rtt(case.rtt_ns.unwrap_or(100_000_000));
    case.events.into_iter().map(|e|{
  if let Some(rtt)=e.rtt_ns {brutal.set_rtt(rtt);};if let Some(value)=e.rate {rate=value;}
  match e.kind.as_str(){"sent"=>if case.kind=="pacer"{pacer.sent(e.now,e.bytes,rate)}else{brutal.sent(e.now,e.bytes)},"batch"=>brutal.event(e.now,e.ack,e.loss),"mtu"=>if case.kind=="pacer"{pacer.set_max_datagram(e.mtu)}else{brutal.set_max_datagram(e.mtu)},_=>{}}
  if case.kind=="pacer" {json!({"budget":pacer.budget(e.now,rate),"deadline":pacer.deadline(rate).unwrap().unwrap_or(0),"has_budget":pacer.budget(e.now,rate)>=1280,"window":0,"can_send":true,"ack_rate":1.0})}else{json!({"budget":null,"deadline":brutal.deadline().unwrap().unwrap_or(0),"has_budget":brutal.has_budget(e.now),"window":brutal.window(),"can_send":brutal.can_send(e.in_flight),"ack_rate":brutal.ack_rate()})}
 }).collect()
}
fn main() {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input).unwrap();
    let cases: Vec<Case> = serde_json::from_str(&input).unwrap();
    let output: Vec<_> = cases.into_iter().map(run).collect();
    println!("{}", serde_json::to_string(&output).unwrap());
}
