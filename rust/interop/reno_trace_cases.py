"""Separate source Reno oracle scenarios; no BBR/Brutal harness mutation."""
from pathlib import Path
import hashlib
import json
import random
import subprocess

EPOCH = 3_600_000_000_000

def send(number, now=EPOCH, size=1280, retransmittable=True):
    return {'kind': 'send', 'now': now, 'number': number, 'bytes': size, 'retransmittable': retransmittable}

def cases():
    out = []
    def add(name, events, mtu=1280):
        out.append((name, {'mtu': mtu, 'events': events}))
    add('initial_pre_auth_admission', [{'kind':'query', 'in_flight':n} for n in [0, 40959, 40960, 40961]])
    add('non_ack_eliciting_budget_without_packet_progress', [send(n, retransmittable=False) for n in range(1, 13)]+[{'kind':'query', 'now':EPOCH+d} for d in [0, 1_000_000, 2_499_999, 2_500_000, 3_000_000]])
    add('all_encoded_sizes_accounted', [send(1,size=64),send(2,size=512),send(3,size=1280),send(4,size=3000),send(5,size=12000)])
    for flight in [0, 20480, 20481, 37119, 37120, 40960, 100000]:
        add(f'slow_start_limited_{flight}', [send(n) for n in range(1,33)] + [{'kind':'event','in_flight':flight,'acked':[{'number':n,'bytes':17}]} for n in range(1,33)])
    add('cutback_duplicate_losses_and_packet_recovery', [send(n) for n in range(1,65)] + [
        {'kind':'event','in_flight':80000,'lost':[{'number':10,'bytes':1280},{'number':11,'bytes':64}], 'acked':[{'number':60,'bytes':1280}]},
        {'kind':'event','in_flight':80000,'lost':[{'number':11,'bytes':64}], 'acked':[{'number':64,'bytes':1280}]},
        send(65), {'kind':'event','in_flight':80000,'acked':[{'number':65,'bytes':1280}]},
    ] + [event for n in range(66,95) for event in [send(n), {'kind':'event','in_flight':80000,'acked':[{'number':n,'bytes':1280}]}]])
    add('ecn_before_loss_and_ack', [send(n) for n in range(1,33)]+[{'kind':'event','in_flight':40960,'ecn':31,'lost':[{'number':3,'bytes':1280}], 'acked':[{'number':32,'bytes':1280}]}])
    for minimum, increase in [(10_000_000,4_000_000), (10_000_000,4_001_000), (100_000_000,12_500_000), (100_000_000,12_501_000), (500_000_000,16_000_000), (500_000_000,16_001_000)]:
        add(f'hybrid_strict_threshold_{minimum}_{increase}', [{'kind':'rtt','rtt':minimum}] + [send(n) for n in range(1,33)] + [{'kind':'event','has_rtt':True,'rtt':minimum+increase,'in_flight':100000,'acked':[{'number':n,'bytes':1280}]} for n in range(1,12)])
    add('initial_rtt_restore_before_but_not_after_measurement', [{'kind':'initial_rtt','rtt':250_000_000},{'kind':'rtt','rtt':12_345_678,'ack_delay':4_000_000},{'kind':'initial_rtt','rtt':900_000_000},{'kind':'rtt','rtt':17_111_111,'ack_delay':1_111_111},{'kind':'rtt','rtt':0},{'kind':'rtt','rtt':-1}])
    add('mtu_growth_at_initial_and_minimum_windows', [send(1),{'kind':'mtu','mtu':1400},{'kind':'timeout','retransmitted':True},{'kind':'mtu','mtu':1500},{'kind':'migration'},{'kind':'query','now':EPOCH+10000000}])
    add('timeout_no_retransmission_preserves_window_and_hybrid', [send(n) for n in range(1,33)]+[{'kind':'event','has_rtt':True,'rtt':10_000_000,'in_flight':40960,'acked':[{'number':1,'bytes':1280}]},{'kind':'timeout','retransmitted':False},{'kind':'timeout','retransmitted':True}])
    add('pacer_reversed_time_and_long_idle', [send(n) for n in range(1,11)]+[{'kind':'query','now':EPOCH-1},{'kind':'query','now':EPOCH+1_000_000_000_000_000},{'kind':'query','now':8_000_000_000_000_000_000}])
    for seed in range(16):
        rng = random.Random(seed)
        events = []
        now = EPOCH
        packet = 0
        for _ in range(200):
            now += rng.randrange(0,10_000_000)
            packet += 1
            events.append(send(packet,now,size=rng.choice([64,512,1280]),retransmittable=rng.random()>.1))
            if rng.random() < .75:
                events.append({'kind':'event','now':now+rng.randrange(0,5_000_000),'in_flight':rng.choice([0,18000,40960,90000]),'has_rtt':True,'rtt':rng.randrange(1_000_000,150_000_000),'ack_delay':rng.randrange(0,2_000_000),'acked':[{'number':packet,'bytes':1280}]})
            if rng.random()<.1:
                events.append({'kind':'event','now':now,'in_flight':40960,'lost':[{'number':max(1,packet-rng.randrange(0,3)),'bytes':1280}]})
        add(f'seeded_rtt_loss_app_limited_{seed}',events)
    return out
