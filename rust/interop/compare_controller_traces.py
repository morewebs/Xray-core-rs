import argparse,hashlib,json,random,subprocess,pathlib
parser=argparse.ArgumentParser()
parser.add_argument('--go-trace',required=True,type=pathlib.Path)
parser.add_argument('--go-provenance',required=True,type=pathlib.Path)
parser.add_argument('--native',required=True,type=pathlib.Path)
parser.add_argument('--output',required=True,type=pathlib.Path)
args=parser.parse_args()
root=args.output;root.mkdir(parents=True,exist_ok=True)
def sha256(path):
 with pathlib.Path(path).open('rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()
provenance=json.loads(args.go_provenance.read_text(encoding='utf-8'))
assert provenance['reference_revision']=='b032f4c645a97f3b0fd02d5946cddbe99e65cab3'
manifest=json.loads(pathlib.Path(provenance['reference_manifest']).read_text(encoding='utf-8'))
assert manifest['reference_revision']==provenance['reference_revision']
assert args.go_trace.resolve()==pathlib.Path(provenance['binary']['path']).resolve()
assert sha256(args.go_trace)==provenance['binary']['sha256'],'reference helper binary changed'
for name,digest in provenance['helper_sources'].items():assert sha256(name)==digest,name
for name,record in provenance['reference_sources'].items():
 path=pathlib.Path(provenance['source_root'])/name
 assert sha256(path)==record['sha256'],name
 assert hashlib.sha256(path.read_bytes().replace(b'\r\n',b'\n')).hexdigest()==record['canonical_lf_sha256'],name
assert 'github.com/apernet/quic-go\tv0.61.1-0.20260806010916-184d081eef3e' in provenance['build_info']
assert args.native.resolve()!=args.go_trace.resolve(),'reference and native drivers must be independent'

cases=[]
for disable in (False,True):
 for rtt in (0,1_000_000,100_000_000,900_000_000):
  events=[{'kind':'inspect','now':1_000_000_000,'in_flight':10240}, {'kind':'sent','now':1_000_000_000,'bytes':12_800}, {'kind':'batch','now':1_000_000_001,'ack':49,'loss':0}, {'kind':'batch','now':1_000_000_002,'ack':0,'loss':1}, {'kind':'inspect','now':1_000_000_003,'in_flight':250000}, {'kind':'batch','now':6_000_000_000,'ack':40,'loss':10}, {'kind':'batch','now':12_000_000_000,'ack':1,'loss':1}, {'kind':'mtu','now':12_000_000_001,'mtu':1500}, {'kind':'sent','now':12_000_000_002,'bytes':15000}, {'kind':'inspect','now':12_001_000_002,'in_flight':1500}]
  cases.append({'kind':'brutal','bps':1_000_003,'disable':disable,'rtt_ns':rtt,'events':events})
for kind in ('pacer','brutal'):
 for seed in range(20):
  rng=random.Random(seed);now=1_000_000_000;events=[]
  for i in range(300):
   now+=rng.randrange(0,110000000)
   action=rng.choice(('sent','batch','mtu','inspect'))
   event={'kind':action,'now':now,'bytes':rng.randrange(1,2500),'ack':rng.randrange(0,100),'loss':rng.randrange(0,100),'mtu':rng.choice((1200,1280,1400,1500)),'in_flight':rng.randrange(0,1000000)}
   if i%31==0:event['rtt_ns']=rng.choice((0,1,1000000,100000000,999999999))
   if kind=='pacer' and i%37==0:event['rate']=rng.randrange(1,100000000)
   events.append(event)
  cases.append({'kind':kind,'bps':rng.randrange(1,100000000),'disable':seed%2==0,'events':events})
for rate in ((1<<63)-1,1<<63,(1<<64)-1):
 events=[{'kind':'batch','now':1_000_000_000,'ack':80,'loss':20},{'kind':'inspect','now':1_000_000_001,'in_flight':1280},{'kind':'sent','now':1_000_000_002,'bytes':12800},{'kind':'inspect','now':1_001_000_002}]
 cases.append({'kind':'brutal','bps':rate,'disable':False,'rtt_ns':5_000_000_000,'events':events})
for profile in ('min','max'):
 for seed in range(10):
  rng=random.Random(seed);now=0;events=[]
  for i in range(300):
   now+=rng.randrange(0,4)
   events.append({'kind':rng.choices(('update','reset','clear','window'),weights=(90,3,3,4))[0],'now':now,'bytes':rng.randrange(0,100)})
  cases.append({'kind':'filter','profile':profile,'bps':10,'events':events})
for profile in ('conservative','standard','aggressive'):
 for seed in range(12):
  rng=random.Random(seed);now=1_000_000_000;events=[];number=0;inflight=0;mtu=1280
  for round in range(90):
   packets=[]
   count=32 if seed%3==0 else rng.randrange(1,41)
   for j in range(count):
    now+=rng.randrange(100000,4000000);size=rng.randrange(900,mtu+1)
    inflight+=size
    events.append({'kind':'sent','now':now,'packet':number,'bytes':size,'in_flight':inflight})
    packets.append({'number':number,'bytes':size});number+=1
   now+=rng.randrange(20000000,180000000)
   if round in (40,70):now+=11_000_000_000
   lost=[p for p in packets if rng.random()<(0.2 if seed%4==0 else 0.04)]
   acked=[p for p in packets if p not in lost]
   events.append({'kind':'batch','now':now,'in_flight':inflight,'acked':acked,'lost':lost})
   inflight=0
   if round in (20,60):
    mtu+=50;events.append({'kind':'mtu','now':now,'mtu':mtu})
  cases.append({'kind':'bbr','profile':profile,'bps':0,'events':events})
for profile in ('conservative','standard','aggressive'):
 for seed in range(12):
  rng=random.Random(seed+100);now=1_000_000_000;events=[];number=0;inflight=0;queue=[]
  for round in range(400):
   for j in range(rng.randrange(1,17)):
    now+=rng.randrange(10000,400000);size=1280;inflight+=size
    events.append({'kind':'sent','now':now,'packet':number,'bytes':size,'in_flight':inflight})
    queue.append({'number':number,'bytes':size});number+=1
   now+=rng.randrange(1000000,20000000)
   if round in (140,270):now+=11_000_000_000
   done=queue[:rng.randrange(1,min(len(queue),30)+1)];queue=queue[len(done):]
   lost=[p for p in done if rng.random()<0.12];acked=[p for p in done if p not in lost]
   events.append({'kind':'batch','now':now,'in_flight':inflight,'acked':acked,'lost':lost})
   inflight-=sum(p['bytes'] for p in done)
  cases.append({'kind':'bbr','profile':profile,'bps':0,'events':events})
input=json.dumps(cases).encode()
go=json.loads(subprocess.check_output([str(args.go_trace)],input=input))
# Go's probe phase is random. Inject its selected phase as an input,
# then independently compare every controller output and subsequent transition.
for case,outputs in zip(cases,go):
 if case['kind']!='bbr':continue
 previous=0
 for event,output in zip(case['events'],outputs):
  if output['mode']==2 and previous!=2:
   cycle=output['cycle'];event['random_draw']=cycle-(1 if cycle>=2 else 0)
  previous=output['mode']
input=json.dumps(cases).encode()
rust=json.loads(subprocess.check_output([str(args.native)],input=input))
(root/'cases.json').write_bytes(input)
(root/'go-results.json').write_text(json.dumps(go))
(root/'rust-results.json').write_text(json.dumps(rust))
for index,(want,got) in enumerate(zip(go,rust)):
 assert len(want)==len(got)==len(cases[index]["events"])
 for event,(left,right) in enumerate(zip(want,got)):
  if left!=right:raise AssertionError((index,event,cases[index]['kind'],cases[index]['events'][event],left,right))
assert len(go)==len(rust)==len(cases)
print(f'PASS {len(cases)} independent Go/native cases, {sum(len(c["events"]) for c in cases)} controller events')
