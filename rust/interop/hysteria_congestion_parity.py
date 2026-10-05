"""Actual pinned-Go/native CLI Hysteria controller interoperability.

Transfers 512KB through independent UDP packet loss/delay; measures negotiated
Brutal min/ForceBrutal rates and all BBR profiles in both directions. Controller
engine traces and unit cancellation/isolation provide separate state evidence.
Never builds binaries. Strict coverage is 16 process records over eight cases.
"""
import argparse,hashlib,importlib.util,json,os,re,select,socket,struct,subprocess,threading,time
from pathlib import Path
from contextlib import ExitStack
ROOT=Path(__file__).resolve().parents[2]
STAGE=ROOT/'target/hysteria-congestion-cli-proof'
REFERENCE_REVISION='b032f4c645a97f3b0fd02d5946cddbe99e65cab3'
CASES={'bbr-conservative','bbr-standard','bbr-aggressive','brutal-min-False','brutal-min-True','force-brutal','auto-bbr','auto-min'}
spec=importlib.util.spec_from_file_location('udp',ROOT/'rust/interop/udp_parity.py')
udp=importlib.util.module_from_spec(spec);spec.loader.exec_module(udp)

class Echo:
 def __init__(self):
  self.socket=socket.socket();self.socket.bind(('127.0.0.1',0));self.socket.listen();self.port=self.socket.getsockname()[1];self.closed=False;self.peers=[]
  self.thread=threading.Thread(target=self.run,daemon=True);self.thread.start()
 def run(self):
  self.socket.settimeout(.1)
  while not self.closed:
   try:peer,_=self.socket.accept()
   except socket.timeout:continue
   except OSError:return
   self.peers.append(peer);threading.Thread(target=self.worker,args=(peer,),daemon=True).start()
 def worker(self,peer):
  try:
   with peer:
    while data:=peer.recv(65536):peer.sendall(data)
  except OSError:pass
 def close(self):
  self.closed=True;self.socket.close()
  for peer in self.peers:
   try:peer.shutdown(socket.SHUT_RDWR)
   except OSError:pass
  self.thread.join(1)

class LossRelay:
 def __init__(self,upstream,loss=31,delay=.001):
  self.socket=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);self.socket.bind(('127.0.0.1',0));self.port=self.socket.getsockname()[1]
  self.upstream=upstream;self.loss=loss;self.delay=delay;self.peer=None;self.count=[0,0];self.dropped=[0,0];self.closed=False
  self.thread=threading.Thread(target=self.run,daemon=True);self.thread.start()
 def run(self):
  self.socket.settimeout(.05)
  while not self.closed:
   try:data,sender=self.socket.recvfrom(65536)
   except socket.timeout:continue
   except OSError:return
   side=int(sender==self.upstream);self.count[side]+=1
   if not side:self.peer=sender
   target=self.peer if side else self.upstream
   if self.count[side]>20 and self.count[side]%self.loss==0:self.dropped[side]+=1;continue
   if target:
    time.sleep(self.delay)
    try:self.socket.sendto(data,target)
    except OSError:return
 def close(self):self.closed=True;self.socket.close();self.thread.join(1)

def quic(case):
 return {'congestion':case['mode'],'bbrProfile':case['profile'],'brutalUp':str(case['up']*8),'brutalDown':str(case['down']*8),'brutalDisableLossCompensation':case['disable'],'disableChromeParrot':True,'disablePathMTUDiscovery':True}

def socks(entry,target):
 peer=socket.create_connection(('127.0.0.1',entry),timeout=6);peer.sendall(b'\x05\x01\x00');assert udp.read_exact(peer,2)==b'\x05\x00'
 peer.sendall(b'\x05\x01\x00\x01'+socket.inet_aton('127.0.0.1')+struct.pack('!H',target));assert udp.read_exact(peer,3)==b'\x05\x00\x00';udp.read_address(peer);return peer

def exchange(peer,size=512_000):
 payload=bytes(range(256))*(size//256);peer.settimeout(12);started=time.monotonic();errors=[]
 def send():
  try:peer.sendall(payload)
  except BaseException as e:errors.append(e)
 sender=threading.Thread(target=send,daemon=True);sender.start();response=udp.read_exact(peer,len(payload));elapsed=time.monotonic()-started;sender.join(2)
 assert not sender.is_alive() and not errors,errors;assert response==payload
 return elapsed

def run(case,direction,go,native):
 directory=STAGE/'process-proof'/(case['name']+'-'+direction);directory.mkdir(parents=True,exist_ok=True)
 source=(ROOT/'rust/xray/tests/interop.rs').read_text()
 for name,out in [('TEST_CERTIFICATE','cert.pem'),('TEST_PRIVATE_KEY','key.pem'),('TEST_CA','ca.pem')]:
  (directory/out).write_text(re.search(r'const '+name+r': &str = r#"(.*?)"#;',source,re.S).group(1))
 parameters={k:v for k,v in case.items() if k!='name'}
 with ExitStack() as stack:
  echo=Echo();stack.callback(echo.close);port=udp.free_port();entry=udp.free_port()
  server,_=udp.configurations('hysteria',port,entry)
  server['outbounds']=[{'protocol':'freedom','settings':{'finalRules':[{'action':'allow','network':'tcp','ip':['127.0.0.1/32'],'port':str(echo.port)}]}}]
  server['inbounds'][0]['streamSettings']['finalmask']['quicParams']=quic(case)
  server_binary=go if direction=='native-go' else native
  process=udp.Process(server_binary,server,port,directory,'server');stack.callback(process.close);stack.push(process.report_failure)
  relay=LossRelay(('127.0.0.1',port));stack.callback(relay.close)
  _,client=udp.configurations('hysteria',relay.port,entry)
  client['outbounds'][0]['streamSettings']['finalmask']['quicParams']=quic(case)
  client_binary=native if direction=='native-go' else go
  process=udp.Process(client_binary,client,entry,directory,'client');stack.callback(process.close);stack.push(process.report_failure)
  peer=stack.enter_context(socks(entry,echo.port))
  elapsed=exchange(peer)
  assert max(relay.dropped)>0,relay.dropped
  assert elapsed<12,(case,direction,elapsed)
  if case['mode'] in ('brutal','force-brutal','') and case['up'] and case['down']:
   expected=case['up'] if case['mode']=='force-brutal' else min(case['up'],case['down'])
   lower=(512_000/expected)*.65;upper=(512_000/expected)*2.5+2
   assert lower<elapsed<upper,(case,direction,elapsed,lower,upper)
  return dict(case=case['name'],direction=direction,bytes=512_000,seconds=round(elapsed,3),relay_packets=relay.count,dropped=relay.dropped)

def main():
 parser=argparse.ArgumentParser();parser.add_argument('--case',choices=sorted(CASES));parser.add_argument('--go',type=Path,required=True);parser.add_argument('--rust',type=Path,required=True);args=parser.parse_args()
 go=args.go.resolve();native=args.rust.resolve();manifest=json.loads((go.parent/'REFERENCE-INFO.json').read_text());assert manifest['reference_revision']==REFERENCE_REVISION;assert go!=native and go.is_file() and native.is_file();assert go==Path(manifest['peers']['XRAY_GO_BINARY']['path']).resolve()
 with go.open('rb') as f:assert hashlib.file_digest(f,'sha256').hexdigest()==manifest['peers']['XRAY_GO_BINARY']['sha256']
 cases=[dict(name='bbr-'+profile,mode='bbr',profile=profile,up=0,down=0,disable=False) for profile in ('conservative','standard','aggressive')]
 cases += [dict(name='brutal-min-'+str(disable),mode='brutal',profile='standard',up=256_000,down=128_000,disable=disable) for disable in (False,True)]
 cases += [dict(name='force-brutal',mode='force-brutal',profile='standard',up=256_000,down=65_536,disable=False)]
 cases += [dict(name='auto-bbr',mode='',profile='standard',up=0,down=0,disable=False),dict(name='auto-min',mode='',profile='standard',up=256_000,down=128_000,disable=False)]
 rows=[]
 for case in cases:
  if args.case and args.case!=case['name']:continue
  for direction in ('native-go','go-native'):
   row=run(case,direction,go,native);rows.append(row);print(json.dumps(row),flush=True)
 expected={(case,direction) for case in ([args.case] if args.case else CASES) for direction in ('native-go','go-native')}
 observed=[(row['case'],row['direction']) for row in rows]
 assert len(observed)==len(expected) and set(observed)==expected
 (STAGE/'process-proof-summary.json').write_text(json.dumps(rows,indent=2),encoding='utf-8')

if __name__=='__main__':main()
