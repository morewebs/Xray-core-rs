"""Actual pinned-Go/native CLI Hysteria port/new-IP rebinding; never builds.

Four mixed process records, one preserved TCP stream plus a fresh proxy stream
at every phase. Independent Go frame traces check no PATH_CHALLENGE; server
access logs check admitted source metadata. Exact RTT/controller/flight state
retention is covered separately by deterministic vendor tests.
"""
import argparse,hashlib,importlib.util,json,os,re,select,socket,struct,subprocess,threading,time
from contextlib import ExitStack
from pathlib import Path
ROOT=next(parent for parent in Path(__file__).resolve().parents if (parent/'rust/interop/udp_parity.py').is_file())
STAGE=ROOT/'target/hysteria-rebinding-cli-proof'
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

class RebindingRelay:
    """Fixed client-visible endpoint, separately replaceable upstream source socket."""
    def __init__(self, upstream):
        self.upstream=upstream
        self.front=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
        self.front.bind(('127.0.0.1',0));self.port=self.front.getsockname()[1]
        self.lock=threading.Lock();self.stop=threading.Event();self.peer=None
        self.backends=[];self.active=self._socket('127.0.0.1')
        self.packets=[0,0];self.addresses=[self.active.getsockname()]
        self.thread=threading.Thread(target=self._run,daemon=True);self.thread.start()
    def _socket(self,ip):
        backend=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);backend.bind((ip,0))
        self.backends.append(backend);return backend
    def rebind(self,ip):
        with self.lock:
            previous=self.active.getsockname();self.active=self._socket(ip)
            changed=self.active.getsockname();self.addresses.append(changed)
        assert previous!=changed
        return {'previous':previous,'changed':changed}
    def _run(self):
        while not self.stop.is_set():
            with self.lock:sockets=[self.front,*self.backends]
            try:readable,_,_=select.select(sockets,[],[],.02)
            except (OSError,ValueError):return
            for source in readable:
                try:data,sender=source.recvfrom(65536)
                except OSError:return
                with self.lock:
                    if source is self.front:
                        self.peer=sender;target=self.upstream;output=self.active;side=0
                    else:
                        assert sender==self.upstream,(sender,self.upstream)
                        target=self.peer;output=self.front;side=1
                if target:
                    self.packets[side]+=1
                    try:output.sendto(data,target)
                    except OSError:return
    def close(self):
        self.stop.set();self.thread.join(1)
        for peer in [self.front,*self.backends]:peer.close()
        assert not self.thread.is_alive()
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
 directory=STAGE/(case['name']+'-'+direction);directory.mkdir(parents=True,exist_ok=True)
 source=(ROOT/'rust/xray/tests/interop.rs').read_text(encoding='utf-8')
 for name,out in [('TEST_CERTIFICATE','cert.pem'),('TEST_PRIVATE_KEY','key.pem'),('TEST_CA','ca.pem')]:
  (directory/out).write_text(re.search(r'const '+name+r': &str = r#"(.*?)"#;',source,re.S).group(1),encoding='utf-8')
 with ExitStack() as stack:
  echo=Echo();stack.callback(echo.close)
  port=udp.free_port();entry=udp.free_port()
  server,_=udp.configurations('hysteria',port,entry)
  server['outbounds']=[{'protocol':'freedom','settings':{'finalRules':[{'action':'allow','network':'tcp','ip':['127.0.0.1/32'],'port':str(echo.port)}]}}]
  server['inbounds'][0]['streamSettings']['finalmask']['quicParams']=quic(case)
  server_binary=go if direction=='native-go' else native
  client_binary=native if direction=='native-go' else go
  server_process=udp.Process(server_binary,server,port,directory,'server')
  stack.callback(server_process.close);stack.push(server_process.report_failure)
  relay=RebindingRelay(('127.0.0.1',port));stack.callback(relay.close)
  _,client=udp.configurations('hysteria',relay.port,entry)
  client['outbounds'][0]['streamSettings']['finalmask']['quicParams']=quic(case)
  client_process=udp.Process(client_binary,client,entry,directory,'client')
  stack.callback(client_process.close);stack.push(client_process.report_failure)
  peer=stack.enter_context(socks(entry,echo.port));phases=[]
  for kind,ip in [('initial',None),('new-port','127.0.0.1'),('new-ip','127.0.0.2')]:
   change=relay.rebind(ip) if ip else None
   before=list(relay.packets);elapsed=exchange(peer,65536)
   assert 0<=elapsed<6,(case,direction,elapsed)
   if case['mode']=='brutal':
    expected=min(case['up'],case['down']);assert elapsed>.65*65536/expected,(direction,kind,elapsed)
   with socks(entry,echo.port) as fresh:exchange(fresh,16384)
   phases.append({'kind':kind,'address':relay.active.getsockname(),'change':change,'bytes':65536,
                  'fresh_stream_bytes':16384,'seconds':round(elapsed,4),
                  'packets':[a-b for a,b in zip(relay.packets,before)]})
   assert all(p>0 for p in phases[-1]['packets'])
  server_process.logs.flush();client_process.logs.flush()
  server_log=server_process.log_path.read_text(encoding='utf-8',errors='replace')
  go_log=(server_log if direction=='native-go' else client_process.log_path.read_text(encoding='utf-8',errors='replace'))
  assert '1-RTT' in go_log,'independent encrypted frame trace missing'
  assert 'PathChallengeFrame' not in go_log and 'PATH_CHALLENGE' not in go_log,go_log[-5000:]
  starts='for a new connection.' if direction=='native-go' else 'Starting new connection to'
  assert go_log.count(starts)==1,'fixture must retain one QUIC connection'
  for phase in phases:
   address,port=phase['address'];assert f'from {address}:{port} accepted ' in server_log,server_log[-6000:]
   phase['admitted_source']=f'{address}:{port}'
  return {'case':case['name'],'direction':direction,'phases':phases,'same_tcp_stream':True,
          'one_quic_connection':True,'path_challenge_frames':0,'metadata_checked':True,
          'state_retention_proof':'separate deterministic vendor tests'}

def main():
 parser=argparse.ArgumentParser();parser.add_argument('--go',required=True,type=Path)
 parser.add_argument('--rust',required=True,type=Path);parser.add_argument('--case',choices=('bbr-standard','brutal'))
 args=parser.parse_args()
 manifest=json.loads((args.go.resolve().parent/'REFERENCE-INFO.json').read_text(encoding='utf-8'))
 assert manifest['reference_revision']=='b032f4c645a97f3b0fd02d5946cddbe99e65cab3'
 expected=manifest['peers']['XRAY_GO_BINARY']
 assert args.go.resolve()==Path(expected['path']).resolve(),'peer must be trusted pinned Go'
 with args.go.open('rb') as peer:assert hashlib.file_digest(peer,'sha256').hexdigest()==expected['sha256']
 assert args.rust.resolve()!=args.go.resolve(),'native and Go peers must be independent'
 assert args.rust.is_file()
 os.environ['QUIC_GO_LOG_LEVEL']='debug'
 cases=[dict(name='bbr-standard',mode='bbr',profile='standard',up=0,down=0,disable=False),
        dict(name='brutal',mode='brutal',profile='standard',up=256000,down=128000,disable=False)]
 rows=[]
 for case in cases:
  if args.case and args.case!=case['name']:continue
  for direction in ('native-go','go-native'):
   row=run(case,direction,args.go,args.rust);rows.append(row);print(json.dumps(row),flush=True)
 expected={(case,direction) for case in ([args.case] if args.case else ('bbr-standard','brutal')) for direction in ('native-go','go-native')}
 observed=[(row['case'],row['direction']) for row in rows]
 assert len(observed)==len(expected) and set(observed)==expected,'incomplete rebinding evidence'
 (STAGE/'proof-summary.json').write_text(json.dumps(rows,indent=2),encoding='utf-8')

if __name__=='__main__':main()
