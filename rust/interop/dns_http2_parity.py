"""Actual pinned-Go/runtime DNS redirects and eligible HTTP/2 retry exchanges."""
import argparse,hashlib,importlib.util,json,os,queue,socket,subprocess,sys,tempfile,threading,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(Path(__file__).resolve().parent))
import udp_reference
import dns_http2_reference
ROOT=udp_reference.ROOT
spec=importlib.util.spec_from_file_location('dns',ROOT/'rust/interop/dns_parity.py')
dns=importlib.util.module_from_spec(spec);spec.loader.exec_module(dns)
CASES=('redirect307','redirect302','redirect_large','refused','goaway')
def stop(process):
 if process is None:return
 process.terminate()
 try:process.wait(timeout=3)
 except subprocess.TimeoutExpired:process.kill();process.wait(timeout=3)
def exercise(binary,fixture,engine,mode):
 events=queue.Queue();process=server=None
 decoy=dns.DnsFixture('192.0.2.99',tcp=True,reject=True)
 try:
  with tempfile.TemporaryDirectory(prefix='xray-dns-redirect-') as directory:
   directory=Path(directory)
   server=subprocess.Popen([str(fixture),mode],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,creationflags=subprocess.CREATE_NO_WINDOW if os.name=='nt' else 0)
   def collect():
    for line in server.stdout:events.put(json.loads(line))
   threading.Thread(target=collect,daemon=True).start()
   ports=events.get(timeout=5)
   listener=socket.socket();listener.bind(('127.0.0.1',0));port=listener.getsockname()[1];listener.close()
   settings={
    'log':{'access':'none','error':'none'},
    'dns':{'queryStrategy':'UseIPv4','servers':[{'address':f'h2c://resolver.parity.test:{decoy.port}/dns-query','tag':'redirect-dns','timeoutMs':1400}]},
    'inbounds':[{'tag':'edge','listen':'127.0.0.1','port':port,'protocol':'dokodemo-door','settings':{'address':'1.1.1.1','port':53,'network':'tcp'}}],
    'outbounds':[{'tag':'dns','protocol':'dns'},
       {'tag':'first','protocol':'freedom','settings':{'redirect':f'127.0.0.1:{ports["first_port"]}'}},
       {'tag':'second','protocol':'freedom','settings':{'redirect':f'127.0.0.1:{ports["second_port"]}'}}],
    'routing':{'domainStrategy':'IPOnDemand','rules':[
       {'inboundTag':['redirect-dns'],'protocol':['https'],'domain':['full:resolver.parity.test'],'outboundTag':'first'},
       {'inboundTag':['redirect-dns'],'protocol':['https'],'domain':['full:redirected.parity.test'],'outboundTag':'second'}]}}
   config=directory/'config.json';config.write_text(json.dumps(settings))
   env=dict(os.environ)
   for key in ('XRAY_LOCATION_CONFDIR','xray.location.confdir'):env.pop(key,None)
   process=subprocess.Popen([str(binary),'run','-c',str(config)],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,creationflags=subprocess.CREATE_NO_WINDOW if os.name=='nt' else 0)
   deadline=time.monotonic()+5
   while True:
    if process.poll() is not None:raise AssertionError(process.stderr.read().decode(errors='replace'))
    try:connection=socket.create_connection(('127.0.0.1',port),timeout=.2);break
    except OSError:
     if time.monotonic()>deadline:raise
     time.sleep(.01)
   with connection:
    # These are correctness probes, not latency measurements: a TLS/h2 handshake
    # plus three pooled queries can exceed a tight socket budget on a loaded
    # host (observed as a bare TimeoutError with no error in either engine), so
    # wait generously and fail only if the answer really never arrives.
    connection.settimeout(15)
    answers=[dns.query(connection,f'{mode}-{index}.parity.test') for index in range(3)]
   assert answers==['192.0.2.24']*3,answers
   expected=6 if mode.startswith('redirect') else 4
   observed=[events.get(timeout=10) for _ in range(expected)]
   assert events.empty(),observed
   assert decoy.queries==0,'DNS redirect skipped its configured outbound'
   if mode.startswith('redirect'):
    first=[event for event in observed if event['origin']=='first'];second=[event for event in observed if event['origin']=='second']
    assert len(first)==len(second)==3
    assert len({event['source'] for event in first})==1 and len({event['source'] for event in second})==1,'both origins must pool independently'
    for a,b in zip(first,second):
     assert a['authority']==f'resolver.parity.test:{decoy.port}'
     assert b['authority']==f'redirected.parity.test:{ports["second_port"]}'
     assert a['padding']==b['padding'],'redirect regenerated initial request padding'
     assert b['referer']==f'https://resolver.parity.test:{decoy.port}/dns-query'
     if mode=='redirect302':assert b['method']=='GET' and b['query']=='' and b['content_type']==''
     else:assert b['method']=='POST' and a['query']==b['query']
   else:
    assert observed[0]['query']==observed[1]['query'],'retry changed DNS request bytes'
    connections=len({event['source'] for event in observed})
    assert connections==(1 if mode=='refused' else 2),('wrong retry connection ownership',connections)
   return {'engine':engine,'case':f'routed_h2c_{mode}','answers':answers,'exchanges':3,'requests':expected,'decoy_queries':0,'fixture_requests':observed}
 finally:stop(process);stop(server);decoy.close()
def main():
 parser=argparse.ArgumentParser();parser.add_argument('--go',type=Path,required=True);parser.add_argument('--reference-manifest',type=Path,required=True)
 parser.add_argument('--rust',type=Path);parser.add_argument('--go-only',action='store_true');parser.add_argument('--fixture',type=Path,required=True);parser.add_argument('--fixture-manifest',type=Path,required=True)
 args=parser.parse_args();peer=udp_reference.reference(args.go,args.reference_manifest)
 dns_http2_reference.fixture(args.fixture,args.fixture_manifest,peer)
 engines=udp_reference.engines(args.go,args.rust,args.go_only);records=[]
 for engine,binary in engines:
  for mode in CASES:
   record=exercise(binary,args.fixture.resolve(),engine,mode);records.append(record);print(json.dumps(record),flush=True)
 dns_http2_reference.complete(records,{label for label,_ in engines})
if __name__=='__main__':main()
