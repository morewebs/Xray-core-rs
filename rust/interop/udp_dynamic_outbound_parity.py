from pathlib import Path
import argparse, importlib.util, json, socket, subprocess, tempfile, os
from contextlib import ExitStack
import udp_reference
spec=importlib.util.spec_from_file_location('udp',Path(__file__).resolve().with_name('udp_affinity_parity.py'))
fixture=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixture)

def api(go,port,verb,arg):
 result=subprocess.run([str(go),'api',verb,'--server=127.0.0.1:'+str(port),str(arg)],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=5,creationflags=subprocess.CREATE_NO_WINDOW if os.name=='nt' else 0)
 assert result.returncode==0,result.stdout.decode(errors='replace')

def exercise(binary,go):
 with ExitStack() as stack:
  directory=Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='xray-dynamic-udp-')))
  echoes=[fixture.Echo(),fixture.Echo(),fixture.Echo()]
  for echo in echoes:stack.callback(echo.close)
  port,api_port=fixture.free_port(),fixture.free_port()
  def outbound(tag,target):return {'tag':tag,'protocol':'freedom','settings':{'redirect':target[0]+':'+str(target[1])}}
  config={'api':{'tag':'api','listen':'127.0.0.1:'+str(api_port),'services':['HandlerService']},'inbounds':[{'tag':'udp-in','listen':'127.0.0.1','port':port,'protocol':'socks','settings':{'udp':True,'ip':'127.0.0.1'}}], 'outbounds':[outbound('seed',echoes[0].endpoint),outbound('future',echoes[0].endpoint)],'routing':{'rules':[{'inboundTag':['udp-in'],'outboundTag':'future'}]}}
  process=fixture.Process(binary,config,port,directory,'server',cone_disabled=True)
  stack.callback(process.close);stack.push(process.report_failure)
  count=0;associations=[]
  def association():
   control=stack.enter_context(socket.create_connection(('127.0.0.1',port),timeout=3));control.sendall(b'\x05\x01\x00');assert fixture.read_exact(control,2)==b'\x05\x00'
   control.sendall(b'\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00');assert fixture.read_exact(control,3)==b'\x05\x00\x00';relay=fixture.read_address(control)
   sender=stack.enter_context(socket.socket(socket.AF_INET,socket.SOCK_DGRAM));sender.bind(('127.0.0.1',0));sender.settimeout(3)
   value=(sender,relay);associations.append(value);return value
  def send(assoc,expected,label):
   nonlocal count
   sender,relay=assoc;payload=('dynamic/'+label).encode()
   sender.sendto(b'\x00\x00\x00'+fixture.address(echoes[0].endpoint)+payload,relay)
   packet,source=sender.recvfrom(65535);assert source==relay;assert packet==b'\x00\x00\x00'+fixture.address(echoes[0].endpoint)+payload,(packet,echoes[0].endpoint)
   assert payload in echoes[expected].received,('wrong selected handler',label,expected,[e.received for e in echoes])
   assert sum(payload in echo.received for echo in echoes)==1,('duplicate/wrong echo delivery',label)
   count+=1
  def quiet(label):
   sender,relay=association();payload=('dynamic/'+label).encode();sender.settimeout(.2)
   sender.sendto(b'\x00\x00\x00'+fixture.address(echoes[0].endpoint)+payload,relay)
   try:sender.recvfrom(65535);raise AssertionError('missing routed tag fell back to default')
   except socket.timeout:pass
   assert all(payload not in echo.received for echo in echoes),label
  old=association();send(old,0,'seed-before-remove')
  api(go,api_port,'rmo','future');send(old,0,'seed-after-first-remove');quiet('missing-before-add')
  path=directory/'add.json';path.write_text(json.dumps({'outbounds':[outbound('future',echoes[1].endpoint)]}),encoding='utf-8');api(go,api_port,'ado',path)
  send(old,0,'seed-after-add');selected=association();send(selected,1,'future-before-remove')
  api(go,api_port,'rmo','future');send(selected,1,'future-after-remove');quiet('missing-after-remove')
  path.write_text(json.dumps({'outbounds':[outbound('future',echoes[2].endpoint)]}),encoding='utf-8');api(go,api_port,'ado',path)
  send(selected,1,'retired-after-replacement');new=association();send(new,2,'replacement');send(old,0,'seed-after-replacement')
  assert [len(e.received) for e in echoes]==[4,3,1]
  return {'engine':binary.name,'case':'udp_handler_add_remove_retained_links','associations':len(associations),'targets':3,'packets':count,'api_client':go.name,'mutations':4,'missing_tag_drops':2}

def main():
 parser=argparse.ArgumentParser(description="Actual removed/replaced UDP handler lifetime comparison")
 parser.add_argument('--go',type=Path,required=True);parser.add_argument('--reference-manifest',type=Path,required=True)
 parser.add_argument('--rust',type=Path);parser.add_argument('--go-only',action='store_true');args=parser.parse_args()
 udp_reference.reference(args.go,args.reference_manifest)
 engines=udp_reference.engines(args.go,args.rust,args.go_only)
 records=[]
 for engine,binary in engines:
  record=exercise(binary,args.go.resolve());record['engine']=engine;records.append(record)
  print(json.dumps(record),flush=True)
 udp_reference.complete(records,{'udp_handler_add_remove_retained_links'},{label for label,_ in engines},8,associations=5)
 for record in records:
  if record.get('mutations') != 4 or record.get('missing_tag_drops') != 2 or record.get('targets') != 3:
   raise ValueError('dynamic UDP evidence omitted a mutation, missing-tag drop, or target')
if __name__=='__main__':main()
