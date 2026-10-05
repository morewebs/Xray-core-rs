"""Compare a production-import Reno engine with an explicit Go source oracle.

Independent helper binary, source/module hashes and module provenance are
verified. This does not build or mutate either implementation.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
from reno_trace_cases import cases

VERSION='v0.61.1-0.20260806010916-184d081eef3e'

def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--go-trace',type=Path,required=True)
    parser.add_argument('--go-provenance',type=Path,required=True)
    parser.add_argument('--native',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    manifest=json.loads(args.go_provenance.read_text(encoding='utf-8'))
    assert manifest['quic_version']=='quic-go@'+VERSION
    assert digest(args.go_trace)==manifest['go_binary_sha256']
    assert digest(args.go_trace)!=digest(args.native)
    build_info=subprocess.check_output(['go','version','-m',str(args.go_trace)],text=True)
    # The first line spells the invocation path; hashes pin the binary while
    # recorded toolchain/module/dependency metadata remain exact.
    assert build_info.splitlines()[0].rsplit(': ',1)[-1]==manifest['go_build_info'].splitlines()[0].rsplit(': ',1)[-1]
    assert build_info.splitlines()[1:]==manifest['go_build_info'].splitlines()[1:]
    assert 'github.com/apernet/quic-go/hysteria-reno-trace' in build_info
    assert 'github.com/apernet/quic-go\t'+VERSION in build_info
    for relative,sha in manifest['sources'].items():
        assert digest(Path(manifest['source_root'])/relative)==sha,relative
    for relative,sha in manifest['helper'].items():
        assert digest(Path(manifest['helper_root'])/relative)==sha,relative
    scenarios=cases()
    wire=''.join(json.dumps(value)+'\n' for _,value in scenarios)
    outputs=[]
    args.output.mkdir(parents=True,exist_ok=True)
    for label,binary in [('go',args.go_trace),('native',args.native)]:
        result=subprocess.run([str(binary)],input=wire,capture_output=True,text=True,check=True,timeout=30)
        (args.output/(label+'-states.jsonl')).write_text(result.stdout,encoding='utf-8')
        outputs.append([json.loads(line) for line in result.stdout.splitlines()])
    compared=0;mismatches=[]
    for (name,_),go,native in zip(scenarios,*outputs,strict=True):
        for index,(left,right) in enumerate(zip(go,native,strict=True)):
            assert left.keys()==right.keys()
            for field in left:
                compared+=1
                if left[field]!=right[field]:mismatches.append({'case':name,'event':index,'field':field,'go':left[field],'native':right[field]})
    report={'cases':len(scenarios),'events':sum(len(v['events']) for _,v in scenarios),'fields_compared':compared,'mismatches':len(mismatches),'go_binary_sha256':digest(args.go_trace),'native_binary_sha256':digest(args.native),'provenance_sha256':digest(args.go_provenance)}
    (args.output/'comparison-report.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    (args.output/'mismatches.json').write_text(json.dumps(mismatches,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(report),flush=True)
    assert not mismatches,mismatches[:10]

if __name__=='__main__':main()
