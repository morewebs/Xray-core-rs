"""Two separate actual Go/native Reno CLI records through bounded loss/delay.

Controller state is proved by the independent Reno oracle, not this exchange.
The established lossy CLI transport fixture is reused without editing its
existing16case BBR/Brutal coverage or the separate143case engine driver.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path

ROOT=next(p for p in Path(__file__).resolve().parents if (p/'rust/interop/udp_parity.py').is_file())
spec=importlib.util.spec_from_file_location('source_congestion_cli',ROOT/'rust/interop/hysteria_congestion_parity.py')
fixture=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixture)
fixture.STAGE=ROOT/'target/hysteria-reno-cli-proof'

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--go',type=Path,required=True);parser.add_argument('--rust',type=Path,required=True);args=parser.parse_args()
    go,native=args.go.resolve(),args.rust.resolve()
    manifest=json.loads((go.parent/'REFERENCE-INFO.json').read_text(encoding='utf-8'))
    assert manifest['reference_revision']==fixture.REFERENCE_REVISION
    assert go==Path(manifest['peers']['XRAY_GO_BINARY']['path']).resolve()
    assert hashlib.sha256(go.read_bytes()).hexdigest()==manifest['peers']['XRAY_GO_BINARY']['sha256']
    assert go!=native and hashlib.sha256(go.read_bytes()).hexdigest()!=hashlib.sha256(native.read_bytes()).hexdigest()
    case={'name':'source-reno','mode':'reno','profile':'standard','up':0,'down':0,'disable':False}
    rows=[]
    for direction in ['native-go','go-native']:
        row=fixture.run(case,direction,go,native);row['go_binary_sha256']=hashlib.sha256(go.read_bytes()).hexdigest();row['native_binary_sha256']=hashlib.sha256(native.read_bytes()).hexdigest();rows.append(row);print(json.dumps(row),flush=True)
    assert {(r['case'],r['direction']) for r in rows}=={('source-reno','native-go'),('source-reno','go-native')}
    (fixture.STAGE/'process-proof-summary.json').write_text(json.dumps(rows,indent=2)+'\n',encoding='utf-8')

if __name__=='__main__':main()
