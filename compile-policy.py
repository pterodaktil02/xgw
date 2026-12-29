#!/usr/bin/env python3
"""Compile a private Xray candidate and a reviewable RSC for the existing XGW deployment."""
import argparse
import importlib.util
import json
import os
import sys
import tempfile
from pathlib import Path

from subscriptions import expand_sources, SubscriptionError
from router_policy import make_plan, configured_plan, scripts

spec = importlib.util.spec_from_file_location('xgw_generator', Path(__file__).with_name('make-config.py'))
gen = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gen)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--links', required=True)
    p.add_argument('--policy', required=True)
    p.add_argument('--output-dir', required=True, help='new directory, never overwrite a release')
    p.add_argument('--geoip', help=argparse.SUPPRESS)
    p.add_argument('--router-settings',help='explicit deployment target JSON (schema 5)')
    p.add_argument('--previous', help='previous manually confirmed router-plan.json')
    p.add_argument('--skip-insecure', action='store_true')
    p.add_argument('--max-offload', type=int, default=12000)
    a = p.parse_args()
    if a.geoip is not None:
        p.error('GeoIP stays inside Xray; remove --geoip')
    temp = None
    try:
        out = Path(a.output_dir).resolve()
        if out.exists() or not out.parent.is_dir():
            raise ValueError('Choose a new output directory with an existing parent')
        policy = json.loads(Path(a.policy).read_text(encoding='utf-8'))
        previous = json.loads(Path(a.previous).read_text(encoding='utf-8')) if a.previous else None
        if a.router_settings:
            if 'service' not in policy: policy['service']={'mode':'off','clients':[]}
            plan=configured_plan(policy,json.loads(Path(a.router_settings).read_text()),a.max_offload)
        else: plan = make_plan(policy, max_offload=a.max_offload)
        rsc = scripts(plan, previous)
        sources = [v.strip() for v in Path(a.links).read_text(encoding='utf-8-sig').splitlines() if v.strip() and not v.lstrip().startswith('#')]
        links, skipped, subs = expand_sources(sources)
        config = gen.build_config(links, policy, 'tproxy', skip_insecure=a.skip_insecure)
        # Stage a full generation privately; publish only when all files are written.
        temp = Path(tempfile.mkdtemp(prefix='.xgw-release-', dir=out.parent))
        gen.write_private(temp/'config-tproxy.json', config)
        gen.write_private(temp/'config-socks.json', gen.build_config(links, policy, 'socks', skip_insecure=a.skip_insecure))
        for name, text in rsc.items():
            (temp/name).write_text(text, encoding='utf-8')
        plan['config_sha256'] = __import__('hashlib').sha256((temp/'config-tproxy.json').read_bytes()).hexdigest()
        gen.write_private(temp/'router-plan.json', plan)
        gen.write_private(temp/'policy.snapshot.json', policy)
        os.rename(temp, out); temp=None
        nodes = sum(n['protocol'] in ('vless','hysteria') for n in config['outbounds'])
        print(f'Imported {subs} subscription(s); {nodes} encrypted VLESS/Hysteria2 node(s); excluded {len(links)-nodes} insecure node(s); skipped {skipped} unsupported.')
        print(f'Router plan: {len(plan["local_networks"])+len(plan["direct_networks"])} IPv4 networks; generation {plan["generation"]}.')
        if rsc:
            print('RouterOS update generated. NOT applied. Verify Xray candidate before any router changes.')
        else:
            print('No RouterOS changes compared to the supplied confirmed generation (or initial deployment).')
        for note in plan['notes']:
            print(note)
    except (gen.Invalid, SubscriptionError) as e:
        print(f'Validation error: {e}',file=sys.stderr); return 2
    except (OSError,ValueError,TypeError,KeyError):
        # No raw file contents or original exception with user-controlled URI.
        print('Cannot compile policy: check input files, profile/CIDR fields and output directory.',file=sys.stderr); return 2
    finally:
        if temp is not None:
            import shutil
            shutil.rmtree(temp, ignore_errors=True)
    return 0

if __name__ == '__main__':
    sys.exit(main())
