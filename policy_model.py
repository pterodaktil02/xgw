"""Shared, deterministic policy model for Xray and the RouterOS compiler.
Local bypass is configurable; profile rules are ordered and disjoint by source.
"""
import ipaddress

LOCAL_DEFAULTS = (
    '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
    '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16', '224.0.0.0/3',
    '::/128', '::1/128', 'fc00::/7', 'fe80::/10', 'ff00::/8',
)
OUTS = {'direct', 'proxy', 'block'}
MATCHES = {'domain', 'ip', 'sourceIP', 'port', 'network', 'protocol'}
PROTOCOLS = {'http', 'tls', 'quic', 'bittorrent'}

class PolicyError(ValueError):
    pass

def require(ok, message):
    if not ok:
        raise PolicyError(message)

def network(value, *, ipv4=False):
    require(isinstance(value, str), 'CIDR must be a string')
    try:
        n = ipaddress.ip_network(value, strict=True)
    except ValueError:
        raise PolicyError('Use a valid IP or canonical CIDR') from None
    require(not ipv4 or n.version == 4, 'Managed profiles currently require IPv4')
    return n

def net_list(values, *, ipv4=False, allow_empty=True):
    require(isinstance(values, list) and (allow_empty or values), 'Expected a list of IP/CIDR')
    return [network(v, ipv4=ipv4) for v in values]

def collapse(values):
    return [str(n) for v in (4, 6) for n in ipaddress.collapse_addresses(n for n in values if n.version == v)]

def local_networks(policy):
    # Old policies stored additions to a fixed default set; preserve their meaning.
    if 'local_bypass' in policy:
        require('local_networks' not in policy, 'Use local_bypass or legacy local_networks, not both')
        nets = net_list(policy['local_bypass'])
    else:
        nets = [network(v) for v in LOCAL_DEFAULTS] + net_list(policy.get('local_networks', []))
    require(all(n.prefixlen > 0 for n in nets), 'A default route cannot be a local exception')
    merged = collapse(nets)
    require(not any(network(n).prefixlen == 0 for n in merged), 'Local exceptions cannot cover an entire address family')
    return merged

def service_default():
    # A new or unconfigured deployment never diverts clients implicitly.
    return {'mode':'off','clients':[]}


def service_settings(policy, profile_names=None):
    raw = policy.get('service',service_default())
    require(isinstance(raw,dict) and set(raw)=={'mode','clients'}, 'invalid service settings')
    require(raw['mode'] in ('off','selected','all'), 'invalid service mode')
    clients=raw['clients']
    require(isinstance(clients,list) and len(clients)<=256, 'up to 256 managed devices')
    result=[];used=[]
    for c in clients:
        require(isinstance(c,dict) and set(c)=={'name','network','enabled','profile'}, 'invalid managed device')
        name=c['name']
        require(isinstance(name,str) and 1<=len(name)<=80 and not any(ord(v)<32 or ord(v)==127 for v in name), 'invalid device name')
        n=network(c['network'],ipv4=True)
        require(n.prefixlen>=8 and not any(n.overlaps(v) for v in used), 'device networks must not overlap or cover IPv4')
        used.append(n)
        require(type(c['enabled']) is bool, 'invalid device enabled state')
        profile=c['profile']
        require(profile is None or (isinstance(profile,str) and 1<=len(profile)<=80 and (profile_names is None or profile in profile_names)), 'unknown assigned profile')
        result.append({'name':name,'network':str(n),'enabled':c['enabled'],'profile':profile})
    return {'mode':raw['mode'],'clients':result}

def service_scope(service):
    mode=service['mode']
    # Off is always safe; selected with no enabled clients cannot open the gate.
    selected=collapse([network(c['network'],ipv4=True) for c in service['clients'] if c['enabled']]) if mode=='selected' else []
    excluded=collapse([network(c['network'],ipv4=True) for c in service['clients'] if not c['enabled']]) if mode=='all' else []
    return {'mode':mode,'selected':selected,'excluded':excluded}

def editable_policy(policy):
    # Migrate on read/save without modifying the running Xray config.
    validate_policy(policy)
    result = dict(policy)
    result['local_bypass'] = local_networks(policy)
    result.pop('local_networks', None)
    result['service'] = service_settings(policy)
    return result

def check_rules(rules, profile=False):
    require(isinstance(rules, list), 'rules must be a list')
    for i, r in enumerate(rules, 1):
        require(isinstance(r, dict) and set(r).issubset(MATCHES | {'out','enabled','comment'}), f'rule {i}: invalid fields')
        require(r.get('out') in OUTS and bool(set(r) & MATCHES), f'rule {i}: missing match or invalid outbound')
        require(type(r.get('enabled',True)) is bool, f'rule {i}: invalid enabled flag')
        require(isinstance(r.get('comment',''),str) and len(r.get('comment','')) <= 200 and not any(ord(c)<32 or ord(c)==127 for c in r.get('comment','')), f'rule {i}: invalid comment')
        require(not profile or 'sourceIP' not in r, f'profile rule {i}: use profile sources, not sourceIP')
        for f in ('domain', 'ip', 'sourceIP'):
            if f in r:
                require(isinstance(r[f], list) and r[f] and all(isinstance(v, str) and v and not any(ord(c) < 32 or ord(c) == 127 for c in v) for v in r[f]), f'rule {i}: invalid {f}')
        if 'protocol' in r:
            protocols = r['protocol']
            require(isinstance(protocols, list) and protocols and
                    all(isinstance(v, str) and v in PROTOCOLS for v in protocols) and
                    len(set(protocols)) == len(protocols), f'rule {i}: invalid protocol')
        if 'port' in r:
            require(isinstance(r['port'], str) and r['port'], f'rule {i}: invalid port')
        if 'network' in r:
            require(r['network'] in ('tcp', 'udp', 'tcp,udp'), f'rule {i}: invalid network')
    return rules

def validate_policy(policy):
    require(isinstance(policy, dict), 'policy must be an object')
    require(set(policy).issubset({'default','strategy','expected','fallback','probe_url','probe_interval','sampling','timeout','rules','local_networks','local_bypass','profiles','service'}), 'unknown policy field')
    require(policy.get('default', 'proxy') in OUTS, 'invalid default route')
    local_networks(policy)
    check_rules(policy.get('rules', []))
    profiles = policy.get('profiles', [])
    require(isinstance(profiles, list) and len(profiles) <= 64, 'profiles must be a list (up to 64)')
    used, names = [], set()
    for p in profiles:
        require(isinstance(p, dict) and set(p) == {'name','sources','default','rules'}, 'profile must contain name, sources, default, rules')
        name = p['name']
        require(isinstance(name, str) and 1 <= len(name) <= 80 and not any(ord(c) < 32 or ord(c) == 127 for c in name) and name not in names, 'invalid or duplicate profile name')
        names.add(name)
        require(p['default'] in OUTS, 'invalid profile default route')
        nets = net_list(p['sources'], ipv4=True)
        for n in nets:
            require(n.prefixlen > 0, 'profile source cannot be 0.0.0.0/0')
            require(not any(n.overlaps(old) for old in used), 'overlapping profile source ranges')
            used.append(n)
        check_rules(p['rules'], profile=True)
    if 'service' in policy:
        service_settings(policy,names)
    return policy

def active_rules(rules):
    return [{k:v for k,v in r.items() if k not in ('enabled','comment')} for r in rules if r.get('enabled',True)]

def effective_profile(policy, client):
    validate_policy(policy)
    ip = ipaddress.IPv4Address(client)
    for p in policy.get('profiles', []):
        if any(ip in network(n, ipv4=True) for n in p['sources']):
            return p['name'], active_rules(p['rules']), p['default']
    return 'default', active_rules(policy.get('rules', [])), policy.get('default','proxy')

def ordered_rules(policy):
    """Independent profile rule lists, then the global/default list."""
    validate_policy(policy)
    local = local_networks(policy)
    if local:
        yield {'ip': local, 'out':'direct'}
    if 'service' in policy:
        profiles = {p['name']:p for p in policy.get('profiles',[])}
        for client in service_settings(policy)['clients']:
            if client['profile'] is None:
                continue
            p=profiles[client['profile']]
            sources=[client['network']]
            for r in active_rules(p['rules']):
                yield {**r,'sourceIP':sources}
            yield {'sourceIP':sources,'out':p['default']}
    for p in policy.get('profiles', []):
        sources = collapse(net_list(p['sources'], ipv4=True))
        if not sources:
            continue
        for r in active_rules(p['rules']):
            yield {**r, 'sourceIP': sources}
        yield {'sourceIP': sources, 'out': p['default']}
    yield from active_rules(policy.get('rules', []))
    yield {'out': policy.get('default','proxy')}
