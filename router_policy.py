"""Conservative RouterOS offload for explicitly configured targets.
No router credentials, no API calls. Only the exact XGW-TEST gate and an
owned sub-rule/list are touched. Gate stays disabled during configuration.
"""
import hashlib
import ipaddress
import json
import re
from policy_model import collapse, effective_profile, local_networks, network, validate_policy, service_settings, service_scope

PILOT_CLIENT = '192.168.88.10'


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()).hexdigest()


def router_settings(value):
    """Explicit deployment target; no executable RouterOS text accepted."""
    keys={'lan_interface','container_bridge','container_name'}
    if not isinstance(value,dict) or set(value)!=keys:
        raise ValueError('router settings: lan_interface, container_bridge, container_name required')
    if any(not isinstance(v,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,62}',v) for v in value.values()):
        raise ValueError('invalid router interface/container name')
    if value['lan_interface']==value['container_bridge']:
        raise ValueError('LAN and container bridge must differ')
    return dict(value)


def render_target(text, target=None):
    if target is None: return text
    t=router_settings(target)
    # Replace only specific literal selectors in our templates, never user data.
    pattern=r'(?P<key>(?:in-interface|out-interface|interface|name)=)(?P<value>"bridge"|"xgw-pilot"|bridge-xgw|bridge)(?![A-Za-z0-9_.-])'
    mapping={'bridge':t['lan_interface'],'bridge-xgw':t['container_bridge'],'xgw-pilot':t['container_name']}
    return re.sub(pattern, lambda m:m['key']+'"'+mapping[m['value'].strip('"')]+'"',text)


def configured_plan(policy,target,max_offload=12000):
    t=router_settings(target)
    if 'service' not in policy: policy={**policy,'service':{'mode':'off','clients':[]}}
    p=make_plan(policy,max_offload=max_offload)
    p.update(schema=5,target='xgw-configured',client='0.0.0.0',router=t)
    p['generation']=generation(p['local_networks'],[],p['scope'],t)
    p['notes']=['Only local IPv4 bypass is offloaded; public routing stays inside Xray.',
                'LAN target: '+t['lan_interface']+'. Gate remains disabled until manual activation.']
    return p


def make_plan(policy, client=PILOT_CLIENT, max_offload=12000):
    if client != PILOT_CLIENT:
        raise ValueError('Legacy plan target mismatch; use explicit router settings')
    if type(max_offload) is not int or not 1 <= max_offload <= 20000:
        raise ValueError('max-offload must be 1..20000')
    validate_policy(policy)
    if 'service' in policy:
        service=service_settings(policy)
        scope=service_scope(service)
        local_cidrs=collapse([network(v) for v in local_networks(policy) if network(v).version==4])
        if len(local_cidrs)>max_offload: raise ValueError('local exceptions exceed offload limit')
        # Public direct rules are not offloaded across clients with potentially different profiles.
        return {'schema':4,'target':'rb5009-existing-pilot','client':client,'profile':'multiple',
                'policy_sha256':digest(policy),'geoip_sha256':None,'local_networks':local_cidrs,'direct_networks':[],
                'service':service,'scope':scope,'generation':generation(local_cidrs,[],scope),
                'notes':['Only local IPv4 bypass is offloaded; individual public routing stays inside Xray.',
                         'LAN target: bridge only. Gate remains disabled until manual activation.']}
    name, rules, default = effective_profile(policy, client)
    # Schema 3 owns the full local set, not just additions to XGW-LOCAL.
    local = [network(v) for v in local_networks(policy) if network(v).version == 4]
    nets = []
    leading = []
    for i, rule in enumerate(rules, 1):
        if rule['out'] != 'direct':
            break
        leading.append((i, rule))
    notes = []
    if len(collapse(local)) > max_offload:
        raise ValueError('local exceptions exceed offload limit')
    if len(leading) == len(rules) and default == 'direct':
        nets = [network('0.0.0.0/0')]
        notes.append('All outcomes direct: bypass all IPv4 for this pilot client.')
    else:
        for i, rule in leading:
            if set(rule) != {'ip', 'out'}:
                notes.append(f'Rule {i}: additional/domain conditions kept in Xray.')
                continue
            candidate = []
            unresolved = False
            for value in rule['ip']:
                # Geodata is updated independently inside Xray; never export
                # any database-derived addresses, even a small category.
                try:
                    n = ipaddress.ip_network(value, strict=True)
                except ValueError:
                    unresolved = True
                    continue
                if n.version == 4:
                    candidate.append(n)
            merged = collapse([*nets, *candidate])
            if len(merged) + len(collapse(local)) > max_offload:
                notes.append(f'Rule {i}: offload exceeds limit, kept in Xray.')
                continue
            nets = [network(v) for v in merged]
            if unresolved:
                notes.append(f'Rule {i}: GeoIP/other symbolic IP sets remain in Xray.')
            if candidate:
                notes.append(f'Rule {i}: safe IPv4 subset offloaded.')
        if len(leading) != len(rules):
            notes.append(f'Rule {len(leading)+1} and later: kept in Xray to preserve first-match order.')
    local_cidrs, direct_cidrs = collapse(local), collapse(nets)
    return {'schema':3, 'target':'rb5009-existing-pilot', 'client':client,
            'profile':name, 'policy_sha256':digest(policy), 'geoip_sha256':None,
            'local_networks':local_cidrs, 'direct_networks':direct_cidrs,
            'generation':generation(local_cidrs, direct_cidrs), 'notes':notes}


def generation(local, direct, scope=None, target=None):
    data={'client':PILOT_CLIENT,'local_networks':local,'direct_networks':direct}
    if scope is not None: data['scope']=scope
    if target is not None: data.update(client='0.0.0.0',router=router_settings(target))
    return digest(data)[:16]


def empty_plan():
    return {'schema':2,'target':'rb5009-existing-pilot','client':PILOT_CLIENT,
            'local_networks':[], 'direct_networks':[], 'generation':generation([],[])}


def validate_plan(plan):
    if not isinstance(plan,dict) or plan.get('schema') not in (2,3,4,5):
        raise ValueError('invalid router plan schema')
    target=None
    if plan['schema']==5:
        target=router_settings(plan.get('router'))
        if plan.get('client')!='0.0.0.0' or plan.get('target')!='xgw-configured':
            raise ValueError('invalid configured target')
    elif plan.get('client')!=PILOT_CLIENT or plan.get('target')!='rb5009-existing-pilot':
        raise ValueError('previous plan does not match the existing pilot')
    for key in ('local_networks','direct_networks'):
        raw = plan.get(key)
        if not isinstance(raw, list) or len(raw)>20000 or collapse([network(v, ipv4=True) for v in raw]) != raw:
            raise ValueError('invalid previous network plan')
    if '0.0.0.0/0' in plan['local_networks']:
        raise ValueError('invalid local default route')
    scope=None
    if plan['schema']>=4:
        scope=service_scope(service_settings({'service':plan.get('service')}))
        if plan.get('scope')!=scope or plan['direct_networks']:
            raise ValueError('invalid multi-client plan')
    if plan.get('generation') != generation(plan['local_networks'], plan['direct_networks'],scope,target):
        raise ValueError('invalid previous generation')
    return plan


def preamble():
    # Use exact matches, not a heuristic based on numeric print indices.
    return ['{',
            '  :local xgwGate [/ip firewall mangle find where comment="XGW-TEST gate" and chain=prerouting and action=jump and jump-target=xgw-test and in-interface=bridge]',
            '  :if ([:len $xgwGate] != 1) do={ :error "XGW: expected existing pilot gate" }']


def prepare_rsc():
    return '\n'.join(preamble()+[
        '  /ip firewall mangle disable $xgwGate',
        '  :local xgwClean false',
        '  :local xgwPending [:toarray ""]',
        '  :for xgwTry from=1 to=3 do={',
        '    :if (!$xgwClean) do={',
        '      :onerror xgwCleanError in={',
        '        :set xgwPending [/ip firewall connection find where connection-mark="xgw-test"]',
        '        :foreach xgwID in=$xgwPending do={',
        '          :do { /ip firewall connection remove $xgwID } on-error={}',
        '        }',
        '        :set xgwPending [/ip firewall connection find where connection-mark="xgw-test"]',
        '        :if ([:len $xgwPending] = 0) do={ :set xgwClean true }',
        '      } do={}',
        '      :if (!$xgwClean) do={ :delay 200ms }',
        '    }',
        '  }',
        '  :if (!$xgwClean) do={ :error "XGW: conntrack cleanup incomplete; gate disabled" }',
        '  :log warning "XGW: pilot diversion disabled for policy update"', '}', ''])


def names_for(kind, nets):
    return 'XGW-POLICY-' + kind + '-' + digest(nets)[:12]


def list_lines(kind, nets):
    # Immutable content-addressed lists. Fail on unexpected/duplicate entries.
    list_name = names_for(kind,nets)
    lines = [f'  :set xgwList "{list_name}"', '  :set xgwMatched 0']
    for start in range(0,len(nets),64):
        items = ';'.join('"'+v+'"' for v in nets[start:start+64])
        lines += [f'  :foreach xgwNet in={{{items}}} do={{',
            '    :local xgwTag ("XGW-POLICY:" . $xgwList . ":" . $xgwNet)',
            '    :local xgwItem [/ip firewall address-list find where list=$xgwList and comment=$xgwTag]',
            '    :if ([:len $xgwItem] > 1) do={ :error "XGW: duplicate address-list item" }',
            '    :if ([:len $xgwItem] = 0) do={',
            '      /ip firewall address-list add list=$xgwList address=$xgwNet comment=$xgwTag',
            '    } else={',
            '      :local xgwFound [:tostr [/ip firewall address-list get $xgwItem address]]',
            '      :local xgwBare $xgwNet',
            '      :if ([:pick $xgwNet ([:len $xgwNet] - 3) [:len $xgwNet]] = "/32") do={ :set xgwBare [:pick $xgwNet 0 ([:len $xgwNet] - 3)] }',
            '      :if (($xgwFound != $xgwNet) && ($xgwFound != $xgwBare)) do={ :error "XGW: address-list item mismatch" }',
            '      :if ([/ip firewall address-list get $xgwItem disabled] = true) do={ :error "XGW: disabled address-list item" }',
            '    }',
            '    :set xgwMatched ($xgwMatched + 1)',
            '  }']
    lines += ['  :if ([:len [/ip firewall address-list find where list=$xgwList]] != $xgwMatched) do={ :error "XGW: unexpected address-list entries" }']
    return lines


def apply_rsc(plan, update_scope=False):
    validate_plan(plan)
    lines = preamble() + [
        '  :if ([/ip firewall mangle get $xgwGate disabled] != true) do={ :error "XGW: disable pilot gate first" }',
        '  :local xgwAnchor [/ip firewall mangle find where chain=xgw-test and action=mark-connection and protocol=tcp and new-connection-mark=xgw-test]',
        '  :if ([:len $xgwAnchor] != 1) do={ :error "XGW: expected TCP mark anchor" }',
        '  :local xgwLegacy [/ip firewall mangle find where chain=xgw-test and action=accept and dst-address-list=XGW-LOCAL]',
        '  :if ([:len $xgwLegacy] != 1) do={ :error "XGW: expected existing pilot local rule" }',
        '  :local xgwList ""', '  :local xgwMatched 0', '  :local xgwRule',
    ]
    update_scope=update_scope or plan['schema']>=4
    if update_scope:
        lines += filter_anchors()
    # Local networks apply for all protocols. Public IP offload only for
    # TCP/UDP, matching the transparent gateway scope, never changing ICMP PBR.
    specs = [('local', '', plan['local_networks']),
             ('direct', 'tcp', plan['direct_networks']),
             ('direct', 'udp', plan['direct_networks'])]
    for kind, proto, nets in specs:
        comment = 'XGW-POLICY ' + kind + (' '+proto if proto else '')
        lines += [f'  :set xgwRule [/ip firewall mangle find where comment="{comment}"]',
            '  :if ([:len $xgwRule] > 1) do={ :error "XGW: duplicate owned rule" }',
            '  :if ([:len $xgwRule] = 1) do={',
            '    :if (([/ip firewall mangle get $xgwRule chain] != "xgw-test") || ([/ip firewall mangle get $xgwRule action] != "accept")) do={ :error "XGW: conflicting owned rule" }',
            '  }']
    # Stage lists first, while gate is disabled. Switching three owned rules is
    # safe because traffic cannot enter the chain during manual application.
    for kind, nets in (('local',plan['local_networks']),('direct',plan['direct_networks'])):
        if nets:
            lines += list_lines(kind,nets)
    for kind, proto, nets in specs:
        comment = 'XGW-POLICY ' + kind + (' '+proto if proto else '')
        lines += [f'  :set xgwRule [/ip firewall mangle find where comment="{comment}"]']
        if not nets:
            lines += ['  :if ([:len $xgwRule] = 1) do={ /ip firewall mangle disable $xgwRule }']
            continue
        listname = names_for(kind,nets)
        protocol = ' protocol='+proto if proto else ''
        lines += [f'  :set xgwList "{listname}"',
                  '  :if ([:len $xgwRule] = 0) do={',
                  f'    /ip firewall mangle add chain=xgw-test action=accept{protocol} dst-address-list=$xgwList comment="{comment}" place-before=$xgwAnchor',
                  '  } else={',
                  f'    /ip firewall mangle set $xgwRule{protocol} dst-address-list=$xgwList disabled=no',
                  '    /ip firewall mangle move $xgwRule destination=$xgwAnchor',
                  '  }']
    # The original list and its rule are retained for schema-2 rollback.
    # Do this last, only after the new lists and owned rules are in place.
    lines += ['  /ip firewall mangle ' + ('disable' if plan['schema']>=3 else 'enable') + ' $xgwLegacy']
    if update_scope:
        lines += scope_lines(plan)
    lines += ['  :log info "XGW: policy installed; pilot gate remains disabled"', '}', '']
    return '\n'.join(lines)


def filter_anchors():
    # Only widen the existing marked-client/return path, never WAN access.
    return [
        '  :local xgwClient [/ip firewall filter find where comment="XGW-TEST client" and chain=forward and action=accept and in-interface=bridge and out-interface=bridge-xgw and connection-mark=xgw-test]',
        '  :local xgwReturn [/ip firewall filter find where comment="XGW-TEST return" and chain=forward and action=accept and in-interface=bridge-xgw and out-interface=bridge and connection-mark=xgw-test]',
        '  :local xgwTLS [/ip firewall filter find where comment="XGW-TEST preserve TLS block" and chain=forward and action=drop and in-interface=bridge and out-interface=bridge-xgw and protocol=tcp and dst-port=443]',
        '  :if (([:len $xgwClient] != 1) || ([:len $xgwReturn] != 1) || ([:len $xgwTLS] != 1)) do={ :error "XGW: expected existing pilot filter anchors" }',
    ]

def scope_match(plan):
    # Return the exact source-address and list matcher to be installed.
    if plan['schema']<4 or plan['scope']['mode']=='off':
        return plan['client']+'/32','',None,[]
    scope=plan['scope']
    if scope['mode']=='selected':
        if not scope['selected']: return plan['client']+'/32','',None,[]
        return '0.0.0.0/0',names_for('clients',scope['selected']),'clients',scope['selected']
    if scope['excluded']:
        return '0.0.0.0/0','!'+names_for('excluded',scope['excluded']),'excluded',scope['excluded']
    return '0.0.0.0/0','',None,[]

def scope_lines(plan):
    address,matcher,kind,nets=scope_match(plan)
    lines=list_lines(kind,nets) if kind else []
    lines += [
        f'  /ip firewall mangle set $xgwGate src-address={address} src-address-list="{matcher}" disabled=yes',
        f'  /ip firewall filter set $xgwClient src-address={address} src-address-list="{matcher}"',
        f'  /ip firewall filter set $xgwReturn dst-address={address} dst-address-list="{matcher}"',
        f'  /ip firewall filter set $xgwTLS src-address={address} src-address-list="{matcher}"',
    ]
    return lines

def enabled_plan(plan):
    return plan['schema']>=4 and (plan['scope']['mode']=='all' or
        (plan['scope']['mode']=='selected' and bool(plan['scope']['selected'])))

def enable_rsc(plan):
    validate_plan(plan)
    if not enabled_plan(plan):raise ValueError('no enabled clients')
    address,matcher,_,_=scope_match(plan)
    lines=preamble()+filter_anchors()+[
        '  :local xgwContainer [/container find where name="xgw-pilot"]',
        '  :if ([:len $xgwContainer] != 1) do={ :error "XGW: expected running pilot container" }',
        '  :if ([/container get $xgwContainer running] != true) do={ :error "XGW: container not running" }',
        # Validate source lists rather than enabling a gate for a different scope.
        f'  :if ([:tostr [/ip firewall mangle get $xgwGate src-address-list]] != "{matcher}") do={{ :error "XGW: gate scope mismatch" }}',
        f'  :if ([:tostr [/ip firewall filter get $xgwClient src-address-list]] != "{matcher}") do={{ :error "XGW: client scope mismatch" }}',
        f'  :if ([:tostr [/ip firewall filter get $xgwReturn dst-address-list]] != "{matcher}") do={{ :error "XGW: return scope mismatch" }}',
        '  :log warning "XGW: manual activation; Xray readiness must be checked first"',
        '  /ip firewall mangle enable $xgwGate','}', '']
    # Verify the generated scope and policy are installed before activation.
    checks=[]
    for menu,rule,field in (('mangle','xgwGate','src-address'),('filter','xgwClient','src-address'),
                            ('filter','xgwReturn','dst-address'),('filter','xgwTLS','src-address')):
        value=f'[:tostr [/ip firewall {menu} get ${rule} {field}]]'
        checks.append(f'  :if (({value} != "0.0.0.0/0") && ({value} != "")) do={{ :error "XGW: address scope mismatch" }}')
    checks += [
        f'  :if ([:tostr [/ip firewall filter get $xgwTLS src-address-list]] != "{matcher}") do={{ :error "XGW: TLS scope mismatch" }}',
        '  :local xgwLegacy [/ip firewall mangle find where chain=xgw-test and action=accept and dst-address-list=XGW-LOCAL]',
        '  :if ([:len $xgwLegacy] != 1) do={ :error "XGW: expected legacy local rule" }',
        '  :if ([/ip firewall mangle get $xgwLegacy disabled] != true) do={ :error "XGW: legacy local rule still enabled" }',
    ]
    checks += ['  :local xgwCheck']
    for kind,proto,nets in (('local','',plan['local_networks']),('direct','tcp',[]),('direct','udp',[])):
        comment='XGW-POLICY '+kind+(' '+proto if proto else '')
        checks.append(f'  :set xgwCheck [/ip firewall mangle find where comment="{comment}" and chain=xgw-test and action=accept]')
        # The local rule is optional if the list is explicitly empty.
        if nets:
            checks += [
                '  :if ([:len $xgwCheck] != 1) do={ :error "XGW: missing local policy" }',
                f'  :if (([/ip firewall mangle get $xgwCheck disabled] = true) || ([:tostr [/ip firewall mangle get $xgwCheck dst-address-list]] != "{names_for(kind,nets)}")) do={{ :error "XGW: wrong local generation" }}'
            ]
        else:
            checks += [
                '  :if ([:len $xgwCheck] > 1) do={ :error "XGW: duplicate policy rule" }',
                '  :if ([:len $xgwCheck] = 1) do={ :if ([/ip firewall mangle get $xgwCheck disabled] != true) do={ :error "XGW: stale bypass rule" } }'
            ]
    lines[-4:-4]=checks
    return '\n'.join(lines)

def gate_status_rsc():
    return '\n'.join(preamble()+[
        '  :put ("XGW-STATUS|" . [:tostr [/ip firewall mangle get $xgwGate disabled]])',
        '  :put "XGW-TRUNCATED"',
        '  :put "XGW-END"', '}', ''])

def status_rsc():
    # Report unique IPv4 clients, not individual flows or ports. Conntrack
    # entries can disappear between find/get; a bad row must not hide gate status.
    return '\n'.join(preamble()+[
        '  :put ("XGW-STATUS|" . [:tostr [/ip firewall mangle get $xgwGate disabled]])',
        '  :local xgwCount 0',
        '  :local xgwBad 0',
        '  :local xgwTruncated false',
        '  :local xgwSeen [:toarray ""]',
        '  :local xgwFlows [:toarray ""]',
        '  :local xgwScanOK false',
        '  :for xgwAttempt from=1 to=3 do={',
        '    :if (!$xgwScanOK) do={',
        '      :onerror xgwScanError in={',
        '        :set xgwFlows [/ip firewall connection find where connection-mark="xgw-test"]',
        '        :set xgwScanOK true',
        '      } do={ :delay 200ms }',
        '    }',
        '  }',
        '  :if (!$xgwScanOK) do={ :set xgwTruncated true }',
        '  :foreach xgwFlow in=$xgwFlows do={',
        '    :if ($xgwCount < 8192) do={',
        '      :do {',
        '        :local xgwRaw [:tostr [/ip firewall connection get $xgwFlow src-address]]',
        '        :local xgwSep [:find $xgwRaw ":"]',
        '        :if ([:typeof $xgwSep] = "num") do={ :set xgwRaw [:pick $xgwRaw 0 $xgwSep] }',
        '        :local xgwIP [:toip $xgwRaw]',
        '        :if ([:typeof $xgwIP] = "ip") do={',
        '          :local xgwKey [:tostr $xgwIP]',
        '          :if (($xgwSeen->$xgwKey) != true) do={',
        '            :if ([:len $xgwSeen] < 512) do={ :set ($xgwSeen->$xgwKey) true } else={ :set xgwTruncated true }',
        '          }',
        '        } else={ :set xgwBad ($xgwBad + 1) }',
        '      } on-error={ :set xgwBad ($xgwBad + 1) }',
        '    } else={ :set xgwTruncated true }',
        '    :set xgwCount ($xgwCount + 1)',
        '  }',
        '  :foreach xgwKey,xgwValue in=$xgwSeen do={ :put ("XGW-CLIENT|" . $xgwKey) }',
        '  :if ($xgwTruncated = true) do={ :put "XGW-TRUNCATED" }',
        '  :if ($xgwBad > 0) do={ :put ("XGW-SKIPPED|" . $xgwBad) }',
        '  :put "XGW-END"', '}', ''])

def devices_rsc():
    # A read-only LAN inventory. Never include guest interfaces, WAN or VPN.
    # DHCP supplies registered hostnames; ARP also covers static addresses.
    return '\n'.join([
        '{',
        '  :put "XGW-DEVICES-BEGIN"',
        '  :local xgwCount 0',
        '  :foreach xgwServer in=[/ip dhcp-server find where interface="bridge"] do={',
        '    :local xgwName [/ip dhcp-server get $xgwServer name]',
        '    :foreach xgwLease in=[/ip dhcp-server lease find where status="bound" and active-server=$xgwName] do={',
        '      :if ($xgwCount < 512) do={',
        '        :do {',
        '          :local xgwKind "DHCP-D"; :if ([/ip dhcp-server lease get $xgwLease dynamic] = false) do={ :set xgwKind "DHCP-S" }',
        '          :local xgwHost ""; :do { :set xgwHost [:tostr [/ip dhcp-server lease get $xgwLease host-name]] } on-error={}',
        '          :local xgwComment ""; :do { :set xgwComment [:tostr [/ip dhcp-server lease get $xgwLease comment]] } on-error={}',
        '          :local xgwH ""; :local xgwC ""',
        '          :if ([:len $xgwHost] > 0) do={ :set xgwH [:convert [:pick $xgwHost 0 120] from=raw to=base64] }',
        '          :if ([:len $xgwComment] > 0) do={ :set xgwC [:convert [:pick $xgwComment 0 240] from=raw to=base64] }',
        '          :put ("XGW-DEVICE|" . $xgwKind . "|" . [/ip dhcp-server lease get $xgwLease active-address] . "|" . [/ip dhcp-server lease get $xgwLease active-mac-address] . "|" . $xgwH . "|" . $xgwC)',
        '        } on-error={}',
        '      }',
        '      :set xgwCount ($xgwCount + 1)',
        '    }',
        '  }',
        '  :foreach xgwArp in=[/ip arp find where interface="bridge"] do={',
        '    :if ($xgwCount < 512) do={',
        '      :do {',
        '        :local xgwMac [/ip arp get $xgwArp mac-address]',
        '        :if (([:len [:tostr $xgwMac]] > 0) && ([:tostr $xgwMac] != "00:00:00:00:00:00")) do={',
        '          :local xgwComment ""; :do { :set xgwComment [:tostr [/ip arp get $xgwArp comment]] } on-error={}; :local xgwC ""',
        '          :if ([:len $xgwComment] > 0) do={ :set xgwC [:convert [:pick $xgwComment 0 240] from=raw to=base64] }',
        '          :put ("XGW-DEVICE|ARP-V2|" . [/ip arp get $xgwArp address] . "|" . $xgwMac . "||" . $xgwC)',
        '        }',
        '      } on-error={}',
        '    }',
        '    :set xgwCount ($xgwCount + 1)',
        '  }',
        '  :if ($xgwCount > 512) do={ :put "XGW-DEVICES-TRUNCATED" }',
        '  :put "XGW-DEVICES-END"',
        '}', ''])


def scripts(plan, previous=None):
    validate_plan(plan)
    target=plan.get('router')
    initial=previous is None
    if previous is None:
        previous=configured_plan({'local_bypass':[],'service':{'mode':'off','clients':[]}},target) if target else empty_plan()
    else:
        validate_plan(previous)
        if previous.get('router')!=target:
            raise ValueError('router target changed; use a fresh state or explicitly re-bootstrap the target')
    same=plan['schema']==previous['schema'] and plan['generation']==previous['generation']
    # Initial configured deployment must stage even an empty/off policy.
    if target and initial: same=False
    result={}
    if not same:
        scope_changed=plan['schema']>=4 or previous['schema']>=4
        result={'router-prepare.rsc':prepare_rsc(),'router-policy.rsc':apply_rsc(plan,scope_changed),
                'router-rollback.rsc':apply_rsc(previous,scope_changed)}
    if plan['schema']>=4:
        result.update({'router-disable.rsc':prepare_rsc(),'router-status.rsc':status_rsc()})
        if enabled_plan(plan): result['router-enable.rsc']=enable_rsc(plan)
    # Retain previous generation for rollback until owner explicitly cleans it.
    # No automatic deletion; cleanup script is intentionally not emitted until
    # live review of references (disabled matcher semantics vary by ROS version).
    return {name:render_target(text,target) for name,text in result.items()}

# First-run wizard runs after the container network and isolated management
# path have been provisioned. It never changes an existing diversion.
def bootstrap_inventory():
    return [
        '  :local xgwOut [/ip firewall filter find where comment="XGW-PILOT forward drop" and chain=forward and action=drop and in-interface=bridge-xgw]',
        '  :local xgwIn [/ip firewall filter find where comment="XGW-PILOT inbound drop" and chain=forward and action=drop and out-interface=bridge-xgw]',
        '  :local xgwBypass [/ip firewall mangle find where comment="XGW-PILOT bypass PBR" and chain=prerouting and action=accept and in-interface=bridge-xgw]',
        '  :local xgwPanel [/ip firewall mangle find where comment="XGW-PILOT panel bypass PBR" and chain=prerouting and action=accept and in-interface=bridge]',
        '  :local xgwCT [/container find where name="xgw-pilot"]',
        '  :local xgwBase (([:len $xgwOut] = 1) && ([:len $xgwIn] = 1) && ([:len $xgwBypass] = 1) && ([:len $xgwPanel] = 1) && ([:len $xgwCT] = 1))',
        '  :local xgwGate [/ip firewall mangle find where comment="XGW-TEST gate" and chain=prerouting and action=jump and jump-target=xgw-test and in-interface=bridge]',
        '  :local xgwTable [/routing table find where name="to-xgw"]',
        '  :local xgwRoute [/ip route find where routing-table=to-xgw and comment="XGW-TEST default" and dst-address=0.0.0.0/0]',
        '  :local xgwChain [/ip firewall mangle find where chain=xgw-test]',
        '  :local xgwClient [/ip firewall filter find where comment="XGW-TEST client" and chain=forward and action=accept and in-interface=bridge and out-interface=bridge-xgw and connection-mark=xgw-test]',
        '  :local xgwReturn [/ip firewall filter find where comment="XGW-TEST return" and chain=forward and action=accept and in-interface=bridge-xgw and out-interface=bridge and connection-mark=xgw-test]',
        '  :local xgwTLS [/ip firewall filter find where comment="XGW-TEST preserve TLS block" and chain=forward and action=drop and in-interface=bridge and out-interface=bridge-xgw and protocol=tcp and dst-port=443]',
        '  :local xgwLegacy [/ip firewall mangle find where chain=xgw-test and action=accept and dst-address-list=XGW-LOCAL]',
        '  :local xgwTCP [/ip firewall mangle find where chain=xgw-test and action=mark-connection and protocol=tcp and new-connection-mark=xgw-test]',
        '  :local xgwWatch [/system scheduler find where name="XGW-TEST-watchdog"]',
        '  :local xgwScript [/system script find where name="XGW-TEST-fail-open"]',
        '  :local xgwTaken ([:len [/ip firewall mangle find where comment="XGW-TEST gate" or chain=xgw-test or jump-target=xgw-test]] + [:len $xgwTable] + [:len [/ip firewall filter find where comment~"^XGW-TEST"]] + [:len $xgwWatch] + [:len $xgwScript])',
        '  :local xgwReady (([:len $xgwGate] = 1) && ([:len $xgwTable] = 1) && ([:len $xgwRoute] = 1) && ([:len $xgwClient] = 1) && ([:len $xgwReturn] = 1) && ([:len $xgwTLS] = 1) && ([:len $xgwLegacy] = 1) && ([:len $xgwTCP] = 1) && ([:len $xgwWatch] = 1) && ([:len $xgwScript] = 1))',
    ]


def bootstrap_check_rsc(step=1):
    if step not in (1, 2):
        raise ValueError('invalid bootstrap step')
    return '\n'.join(['{']+bootstrap_inventory()+[
        f'  :put "XGW-BOOTSTRAP-STEP|{step}"',
        '  :local xgwState "PARTIAL"',
        '  :if (!$xgwBase) do={ :set xgwState "BASE-MISSING" } else={',
        '    :if ($xgwTaken = 0) do={ :set xgwState "EMPTY" }',
        '    :if ($xgwReady) do={',
        '      :if ([/ip firewall mangle get $xgwGate disabled] = true) do={ :set xgwState "READY" } else={ :set xgwState "ACTIVE" }',
        '    }',
        '  }',
        '  :put ("XGW-BOOTSTRAP|" . $xgwState)',
        '  :put ("XGW-BASE|out=" . [:len $xgwOut] . "|in=" . [:len $xgwIn] . "|bypass=" . [:len $xgwBypass] . "|panel=" . [:len $xgwPanel] . "|container=" . [:len $xgwCT])',
        '  :put ("XGW-ANCHORS|gate=" . [:len $xgwGate] . "|route=" . [:len $xgwRoute] . "|chain=" . [:len $xgwChain] . "|client=" . [:len $xgwClient] . "|return=" . [:len $xgwReturn] . "|watch=" . [:len $xgwWatch])',
        '  :put "XGW-BOOTSTRAP-END"', '}', ''])


def _bootstrap_install_rsc():
    # The browser substitutes a validated IPv4 address for __XGW_IP__.
    # Require the known base isolation rules; do not graft arbitrary firewall.
    return '\n'.join(['{']+bootstrap_inventory()+[
        '  :if (!$xgwBase) do={ :error "XGW: missing base isolation anchors" }',
        '  :if ($xgwTaken != 0) do={ :error "XGW: existing or partial installation; inspect first" }',
        '  :if ([/container get $xgwCT running] != true) do={ :error "XGW: container not running" }',
        '  :local xgwIP "__XGW_IP__"',
        '  :local xgwIF [/container get $xgwCT interface]',
        '  :local xgwVeth [/interface veth find where name=$xgwIF]',
        '  :if ([:len $xgwVeth] != 1) do={ :error "XGW: expected veth" }',
        '  :local xgwAddr [:tostr [/interface veth get $xgwVeth address]]',
        '  :if ([:pick $xgwAddr 0 [:find $xgwAddr "/"]] != $xgwIP) do={ :error "XGW: container IP mismatch" }',
        '  :local xgwBefore ""',
        '  :foreach xgwID in=[/ip firewall mangle find where chain=prerouting] do={',
        '    :if (([:len [:tostr $xgwBefore]] = 0) && ([:pick [:tostr [/ip firewall mangle get $xgwID comment]] 0 3] != "XGW")) do={ :set xgwBefore $xgwID }',
        '  }',
        '  /routing table add fib name=to-xgw',
        '  /ip route add dst-address=0.0.0.0/0 gateway=($xgwIP . "@main") routing-table=to-xgw comment="XGW-TEST default"',
        '  /ip firewall mangle add chain=xgw-test action=return connection-nat-state=dstnat',
        '  /ip firewall mangle add chain=xgw-test action=accept dst-address-type=local',
        '  /ip firewall mangle add chain=xgw-test action=accept dst-address-list=XGW-LOCAL disabled=yes',
        '  /ip firewall mangle add chain=xgw-test action=mark-connection new-connection-mark=xgw-test passthrough=yes connection-state=new protocol=tcp connection-mark=no-mark',
        '  /ip firewall mangle add chain=xgw-test action=mark-connection new-connection-mark=xgw-test passthrough=yes connection-state=new protocol=udp connection-mark=no-mark',
        '  /ip firewall mangle add chain=xgw-test action=mark-routing new-routing-mark=to-xgw passthrough=no connection-mark=xgw-test',
        '  /ip firewall mangle add chain=xgw-test action=return',
        '  :if ([:len [:tostr $xgwBefore]] > 0) do={',
        '    /ip firewall mangle add chain=prerouting action=jump jump-target=xgw-test in-interface=bridge disabled=yes comment="XGW-TEST gate" place-before=$xgwBefore',
        '  } else={',
        '    /ip firewall mangle add chain=prerouting action=jump jump-target=xgw-test in-interface=bridge disabled=yes comment="XGW-TEST gate"',
        '  }',
        '  /ip firewall filter add chain=forward action=accept connection-state=established,related connection-mark=xgw-test in-interface=bridge-xgw out-interface=bridge comment="XGW-TEST return" place-before=$xgwOut',
        '  /ip firewall filter add chain=forward action=drop protocol=tcp in-interface=bridge out-interface=bridge-xgw dst-port=443 tls-host=*.invalid disabled=yes comment="XGW-TEST preserve TLS block" place-before=$xgwIn',
        '  /ip firewall filter add chain=forward action=accept connection-state=new,established,related connection-mark=xgw-test in-interface=bridge out-interface=bridge-xgw comment="XGW-TEST client" place-before=$xgwIn',
        '  /system script add name=XGW-TEST-fail-open policy=read,write,test source={',
        '    :local gate [/ip firewall mangle find where comment="XGW-TEST gate"]',
        '    :if ([:len $gate] = 1) do={',
        '      :if ([/ip firewall mangle get $gate disabled] = false) do={',
        '        :local ct [/container find where name="xgw-pilot"]',
        '        :local alive false',
        '        :if ([:len $ct] = 1) do={ :do { :set alive [/container get $ct running] } on-error={} }',
        '        :if ($alive = false) do={',
        '          /ip firewall mangle disable $gate',
        '          :local xgwClean false',
        '          :local xgwPending [:toarray ""]',
        '          :for xgwTry from=1 to=3 do={',
        '            :if (!$xgwClean) do={',
        '              :onerror xgwCleanError in={',
        '                :set xgwPending [/ip firewall connection find where connection-mark="xgw-test"]',
        '                :foreach xgwID in=$xgwPending do={',
        '                  :do { /ip firewall connection remove $xgwID } on-error={}',
        '                }',
        '                :set xgwPending [/ip firewall connection find where connection-mark="xgw-test"]',
        '                :if ([:len $xgwPending] = 0) do={ :set xgwClean true }',
        '              } do={}',
        '              :if (!$xgwClean) do={ :delay 200ms }',
        '            }',
        '          }',
        '          :if (!$xgwClean) do={ :log warning "XGW: conntrack cleanup incomplete" }',
        '          :log warning "XGW: container unavailable, diversion disabled"',
        '        }',
        '      }',
        '    }',
        '  }',
        '  /system scheduler add name=XGW-TEST-watchdog interval=5s start-time=startup on-event="/system script run XGW-TEST-fail-open" policy=read,write,test',
        '  :put "XGW: anchors installed; gate disabled"',
        '}', ''])


def bootstrap_rsc():
    # Report actual state even if guarded installation raises a runtime error.
    installation = _bootstrap_install_rsc().splitlines()[1:-1]
    verification = bootstrap_check_rsc(2).splitlines()[1:-1]
    return '\n'.join(['{', '  :onerror xgwError in={'] +
                     ['  '+line for line in installation] +
                     ['  } do={ :put ("XGW-BOOTSTRAP-ERROR|" . $xgwError) }'] +
                     verification + ['}', ''])


def wizard_action_rsc(action, status, release, step, disabled, target=None):
    """Wrap one existing RSC operation with an explicit, release-bound report."""
    if not re.fullmatch(r'release-[a-f0-9]{32}', release) or step not in (5, 6, 8, 9):
        raise ValueError('invalid wizard report binding')
    if type(disabled) is not bool:
        raise ValueError('invalid gate state')
    def inner(script):
        if not script:
            return []
        rows=script.strip().splitlines()
        if rows[0]!='{' or rows[-1]!='}':
            raise ValueError('invalid wizard RSC block')
        return ['    '+line for line in rows[1:-1]]
    # Each script retains an independent local-variable scope.
    lines=['{', '  :onerror xgwError in={']
    if action:
        lines+=['    {']+inner(action)+['    }']
    lines+=['    {']+inner(status)+[
        '      :if ([/ip firewall mangle get $xgwGate disabled] != '+str(disabled).lower()+') do={ :error "XGW: unexpected gate state" }',
        '    }',
        f'    :put "XGW-WIZARD|{release}|{step}|OK"',
        '  } do={']
    if step == 8 and action and not disabled:
        lines += [
            '    :onerror xgwRollbackError in={',
            '      :local xgwRollbackGate [/ip firewall mangle find where comment="XGW-TEST gate" and chain=prerouting and action=jump and jump-target=xgw-test]',
            '      :if ([:len $xgwRollbackGate] != 1) do={ :error "Ambiguous gate" }',
            '      /ip firewall mangle disable $xgwRollbackGate',
            '      :put "XGW-ROLLBACK|gate disabled"',
            '    } do={ :put ("XGW-ROLLBACK-ERROR|" . $xgwRollbackError) }',
        ]
    lines += [
        '    :put ("XGW-WIZARD-ERROR|" . $xgwError)',
        '  }',
        '  :put "XGW-WIZARD-END"', '}', '']
    return '\n'.join(lines)
