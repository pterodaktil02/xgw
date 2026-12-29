#!/usr/bin/env python3
"""Build a pilot Xray JSON from local private VLESS links and a small policy JSON.
Never prints the links or credentials. Intent: transparent IPv4 lab only.
"""
import argparse
import json
import os
import re
import sys
import tempfile
import uuid
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit
from subscriptions import expand_sources, SubscriptionError
from policy_model import validate_policy, ordered_rules, PolicyError

class Invalid(ValueError):
    pass

class Insecure(Invalid):
    pass

def require(cond, msg):
    if not cond:
        raise Invalid(msg)

def text(v, name, allow_empty=False):
    require(isinstance(v, str) and (allow_empty or v != "") and not any(ord(c) < 32 or ord(c) == 127 for c in v), f"Invalid {name}")
    return v

def hysteria_outbound(link, num):
    try:
        u = urlsplit(link.strip())
        require(u.scheme in ("hysteria2","hy2"), "invalid Hysteria2 scheme")
        auth, sep, _ = u.netloc.rpartition("@")
        require(sep and auth, "missing Hysteria2 authentication")
        auth = text(unquote(auth), "Hysteria2 authentication")
        host = text(u.hostname, "server address")
        port = u.port if u.port is not None else 443
        require(1 <= port <= 65535, "invalid server port")
        require(u.path in ("","/"), "unexpected URI path")
        parsed = parse_qs(u.query, keep_blank_values=True, max_num_fields=40)
        require(all(len(v)==1 for v in parsed.values()), "duplicate URL options")
        q = {k:v[0] for k,v in parsed.items()}
        require(set(q).issubset({"sni","insecure","obfs","obfs-password","alpn","security","fp"}), "unsupported Hysteria2 URI options")
        # Exporters can explicitly name the otherwise implicit TLS transport.
        require(q.get("security","tls") in ("","tls"), "Hysteria2 requires TLS")
        require(q.get("insecure","0") in ("0","1"), "invalid insecure value")
        if q.get("insecure") == "1":
            raise Insecure("Hysteria2 TLS verification disabled; node excluded")
        tls = {"serverName":text(q.get("sni") or host,"TLS serverName")}
        if q.get("fp"):
            # Preserve the exporter fingerprint option; actual QUIC handshake
            # behavior is defined by the pinned Xray core.
            tls["fingerprint"] = text(q["fp"],"TLS fingerprint")
        if q.get("alpn"):
            tls["alpn"]=[text(v.strip(),"ALPN") for v in q["alpn"].split(",")]
        stream={"network":"hysteria","security":"tls","tlsSettings":tls,
                "hysteriaSettings":{"version":2,"auth":auth}}
        if q.get("obfs"):
            require(q["obfs"]=="salamander", "unsupported Hysteria2 obfuscation")
            stream["finalmask"]={"udp":[{"type":"salamander","settings":{"password":text(q.get("obfs-password"),"obfuscation password")}}]}
        else:
            require(not q.get("obfs-password"), "obfuscation password without method")
        return {"tag":f"node-{num}","protocol":"hysteria","settings":{"version":2,"address":host,"port":port},"streamSettings":stream}
    except Invalid as e:
        raise type(e)(f"Hysteria2 entry {num}: {e}") from None
    except (ValueError, KeyError, TypeError, AttributeError):
        raise Invalid(f"Hysteria2 entry {num}: malformed link or unsupported multi-port") from None

def link_to_outbound(link, num):
    if link.strip().split("://",1)[0].lower() in ("hysteria2","hy2"):
        return hysteria_outbound(link,num)
    try:
        u = urlsplit(link.strip())
        require(u.scheme == "vless", "expected vless://")
        require(u.password is None and u.username, "expected UUID before @")
        user = str(uuid.UUID(unquote(u.username)))
        host = text(u.hostname, "server address")
        port = u.port
        require(port is not None and 1 <= port <= 65535, "invalid server port")
        require(u.path in ("", "/"), "unexpected URI path")
        parsed = parse_qs(u.query, keep_blank_values=True, max_num_fields=40)
        require(all(len(v) == 1 for v in parsed.values()), "duplicate URL options")
        q = {k: v[0] for k, v in parsed.items()}
        padding_keys = {"x_padding_bytes", "xPaddingBytes"}
        xhttp_keys = {"path","host","mode","extra"} | padding_keys
        grpc_keys = {"mode","serviceName","authority"}
        allowed = {"security","encryption","type","sni","pbk","sid","fp","spx","flow","headerType","alpn","fm"} | xhttp_keys | grpc_keys
        require(set(q).issubset(allowed), "unsupported URL option; do not silently discard settings")
        security = q.get("security")
        if security == "none":
            raise Insecure("security=none is excluded; no encrypted transport")
        require(security in ("tls","reality"), "only TLS and REALITY are supported in this pilot")
        require(q.get("encryption", "none") == "none", "only encryption=none is supported")
        typ = q.get("type","tcp")
        require(typ in ("tcp","raw","xhttp","grpc"), "unsupported transport in pilot (raw/tcp, xhttp or grpc only)")
        require(q.get("headerType", "none") in ("", "none"), "unsupported headerType")
        transport_keys = xhttp_keys | grpc_keys
        permitted = xhttp_keys if typ == "xhttp" else grpc_keys if typ == "grpc" else set()
        require(not ((transport_keys - permitted) & set(q)), "options do not match transport")
        stream = {"network": typ if typ in ("xhttp","grpc") else "raw",
                  "security": security}
        if q.get("fm"):
            # Share-link fm is the URL-encoded complete finalmask JSON object.
            try:
                fm = json.loads(q["fm"])
            except (ValueError, RecursionError):
                raise Invalid("invalid finalmask JSON") from None
            require(isinstance(fm, dict), "finalmask must be an object")
            for layer in ("tcp","udp"):
                if layer in fm and fm[layer] is not None:
                    require(isinstance(fm[layer],list), "finalmask layer must be an array")
                    for mask in fm[layer]:
                        require(isinstance(mask,dict), "finalmask entry must be an object")
                        text(mask.get("type"), "finalmask type")
            # Leave nested settings unchanged for the upstream core to validate.
            stream["finalmask"] = fm
        if security == "reality":
            require(not q.get("alpn"), "explicit ALPN is not supported with REALITY")
            sid = q.get("sid", "")
            require(re.fullmatch(r"[a-fA-F0-9]{0,16}", sid) is not None and len(sid) % 2 == 0, "invalid REALITY shortId")
            require(re.fullmatch(r"[A-Za-z0-9_-]{43}=?", q.get("pbk", "")) is not None, "invalid REALITY public key/password encoding")
            reality = {"serverName": text(q.get("sni"), "REALITY serverName"),
                       "fingerprint": text(q.get("fp") or "chrome", "fingerprint"),
                       "password": q["pbk"], "shortId": sid}
            if "spx" in q:
                reality["spiderX"] = text(q["spx"], "spiderX", True)
            stream["realitySettings"] = reality
        else:
            require(not any(q.get(k) for k in ("pbk","sid","spx")), "unexpected REALITY options for TLS")
            # Leave certificate verification at its secure Xray default.
            tls = {}
            if q.get("sni"):
                tls["serverName"] = text(q["sni"], "TLS serverName")
            if q.get("fp"):
                tls["fingerprint"] = text(q["fp"], "fingerprint")
            if q.get("alpn"):
                tls["alpn"] = [text(v.strip(), "ALPN") for v in q["alpn"].split(",")]
            stream["tlsSettings"] = tls
        if typ == "xhttp":
            extra = json.loads(q.get("extra") or "{}")
            require(isinstance(extra, dict), "xhttp extra must be an object")
            x = {}
            # Xray treats host/path/mode at the outer level as authoritative
            # even when extra is present. Normalize duplicate exporter fields.
            for k, default in (("path","/"),("mode","auto"),("host","")):
                nested = extra.pop(k, None)
                outer = q.get(k)
                require(outer is None or nested is None or outer == nested,
                        f"conflicting xhttp {k} options")
                val = outer if outer is not None else nested if nested is not None else default
                x[k] = text(val, f"xhttp {k}", k == "host")
            require(x["mode"] in ("auto","packet-up","stream-up","stream-one"), "unsupported xhttp mode")
            if not x["host"]:
                del x["host"]
            # 3X-UI and other exporters may repeat padding in the URI and
            # inside extra. Keep the canonical Xray field, reject conflicts.
            padding = [extra.pop(k) for k in ("xPaddingBytes","x_padding_bytes") if k in extra]
            padding += [q[k] for k in ("xPaddingBytes","x_padding_bytes") if k in q]
            if padding:
                values = []
                for item in padding:
                    require(type(item) is int or isinstance(item, str), "invalid xhttp padding value")
                    match = re.fullmatch(r"([0-9]+)(?:-([0-9]+))?", str(item))
                    require(match is not None, "invalid xhttp padding range")
                    lo = int(match[1])
                    hi = int(match[2]) if match[2] is not None else lo
                    require(0 < lo <= hi <= 2147483647, "invalid xhttp padding range")
                    values.append((lo, hi))
                require(all(v == values[0] for v in values), "conflicting xhttp padding options")
                extra["xPaddingBytes"] = padding[0]
            if extra:
                x["extra"] = extra
            stream["xhttpSettings"] = x
        elif typ == "grpc":
            grpc_mode = q.get("mode") or "gun"
            require(grpc_mode in ("gun","multi"), "unsupported grpc mode")
            grpc = {"serviceName": text(q.get("serviceName",""), "grpc serviceName", True),
                    "multiMode": grpc_mode == "multi"}
            if q.get("authority"):
                grpc["authority"] = text(q["authority"], "grpc authority")
            stream["grpcSettings"] = grpc
        c = {"id": user, "encryption": "none"}
        flow = q.get("flow", "")
        require(flow in ("","xtls-rprx-vision"), "unsupported flow")
        require(not (flow and typ in ("xhttp","grpc")), "Vision flow requires raw transport in this pilot")
        if flow:
            c["flow"] = flow
        return {"tag": f"node-{num}", "protocol": "vless",
                "settings": {"vnext": [{"address": host, "port": port, "users": [c]}]},
                "streamSettings": stream}
    except Invalid as e:
        # All error messages above are fixed/safe, never include the URI.
        raise type(e)(f"VLESS entry {num}: {e}") from None
    except (ValueError, KeyError, TypeError, AttributeError):
        raise Invalid(f"VLESS entry {num}: malformed link") from None

def target(rule, out):
    if out == "proxy":
        rule["balancerTag"] = "pool"
    else:
        rule["outboundTag"] = out
    return rule

def list_of_text(v, name):
    require(isinstance(v, list) and v, f"{name} must be a non-empty list")
    return [text(x,name) for x in v]

def duration(v, name):
    require(isinstance(v,str) and re.fullmatch(r"[1-9][0-9]*(?:ms|s|m|h)",v), f"invalid {name}")
    return v

def build_config(links, policy, mode, *, skip_insecure=False):
    require(mode in ("socks","tproxy"), "invalid mode")
    try:
        validate_policy(policy)
    except PolicyError as e:
        raise Invalid(str(e)) from None
    require(1 <= len(links) <= 64, "pilot requires 1..64 VLESS/Hysteria2 entries")
    nodes = []
    for i, link in enumerate(links, 1):
        try:
            nodes.append(link_to_outbound(link,i))
        except Insecure:
            if not skip_insecure:
                raise
            # Deliberately skip only explicit security=none. Every other
            # invalid/unknown setting stays a hard error.
    return build_from_nodes(nodes, policy, mode)

def build_from_nodes(nodes, policy, mode):
    # Reuse the already validated active pool for policy-only changes.
    require(mode in ("socks","tproxy"), "invalid mode")
    try: validate_policy(policy)
    except PolicyError as e: raise Invalid(str(e)) from None
    require(isinstance(nodes,list) and 1 <= len(nodes) <= 64, "no eligible TLS or REALITY nodes remain")
    require(all(n.get("protocol") in ("vless","hysteria") and isinstance(n.get("tag"),str) and re.fullmatch(r"node-[1-9][0-9]*",n["tag"]) for n in nodes), "invalid active pool")
    require(len({n["tag"] for n in nodes})==len(nodes), "duplicate active tags")
    tags = [n["tag"] for n in nodes]
    default = policy.get("default","proxy")
    strategy = policy.get("strategy","leastLoad")
    expected = policy.get("expected",1)
    fallback = policy.get("fallback","block")
    require(default in ("direct","proxy","block"), "invalid default route")
    require(fallback in ("direct","block"), "fallback must be direct or block")
    require(strategy in ("leastLoad","leastPing","roundRobin"), "invalid strategy")
    require(type(expected) is int and 1 <= expected <= len(nodes), "expected must be 1..number of servers")
    require(strategy == "leastLoad" or expected == 1, "expected is only supported by leastLoad")
    probe_url = text(policy.get("probe_url","https://www.google.com/generate_204"),"probe URL")
    require(urlsplit(probe_url).scheme == "https" and urlsplit(probe_url).hostname, "probe must be HTTPS")
    sampling = policy.get("sampling",3)
    require(type(sampling) is int and 1 <= sampling <= 20, "invalid sampling count")
    interval = duration(policy.get("probe_interval","10s"),"probe interval")
    timeout = duration(policy.get("timeout","4s"),"timeout")

    # Dedicated loopback-only diagnostic inbound always uses a proxy; no direct
    # fallback (avoid false positive 'good' when all servers are down).
    inbounds = [{"listen":"127.0.0.1","port":1080,"protocol":"socks","tag":"probe-socks",
                 "settings":{"auth":"noauth","udp":False}}]
    if mode == "tproxy":
        inbounds.append({"listen":"0.0.0.0","port":12345,"protocol":"tunnel","tag":"lan-tproxy",
                         "settings":{"allowedNetwork":"tcp,udp","followRedirect":True},
                         "sniffing":{"enabled":True,"destOverride":["http","tls","quic"],"routeOnly":True},
                         "streamSettings":{"sockopt":{"tproxy":"tproxy"}}})
    rules = [{"type":"field","inboundTag":["probe-socks"],"balancerTag":"probe-pool"}]
    if mode == "tproxy":
        for raw in ordered_rules(policy):
            rule = {"type":"field","inboundTag":["lan-tproxy"]}
            for k in ("domain","ip","sourceIP","port","network"):
                if k in raw:
                    rule[k] = raw[k]
            rules.append(target(rule,raw["out"]))
    sel = {"type":strategy}
    if strategy == "leastLoad":
        sel["settings"]={"expected":expected,"maxRTT":"3s","tolerance":0.34}
    config = {
        "log":{"loglevel":"warning","access":"none"},
        "metrics":{"tag":"xgw-metrics","listen":"127.0.0.1:11111"},
        "stats":{},
        "policy":{"system":{"statsOutboundUplink":True,"statsOutboundDownlink":True}},
        "api":{"tag":"xgw-api","listen":"127.0.0.1:11112","services":["RoutingService"]},
        "inbounds":inbounds,
        "outbounds":[{"tag":"block","protocol":"blackhole"},
                     {"tag":"direct","protocol":"freedom"}, *nodes],
        "routing":{"domainStrategy":"AsIs","rules":rules,
                   "balancers":[{"tag":"pool","selector":tags,"strategy":sel,"fallbackTag":fallback},
                                {"tag":"probe-pool","selector":tags,"strategy":sel,"fallbackTag":"block"}]}
    }
    # leastPing uses the regular observatory. leastLoad needs sampled outcomes.
    if strategy == "leastLoad":
        config["burstObservatory"]={"subjectSelector":tags,"pingConfig":{
            "destination":probe_url,"interval":interval,"sampling":sampling,
            "timeout":timeout,"httpMethod":"HEAD"}}
    else:
        config["observatory"]={"subjectSelector":tags,"probeUrl":probe_url,
                               "probeInterval":interval,"enableConcurrency":True}
    return config

def write_private(path, data):
    path = Path(path)
    require(path.parent.is_dir(), "output directory does not exist")
    fd, tmp = tempfile.mkstemp(prefix=".xgw-", dir=path.parent)
    try:
        with os.fdopen(fd,"w",encoding="utf-8") as f:
            os.fchmod(f.fileno(),0o600)
            json.dump(data,f,ensure_ascii=False,indent=2)
            f.write("\n")
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--links",required=True,help="local private text file, one vless:// or HTTPS subscription URL per line")
    p.add_argument("--policy",required=True)
    p.add_argument("--mode",choices=("socks","tproxy"),default="socks")
    p.add_argument("--output",required=True)
    p.add_argument("--skip-insecure",action="store_true",help="explicitly exclude security=none nodes")
    a=p.parse_args()
    try:
        require(Path(a.output).resolve() not in {Path(a.links).resolve(),Path(a.policy).resolve()},
                "output must not overwrite input")
        sources=[s.strip() for s in Path(a.links).read_text(encoding="utf-8-sig").splitlines()
                 if s.strip() and not s.lstrip().startswith("#")]
        links, skipped, subs = expand_sources(sources)
        if subs:
            print(f"Imported {subs} subscription(s): {len(links)} unique VLESS/Hysteria2 URI(s); skipped {skipped} unsupported URI(s).")
        policy=json.loads(Path(a.policy).read_text(encoding="utf-8"))
        config=build_config(links,policy,a.mode,skip_insecure=a.skip_insecure)
        count = sum(n["protocol"] in ("vless","hysteria") for n in config["outbounds"])
        if count != len(links):
            print(f"Excluded {len(links)-count} insecure node(s).")
        write_private(a.output,config)
        print(f"Generated private JSON: {count} node(s), mode={a.mode}. Validate with Xray before use.")
        counts = {}
        for node in config["outbounds"]:
            if node["protocol"] in ("vless","hysteria"):
                stream = node["streamSettings"]
                key = (stream["network"], stream["security"])
                counts[key] = counts.get(key, 0) + 1
        for (network, security), count in sorted(counts.items()):
            print(f"  {network} + {security}: {count}")
    except (Invalid, SubscriptionError) as e:
        print(f"Validation error: {e}",file=sys.stderr)
        return 2
    except (OSError,ValueError,TypeError):
        print("Cannot read, parse or write input/output files; no credentials printed.",file=sys.stderr)
        return 2
    return 0

if __name__=="__main__":
    sys.exit(main())
