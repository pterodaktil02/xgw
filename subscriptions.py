"""Private subscription reader: HTTPS, plain URI lists or Base64 URI lists."""
import base64
import binascii
import re
from urllib.parse import urlsplit
from urllib.request import Request, HTTPSHandler, HTTPRedirectHandler, build_opener
from urllib.error import HTTPError, URLError

MAX_BYTES = 2 * 1024 * 1024
MAX_SOURCES = 32
URI = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
SUPPORTED_SCHEMES = {"vless", "hysteria2", "hy2"}
KNOWN_SCHEMES = {"vless", "vmess", "trojan", "ss", "ssr", "hysteria", "hysteria2", "hy2", "tuic", "wg", "wireguard", "socks"}

class SubscriptionError(ValueError):
    pass

def https_url(url):
    try:
        p = urlsplit(url)
        if p.scheme != "https" or not p.hostname or p.username or p.password:
            raise SubscriptionError("only HTTPS subscriptions without URL userinfo are supported")
        return url
    except (ValueError, TypeError):
        raise SubscriptionError("invalid HTTPS subscription address") from None

class HTTPSRedirectOnly(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        https_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)

def download_subscription(url):
    url = https_url(url)
    try:
        opener = build_opener(HTTPSHandler(), HTTPSRedirectOnly())
        req = Request(url, headers={"User-Agent":"XGW-pilot/0.8.2",
                                   "Accept":"text/plain, application/octet-stream, */*;q=0.1",
                                   "Accept-Encoding":"identity"})
        with opener.open(req, timeout=20) as res:
            https_url(res.geturl())
            data = res.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise SubscriptionError("subscription exceeds size limit")
        return data
    except SubscriptionError:
        raise
    except HTTPError as e:
        # HTTP status only, never URL, header, response body or exception text.
        raise SubscriptionError(f"subscription HTTP status {e.code}") from None
    except (URLError, OSError, ValueError, TimeoutError):
        raise SubscriptionError("subscription download failed (DNS/TLS/network/timeout)") from None

def _lines(s):
    return [l.strip() for l in s.splitlines() if l.strip() and not l.lstrip().startswith("#")]

def _parse_uris(s):
    lines = _lines(s)
    if not lines or not all(URI.match(line) for line in lines):
        return None
    schemes = [line.split("://",1)[0].lower() for line in lines]
    return lines

def subscription_nodes(data):
    if not isinstance(data, bytes) or len(data)>MAX_BYTES:
        raise SubscriptionError("invalid subscription payload size")
    try:
        s = data.decode("utf-8-sig").strip()
    except UnicodeError:
        raise SubscriptionError("subscription is not UTF-8 text/Base64") from None
    parsed = _parse_uris(s)
    if parsed is None:
        try:
            token = "".join(s.split()).encode("ascii")
            decoded = base64.b64decode(token + b"="*((-len(token)) % 4), altchars=b"-_", validate=True)
            parsed = _parse_uris(decoded.decode("utf-8-sig"))
        except (binascii.Error, UnicodeError, ValueError):
            parsed = None
    if parsed is None:
        raise SubscriptionError("unsupported payload: expected plain/Base64 URI list (not HTML/JSON)")
    return parsed

def parse_subscription(data):
    lines = subscription_nodes(data)
    supported = [line for line in lines if line.split("://",1)[0].lower() in SUPPORTED_SCHEMES]
    if not supported:
        raise SubscriptionError("subscription contains no VLESS/Hysteria2 nodes")
    return supported, len(lines)-len(supported)

def expand_sources(lines, fetch=download_subscription):
    if len(lines)>MAX_SOURCES:
        raise SubscriptionError("too many sources")
    result, skipped, subscriptions = [], 0, 0
    for i, line in enumerate(lines, 1):
        scheme = line.split("://",1)[0].lower() if URI.match(line) else ""
        if scheme in SUPPORTED_SCHEMES:
            result.append(line)
        elif scheme == "https":
            try:
                nodes, other = parse_subscription(fetch(line))
            except SubscriptionError as e:
                raise SubscriptionError(f"Source {i}: {e}") from None
            result.extend(nodes)
            skipped += other
            subscriptions += 1
        else:
            raise SubscriptionError(f"Source {i}: expected VLESS/Hysteria2 or HTTPS subscription")
    # Keep order and collapse only exact duplicate lines.
    return list(dict.fromkeys(result)), skipped, subscriptions
