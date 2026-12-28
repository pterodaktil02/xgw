"""Read IPv4 sets from official Xray/V2Fly GeoIPList protobuf assets.
Schema: Xray-core/common/geodata/geodat.proto (GeoIPList, GeoIP, CIDR).
No third-party protobuf package; strictly bounded input and varints. Reversed
entries are not exported. Xray itself remains the final validator of assets.
"""
import hashlib
import ipaddress
from pathlib import Path

MAX_BYTES = 64 * 1024 * 1024

class GeoError(ValueError):
    pass

def varint(buf, pos):
    val = 0
    for shift in range(0, 70, 7):
        if pos >= len(buf):
            raise GeoError('truncated GeoIP varint')
        b = buf[pos]; pos += 1
        val |= (b & 127) << shift
        if b < 128:
            if val > (1 << 64) - 1:
                raise GeoError('invalid GeoIP varint')
            return val, pos
    raise GeoError('oversized GeoIP varint')

def fields(buf):
    pos = 0
    while pos < len(buf):
        key, pos = varint(buf, pos)
        num, wire = key >> 3, key & 7
        if num == 0:
            raise GeoError('invalid protobuf field')
        if wire == 0:
            value, pos = varint(buf, pos)
        elif wire in (1, 2, 5):
            if wire == 2:
                size, pos = varint(buf, pos)
            else:
                size = 8 if wire == 1 else 4
            if size > len(buf) - pos:
                raise GeoError('truncated GeoIP field')
            value = buf[pos:pos+size]; pos += size
        else:
            raise GeoError('unsupported protobuf wire type')
        yield num, wire, value

def parse_cidr(buf):
    address, prefix = None, 0
    for num, wire, value in fields(buf):
        if num == 1 and wire == 2:
            address = bytes(value)
        elif num == 2 and wire == 0:
            prefix = value
    if address is None or len(address) not in (4, 16) or prefix > len(address)*8:
        raise GeoError('invalid GeoIP CIDR')
    return ipaddress.ip_network((ipaddress.ip_address(address), prefix), strict=False)

def load_geoip(path, wanted):
    path = Path(path)
    with path.open('rb') as f:
        data = f.read(MAX_BYTES + 1)
    if not data or len(data) > MAX_BYTES:
        raise GeoError('GeoIP asset is empty or larger than 64 MiB')
    wanted = {v.casefold() for v in wanted}
    result, seen = {}, set()
    for num, wire, value in fields(memoryview(data)):
        if (num, wire) != (1, 2):
            raise GeoError('unexpected GeoIPList format')
        name, blocks, reverse = None, [], False
        for f, w, v in fields(value):
            if f == 1 and w == 2:
                try:
                    name = bytes(v).decode('ascii').casefold()
                except UnicodeDecodeError:
                    raise GeoError('invalid GeoIP code') from None
            elif f == 2 and w == 2:
                blocks.append(v)
            elif f == 3 and w == 0:
                reverse = bool(v)
        if not name or name in seen:
            raise GeoError('missing or duplicate GeoIP code')
        seen.add(name)
        if name in wanted and not reverse:
            nets = (parse_cidr(b) for b in blocks)
            result[name] = list(ipaddress.collapse_addresses(n for n in nets if n.version == 4))
    if not seen:
        raise GeoError('no GeoIP entries')
    return result, hashlib.sha256(data).hexdigest()
