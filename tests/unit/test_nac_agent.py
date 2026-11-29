"""NAC agent: RADIUS packet handling (no network)."""
import hashlib
import hmac
import struct

import nac_agent as n


def packet(code, attrs, ident=7):
    body = b"".join(struct.pack("!BB", t, len(v) + 2) + v for t, v in attrs)
    return struct.pack("!BBH", code, ident, 20 + len(body)) + b"\0" * 16 + body


def test_tunnel_vlan_with_and_without_tag():
    assert n.tunnel_vlan(packet(2, [(n.A_TUNNEL_PGID, b"\x00" + b"40")])) == 40
    assert n.tunnel_vlan(packet(2, [(n.A_TUNNEL_PGID, b"63")])) == 63
    assert n.tunnel_vlan(packet(2, [])) is None


def test_mab_request_is_valid_radius():
    agent = n.Agent.__new__(n.Agent)
    agent.secret, agent.mgmt_ip, agent.name = b"s3cret", "10.60.10.13", "sw-b3"
    pkt = agent.mab_request("p4", "02:4b:50:a9:16:1e")
    code, ident, length = struct.unpack("!BBH", pkt[:4])
    assert code == n.ACCESS_REQUEST and length == len(pkt)
    assert n.attr(pkt, n.A_USER_NAME) == b"024b50a9161e"
    assert n.attr(pkt, n.A_NAS_IDENTIFIER) == b"sw-b3:p4"
    assert struct.unpack("!I", n.attr(pkt, n.A_SERVICE_TYPE))[0] == 10   # Call-Check
    # Message-Authenticator is the HMAC-MD5 of the packet with that field zeroed
    ma = n.attr(pkt, n.A_MSG_AUTH)
    zeroed = pkt.replace(ma, b"\0" * 16)
    assert hmac.new(b"s3cret", zeroed, hashlib.md5).digest() == ma
    # User-Password decrypts back to the MAC (RFC 2865 5.2)
    enc = n.attr(pkt, n.A_USER_PASSWORD)
    key = hashlib.md5(b"s3cret" + pkt[4:20]).digest()
    assert bytes(a ^ b for a, b in zip(enc, key)).rstrip(b"\0") == b"024b50a9161e"
