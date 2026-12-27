"""Send fixed UDP DNS questions to the temporary Xray SOCKS5 listener only."""
import os
import socket
import struct
import time

question = b"\x07example\x03com\0\0\1\0\1"


def send(address):
    # SOCKS5 UDP header, IPv4 destination port 53. No host DNS calls.
    target = b"\0\0\0\1" + socket.inet_aton(address) + b"\0\x35"
    ident = os.urandom(2)
    query = ident + bytes.fromhex("01000001000000000000") + question
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    # Xray allocates a different loopback relay port for each association.
    control = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    control.settimeout(1)
    control.connect(("127.0.0.1", 1080))
    control.sendall(b"\x05\x01\x00")
    if control.recv(2, socket.MSG_WAITALL) != b"\x05\x00":
        raise RuntimeError("SOCKS negotiation failed")
    control.sendall(b"\x05\x03\x00\x01" + bytes(6))
    reply = control.recv(10, socket.MSG_WAITALL)
    if len(reply) != 10 or reply[:8] != b"\x05\0\0\1\x7f\0\0\1":
        raise RuntimeError("No loopback UDP relay")
    sock.connect(("127.0.0.1", int.from_bytes(reply[8:], "big")))
    sock.send(target + query)
    return address, control, sock, target, ident


def result(sock, target, ident):
    # Local socket errors (including a vanished SOCKS listener)
    # invalidate the probe instead of counting against the tunnel.
    try:
        packet = sock.recv(2048)
    except socket.timeout:
        return "timeout"
    dns = packet[len(target):]
    if not packet.startswith(target) or len(dns) < 12 or dns[:2] != ident or not dns[12:].startswith(question):
        return "invalid"
    flags, questions, answers = struct.unpack("!HHH", dns[2:8])
    if not flags & 0x8000 or questions != 1:
        return "invalid"
    return "ok" if answers and not flags & 0x020f else "dns"


deadline = time.monotonic() + 4
requests = [send(ip) for ip in ("1.1.1.1", "1.0.0.1", "8.8.8.8")]
for ip, control, sock, target, ident in requests:
    with control, sock:
        sock.settimeout(max(0.01, deadline - time.monotonic()))
        print(ip + "=" + result(sock, target, ident))
