"""Bounded FakeTLS + obfuscated2 req_pq_multi diagnostic, no Telegram login.

Wire references: core.telegram.org/mtproto/mtproto-transports and
core.telegram.org/schema/mtproto. FakeTLS HMAC framing verified against
MHSanaei/mtg-multi v1.17.0, mtglib/internal/tls/fake (MIT).
This verifies a nonce-matching protocol response, not a user session or media.
"""
import hashlib
import hmac
import ipaddress
import os
import socket
import ssl
import struct
import time


class ProbeError(ValueError):
    pass


def hello(host, key):
    from mtproto_model import hostname
    hostname(host)
    if not isinstance(key, bytes) or len(key) != 16:
        raise ProbeError('A 16-byte MTProto key is required')
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    client = context.wrap_bio(incoming, outgoing, server_hostname=host)
    try:
        client.do_handshake()
    except ssl.SSLWantReadError:
        pass
    packet = bytearray(outgoing.read())
    if packet[:3] != b'\x16\x03\x01' or len(packet) != 5 + int.from_bytes(packet[3:5], 'big') or len(packet) < 44:
        raise ProbeError('Unsupported local TLS ClientHello layout')
    packet[11:43] = bytes(32)
    random = bytearray(hmac.digest(key, packet, 'sha256'))
    timestamp = struct.pack('<I', int(time.time()))
    for i in range(4):
        random[28 + i] ^= timestamp[i]
    packet[11:43] = random
    return bytes(packet), bytes(random)


class Wire:
    def __init__(self, connection, timeout):
        self.connection = connection
        self.deadline = time.monotonic() + timeout

    def remaining(self):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('MTProto diagnostic deadline expired')
        self.connection.settimeout(remaining)

    def send(self, data):
        self.remaining()
        self.connection.sendall(data)

    def read(self, length):
        if not 0 <= length <= 16384:
            raise ProbeError('Diagnostic frame exceeds its bound')
        data = bytearray()
        while len(data) < length:
            self.remaining()
            part = self.connection.recv(length - len(data))
            if not part:
                raise ProbeError('Connection closed before the protocol response')
            data.extend(part)
        return bytes(data)

    def record(self):
        header = self.read(5)
        if header[1:3] != b'\x03\x03':
            raise ProbeError('Unexpected TLS record version')
        return header + self.read(int.from_bytes(header[3:5], 'big'))


def verify_server(records, client_random, key):
    if len(records) != 3 or [r[0] for r in records] != [22, 20, 23] or len(records[0]) < 43 or records[1][5:] != b'\x01':
        raise ProbeError('Unexpected FakeTLS handshake')
    packet = bytearray(b''.join(records))
    received = bytes(packet[11:43])
    packet[11:43] = bytes(32)
    if not hmac.compare_digest(received, hmac.digest(key, client_random + packet, 'sha256')):
        raise ProbeError('Proxy authentication failed')


def obfuscation(key, dc):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    if type(dc) is not int or dc not in range(1, 6):
        raise ProbeError('DC must be between 1 and 5')
    while True:
        data = bytearray(os.urandom(64))
        if data[0] != 0xef and data[:4] not in (b'HEAD', b'POST', b'GET ', b'OPTI', b'\x16\x03\x01\x02', b'\xdd' * 4, b'\xee' * 4) and data[4:8] != bytes(4):
            break
    data[56:60] = b'\xdd' * 4
    data[60:62] = struct.pack('<h', dc)
    reverse = data[8:56][::-1]
    send = Cipher(algorithms.AES(hashlib.sha256(data[8:40] + key).digest()), modes.CTR(bytes(data[40:56]))).encryptor()
    receive = Cipher(algorithms.AES(hashlib.sha256(reverse[:32] + key).digest()), modes.CTR(bytes(reverse[32:]))).decryptor()
    encrypted = send.update(bytes(data))
    return bytes(data[:56]) + encrypted[56:], send, receive


def verify_response(response, nonce):
    if not 40 <= len(response) <= 256 or response[:8] != bytes(8):
        raise ProbeError('Invalid MTProto response envelope')
    size = int.from_bytes(response[16:20], 'little')
    if size < 20 or size % 4 or size > len(response) - 20 or len(response) - 20 - size > 15:
        raise ProbeError('Invalid MTProto response size')
    if response[20:24] != struct.pack('<I', 0x05162463) or not hmac.compare_digest(response[24:40], nonce):
        raise ProbeError('MTProto response constructor or nonce differs')


def probe(host, port, site, key, dc=2, timeout=12, proxy_protocol=False):
    # Resolve advertised DNS separately. A literal endpoint keeps this probe's
    # deadline independent of an unbounded operating-system DNS lookup.
    host = str(ipaddress.ip_address(host))
    if type(timeout) not in (int, float) or not 1 <= timeout <= 30 or type(port) is not int or not 1 <= port <= 65535:
        raise ProbeError('Invalid diagnostic limits')
    packet, random = hello(site, key)
    handshake, send, receive = obfuscation(key, dc)
    started = time.monotonic()
    with socket.create_connection((host, port), timeout=timeout) as connection:
        wire = Wire(connection, max(.01, timeout - (time.monotonic() - started)))
        if proxy_protocol:
            wire.send(b'PROXY TCP4 127.0.0.1 127.0.0.1 42002 443\r\n')
        wire.send(packet)
        verify_server([wire.record() for _ in range(3)], random, key)
        wire.send(b'\x14\x03\x03\x00\x01\x01')
        nonce = os.urandom(16)
        body = struct.pack('<I', 0xbe7e8ef1) + nonce
        message = struct.pack('<QQI', 0, int(time.time() * (1 << 32)) & ~3, len(body)) + body
        encrypted = handshake + send.update(struct.pack('<I', len(message)) + message)
        wire.send(b'\x17\x03\x03' + struct.pack('>H', len(encrypted)) + encrypted)
        plain = bytearray()
        for _ in range(16):
            record = wire.record()
            if record[0] != 23:
                raise ProbeError('Unexpected record after authentication')
            plain.extend(receive.update(record[5:]))
            if len(plain) >= 4:
                size = int.from_bytes(plain[:4], 'little')
                if not 40 <= size <= 256:
                    raise ProbeError('Invalid MTProto frame length')
                if len(plain) >= size + 4:
                    verify_response(plain[4:4 + size], nonce)
                    return {'ok': True, 'dc': dc, 'duration_ms': round((time.monotonic() - started) * 1000),
                            'source': 'FakeTLS authenticated proxy / req_pq_multi / nonce-matching resPQ',
                            'measured_at': time.time(), 'scope': 'protocol exchange only; no account login or media transfer'}
        raise ProbeError('Too many fragments in diagnostic response')
