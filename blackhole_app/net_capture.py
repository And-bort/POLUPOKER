# -*- coding: utf-8 -*-
"""
net_capture.py — адаптеры перехвата трафика (п. 3.10, 3.18): файл .pcap (формат
libpcap), AF_PACKET (Linux, требует root), raw-socket SIO_RCVALL (Windows, требует
администратора). Недоступный источник не запускается, причина в состоянии (табл. 4).
Разбор Ethernet/IPv4/IPv6/TCP/UDP/DNS с проверкой длины и границ полей.
"""
import itertools, socket, struct, threading, time
from dataclasses import dataclass
from typing import Callable, Optional

_eid = itertools.count(1)

@dataclass
class Packet:
    ts: float; family: Optional[str]; proto: Optional[str]
    src_ip: Optional[str]; dst_ip: Optional[str]
    src_port: Optional[int]; dst_port: Optional[int]
    dns_name: Optional[str]; fragment: bool; length: int; eid: int

def _dns_name(dns: bytes) -> Optional[str]:
    i, labels = 12, []
    while i < len(dns):
        ln = dns[i]
        if ln == 0: break
        if ln & 0xC0: break
        i += 1
        if i + ln > len(dns): return None
        labels.append(dns[i:i + ln].decode('latin-1')); i += ln
    return '.'.join(labels) if labels else None

def _transport(p: Packet, proto_n: int, tp: bytes):
    if proto_n == 6: p.proto = 'tcp'
    elif proto_n == 17: p.proto = 'udp'
    else: p.proto = f'ip:{proto_n}'; return
    if len(tp) < 4: return
    p.src_port, p.dst_port = struct.unpack_from('!HH', tp, 0)
    if p.proto == 'udp' and (p.dst_port == 53 or p.src_port == 53) and len(tp) > 20:
        p.dns_name = _dns_name(tp[8:])     # доступные метаданные DNS (п. 3.10)

def parse_packet(data: bytes, ts: float) -> Packet:
    p = Packet(ts, None, None, None, None, None, None, None, False, len(data), next(_eid))
    if len(data) < 14: return p
    etype = struct.unpack_from('!H', data, 12)[0]; off = 14
    if etype == 0x8100:
        if len(data) < off + 4: return p
        etype = struct.unpack_from('!H', data, off + 2)[0]; off += 4
    if etype == 0x0800:
        if len(data) < off + 20: return p
        ihl = (data[off] & 0x0F) * 4
        ff = struct.unpack_from('!H', data, off + 6)[0]
        p.family = 'ipv4'
        p.src_ip = socket.inet_ntop(socket.AF_INET, data[off + 12:off + 16])
        p.dst_ip = socket.inet_ntop(socket.AF_INET, data[off + 16:off + 20])
        p.fragment = (ff & 0x1FFF) > 0 or bool(ff & 0x2000)
        if (ff & 0x1FFF) > 0: return p     # фрагмент без транспортного заголовка
        if ihl < 20 or len(data) < off + ihl: return p
        _transport(p, data[off + 9], data[off + ihl:]); return p
    if etype == 0x86dd:
        if len(data) < off + 40: return p
        p.family = 'ipv6'
        p.src_ip = socket.inet_ntop(socket.AF_INET6, data[off + 8:off + 24])
        p.dst_ip = socket.inet_ntop(socket.AF_INET6, data[off + 24:off + 40])
        if data[off + 6] == 44: p.fragment = True; return p
        _transport(p, data[off + 6], data[off + 40:]); return p
    return p

class IPacketCapture:
    def __init__(self, callback: Callable[[bytes, float], None]):
        self.callback = callback; self.state = 'starting'; self.state_reason = ''
        self._stop = threading.Event(); self._thread = None
    def start(self):
        self._thread = threading.Thread(target=self._run, daemon=True); self._thread.start()
    def stop(self):
        self._stop.set()
        if self._thread: self._thread.join(timeout=2.0)
    def _run(self): raise NotImplementedError

class PcapFileCapture(IPacketCapture):
    """Файловый адаптер .pcap (глобальный заголовок + заголовки пакетов libpcap)."""
    def __init__(self, path, callback, speed: float = 0.0):
        super().__init__(callback); self.path = path; self.speed = speed
    def _run(self):
        try:
            with open(self.path, 'rb') as f:
                gh = f.read(24)
                if len(gh) < 24: self.state, self.state_reason = 'unavailable', 'файл усечён'; return
                magic = struct.unpack_from('<I', gh, 0)[0]
                if magic == 0xa1b2c3d4: endian = '<'
                elif magic == 0xd4c3b2a1: endian = '>'
                else: self.state, self.state_reason = 'unavailable', 'это не pcap'; return
                self.state = 'available'
                while not self._stop.is_set():
                    ph = f.read(16)
                    if len(ph) < 16: break
                    sec, usec, incl, _o = struct.unpack_from(endian + 'IIII', ph, 0)
                    data = f.read(incl)
                    if len(data) < incl: break
                    self.callback(data, sec + usec / 1e6)
                    if self.speed: time.sleep(self.speed)
        except OSError as e: self.state, self.state_reason = 'unavailable', str(e)

class LiveLinuxCapture(IPacketCapture):
    """AF_PACKET: требует root/CAP_NET_RAW; при отказе — состояние unavailable."""
    def __init__(self, callback, iface=None):
        super().__init__(callback); self.iface = iface
    def _run(self):
        try:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
            if self.iface: s.bind((self.iface, 0))
        except (OSError, AttributeError) as e:
            self.state, self.state_reason = 'unavailable', f'нужен root/CAP_NET_RAW: {e}'; return
        self.state = 'available'
        with s:
            s.settimeout(0.5)
            while not self._stop.is_set():
                try: data = s.recv(65535)
                except socket.timeout: continue
                except OSError: break
                if data: self.callback(data, time.time())

class LiveWindowsCapture(IPacketCapture):
    """raw-socket + SIO_RCVALL: требует администратора; кадр без Ethernet."""
    def __init__(self, callback, host=None):
        super().__init__(callback); self.host = host
    def _run(self):
        if not hasattr(socket, 'SIO_RCVALL'):
            self.state, self.state_reason = 'unavailable', 'платформа без SIO_RCVALL'; return
        try:
            host = self.host or socket.gethostbyname(socket.gethostname())
            s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
            s.bind((host, 0)); s.setsockopt(socket.IPPROTO_IP, socket.SIO_RCVALL, 1)
        except OSError as e:
            self.state, self.state_reason = 'unavailable', f'нужен администратор: {e}'; return
        self.state = 'available'
        with s:
            s.settimeout(0.5)
            while not self._stop.is_set():
                try: data = s.recv(65535)
                except socket.timeout: continue
                except OSError: break
                if not data: continue
                v = data[0] >> 4
                et = b'\x08\x00' if v == 4 else (b'\x86\xdd' if v == 6 else b'\x00\x00')
                self.callback(b'\x00' * 12 + et + data, time.time())

def create_live_capture(callback):
    import platform
    s = platform.system()
    if s == 'Linux': return LiveLinuxCapture(callback)
    if s == 'Windows': return LiveWindowsCapture(callback)
    return None
