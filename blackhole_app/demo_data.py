# -*- coding: utf-8 -*-
"""
demo_data.py — демонстрационные объекты и наборы (п. 3.14): тестовые тела файлов
(включая совпадение шаблона на границе блоков), signatures.db, rules.json,
scenarios.json, network_rules.json и генератор demo.pcap (формат libpcap).
Наборы версионируются отдельно от программы.
"""
import hashlib, json, os, socket, struct

BLOCK = 64 * 1024
VIRUS_BODY = b'EICAR-LAB-TEST-FILE-' + bytes(range(256)) * 4
BOUNDARY_BODY = b'\x00' * (BLOCK - 2) + b'\xDE\x41\xAD\x42' + b'\x00' * 64   # граница блоков
CLEAN_TXT = b'hello blackhole\n'

def _mz() -> bytes:
    dos = bytearray(0x80); dos[0:4] = b'MZ\x90\x00'
    struct.pack_into('<I', dos, 0x3C, 0x80); return bytes(dos)

APP_EXE = _mz() + b'PAD' * 100

def build_fake_pe(body: bytes, section_name: bytes, chars: int) -> bytes:
    hdr = b'PE\x00\x00' + struct.pack('<HHIIIHH', 0x14C, 1, 0, 0, 0, 0, 0x0102)
    off = 0x80 + len(hdr) + 40
    sec = struct.pack('<8sIIIIIIHHI', section_name, 0x1000, 0x1000, len(body), off,
                      0, 0, 0, 0, chars)
    return _mz() + hdr + sec + body

PACKED_PDF = build_fake_pe(os.urandom(4096), b'.upx0\x00\x00\x00', 0xE0000000)
INJECTOR_EXE = build_fake_pe((b'loader: CreateRemoteThread + WriteProcessMemory + '
    b'VirtualAllocEx; fallback URLDownloadToFile + WinExec; cmd.exe /c whoami; ') * 4,
    b'.text\x00\x00\x00', 0x60000020)
_br = bytearray(0x80); _br[0:2] = b'MZ'; struct.pack_into('<I', _br, 0x3C, 0x00FFFFF0)
BROKEN_EXE = bytes(_br)

def build_signatures():
    from signature_db import Signature
    return [
        Signature('SIG-HASH-001', 'Тестовый вирус (SHA-256)', 'HASH', 'SHA-256',
                  hashlib.sha256(VIRUS_BODY).digest(), None, None, 0, 2 ** 62, 1, True),
        Signature('SIG-PAT-001', 'Маркер DE?AD? (маска, поиск)', 'PATTERN', None,
                  b'\xDE\x00\xAD\x00', bytes([1, 0, 1, 0]), None, BLOCK, 2 ** 62, 1, True),
        Signature('SIG-PAT-002', 'Заголовок MZ (маска, offset 0)', 'PATTERN', None,
                  b'\x4d\x5a\x90\x00', bytes([1, 1, 0, 1]), 0, 64, 2 ** 62, 1, True)]

RULES_DOC = {'version': 1, 'threshold': 1.0, 'rules': [
    {'id': 'HEUR-PACK-1', 'applies_to': ['pe'], 'severity': 'high', 'weight': 0.6,
     'critical': False, 'enabled': True, 'version': 1,
     'description': 'Упаковка: высокая энтропия и нетипичные секции',
     'condition': {'all': [{'feature': 'high_entropy'},
                           {'any': [{'feature': 'pe_suspicious_section'},
                                    {'feature': 'pe_rw_section'}]}]}},
    {'id': 'HEUR-EXT-1', 'applies_to': ['any'], 'severity': 'medium', 'weight': 0.4,
     'critical': False, 'enabled': True, 'version': 1,
     'description': 'Несоответствие расширения и формата',
     'condition': {'feature': 'ext_format_mismatch'}},
    {'id': 'HEUR-INJ-1', 'applies_to': ['any'], 'severity': 'critical', 'weight': 1.0,
     'critical': True, 'enabled': True, 'version': 1,
     'description': 'Триада инъекции кода (критическое правило)',
     'condition': {'feature': 'imports_combo'}},
    {'id': 'HEUR-STR-1', 'applies_to': ['any'], 'severity': 'medium', 'weight': 0.5,
     'critical': False, 'enabled': True, 'version': 1,
     'description': 'Набор опасных API/команд',
     'condition': {'feature': 'suspicious_strings_count', 'op': 'gt', 'value': 2}},
    {'id': 'HEUR-HDR-1', 'applies_to': ['pe', 'elf'], 'severity': 'low', 'weight': 0.5,
     'critical': False, 'enabled': True, 'version': 1,
     'description': 'Аномальный заголовок исполняемого файла',
     'condition': {'feature': 'anomalous_header'}}]}

SCENARIOS_DOC = {'version': 1, 'scenarios': [{
    'id': 'BEH-PERSIST-1', 'enabled': True, 'version': 1, 'severity': 'high',
    'description': 'Автозагрузка → сетевое соединение → запуск интерпретатора',
    'steps': [{'action': 'file_write', 'target_glob': '*startup*'},
              {'action': 'net_connect', 'max_interval': 60},
              {'action': 'exec_child', 'target_glob': 'powershell*', 'max_interval': 60}]}]}

NETWORK_RULES_DOC = {'version': 1, 'suppress_window': 30.0, 'flow_timeout': 60.0,
    'flows_max': 500, 'rules': [
    {'id': 'NET-C2-PORT', 'kind': 'packet', 'severity': 'high', 'enabled': True, 'version': 1,
     'description': 'Обращение к известному порту C2',
     'condition': {'all': [{'feature': 'dst_port', 'op': 'eq', 'value': 4444},
                           {'feature': 'proto', 'op': 'eq', 'value': 'tcp'}]}},
    {'id': 'NET-BEACON', 'kind': 'flow', 'severity': 'high', 'enabled': True, 'version': 1,
     'description': 'Маяк: число пакетов потока выше порога',
     'condition': {'all': [{'feature': 'packets', 'op': 'ge', 'value': 5}]}},
    {'id': 'NET-DNS-MAL', 'kind': 'packet', 'severity': 'critical', 'enabled': True, 'version': 1,
     'description': 'DNS-запрос к вредоносному домену',
     'condition': {'all': [{'feature': 'dns_name', 'op': 'contains', 'value': 'evil-domain'}]}},
    {'id': 'NET-SCAN', 'kind': 'source', 'severity': 'medium', 'enabled': True, 'version': 1,
     'description': 'Сканирование портов с одного источника',
     'condition': {'all': [{'feature': 'distinct_dst_ports', 'op': 'ge', 'value': 6}]}}]}

def ensure_datasets(data_dir: str, force: bool = False) -> dict:
    from signature_db import build_signature_db
    os.makedirs(data_dir, exist_ok=True)
    p = {'db': os.path.join(data_dir, 'signatures.db'),
         'rules': os.path.join(data_dir, 'rules.json'),
         'scenarios': os.path.join(data_dir, 'scenarios.json'),
         'net': os.path.join(data_dir, 'network_rules.json')}
    if force or not os.path.isfile(p['db']): build_signature_db(p['db'], build_signatures(), 1)
    for key, doc in (('rules', RULES_DOC), ('scenarios', SCENARIOS_DOC), ('net', NETWORK_RULES_DOC)):
        if force or not os.path.isfile(p[key]):
            with open(p[key], 'w', encoding='utf-8') as f: json.dump(doc, f, ensure_ascii=False)
    return p

def write_demo_files(directory: str):
    """Тестовые объекты + служебный каталог + ссылка-цикл (п. 3.5, 3.8)."""
    os.makedirs(os.path.join(directory, 'sub'), exist_ok=True)
    os.makedirs(os.path.join(directory, '_service'), exist_ok=True)
    items = {'virus.bin': VIRUS_BODY, 'boundary.bin': BOUNDARY_BODY, 'app.exe': APP_EXE,
             'clean.txt': CLEAN_TXT, os.path.join('sub', 'notes.md'): CLEAN_TXT,
             'report.pdf': PACKED_PDF, 'update.exe': INJECTOR_EXE, 'broken.exe': BROKEN_EXE,
             os.path.join('_service', 'state.dat'): b'internal service data'}
    for rel, data in items.items():
        with open(os.path.join(directory, rel), 'wb') as f: f.write(data)
    try:
        link = os.path.join(directory, 'sub', 'loop_link')
        if not os.path.islink(link): os.symlink(directory, link)
    except OSError: pass
    return sorted(items.keys())

# ------------------------------------------------------------- генератор demo.pcap
def _eth(payload, etype=0x0800): return b'\x00' * 12 + struct.pack('!H', etype) + payload
def _ipv4(proto, src, dst, payload, frag_off=0):
    return struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(payload), 0x1234,
                       frag_off & 0x1FFF, 64, proto, 0,
                       socket.inet_pton(socket.AF_INET, src),
                       socket.inet_pton(socket.AF_INET, dst)) + payload
def _ipv6(proto, src, dst, payload):
    return struct.pack('!IHBB16s16s', 0x60000000, len(payload), proto, 64,
                       socket.inet_pton(socket.AF_INET6, src),
                       socket.inet_pton(socket.AF_INET6, dst)) + payload
def _tcp(sp, dp, flags=0x18): return struct.pack('!HHIIBBHHH', sp, dp, 1, 0, 0x50, flags, 8192, 0, 0)
def _udp(sp, dp, payload): return struct.pack('!HHHH', sp, dp, 8 + len(payload), 0) + payload
def _dns_q(name):
    q = b''
    for lab in name.split('.'):
        b = lab.encode('ascii'); q += bytes([len(b)]) + b
    return struct.pack('!HHHHHH', 0x1234, 0x0100, 1, 0, 0, 0) + q + b'\x00' + struct.pack('!HH', 1, 1)

def build_demo_pcap(path: str) -> int:
    """C2-маяк, вредоносный DNS, сканирование портов, фрагмент, IPv6, чистый поток."""
    recs, ts = [], 1700000000.0
    def add(frame):
        nonlocal ts; recs.append((ts, frame)); ts += 1.0
    for i in range(6): add(_eth(_ipv4(6, '192.168.1.20', '203.0.113.66', _tcp(50000, 4444))))
    add(_eth(_ipv4(17, '192.168.1.20', '8.8.8.8', _udp(5353, 53, _dns_q('c2.evil-domain.test')))))
    for port in (21, 22, 23, 25, 80, 443, 3389):
        add(_eth(_ipv4(6, '198.51.100.7', '192.168.1.10', _tcp(40000, port, 0x02))))
    add(_eth(_ipv4(6, '198.51.100.7', '192.168.1.10', b'\x00' * 8, frag_off=1)))
    add(_eth(_ipv6(6, '2001:db8::1', '2001:db8::2', _tcp(1234, 80)), etype=0x86dd))
    add(_eth(_ipv4(6, '192.168.1.20', '93.184.216.34', _tcp(53000, 443))))
    add(_eth(_ipv4(6, '93.184.216.34', '192.168.1.20', _tcp(443, 53000))))
    with open(path, 'wb') as f:
        f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for t, frame in recs:
            f.write(struct.pack('<IIII', int(t), int((t - int(t)) * 1e6), len(frame), len(frame)))
            f.write(frame)
    return len(recs)
