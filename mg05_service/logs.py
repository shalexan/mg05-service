# Copyright (c) 2026 shalexan
# SPDX-License-Identifier: GPL-2.0-or-later

"""Read saved Toshiba MG05 log 24h and 25h captures offline."""

from hashlib import sha256
import re
from struct import unpack_from


PAGE = 512
A1_PAGES = 768
A2_PAGES = 16_384
_TELEMETRY_KEY = bytes.fromhex('bf9886af4c')
_SECTION_TAG = re.compile(rb'[A-Z0-9 ]{4}')
_FREE_END = b'=== FREE LOG END ==='
_FREE_COMMAND = re.compile(r'^CMD=([0-9A-F]{2})$', re.MULTILINE)
_FREE_CONDITION = re.compile(r'NonNCQ_CMD_ERR>CMD=([0-9A-F]{2}) cnd=([0-9A-F]{8})\b')
_FREE_RESULT = re.compile(r'^map_error2?>ERR=([0-9A-F]{4})\b', re.MULTILINE)
_FREE_BRANCH = re.compile(r'^(Report_Address_Err|Report_Abort_Err|ILLEGAL_CMD)\b', re.MULTILINE)
_WRITE_OPCODES = {'30', '34', '35', '39', '3D', '3F', '61', 'CA'}
_SRAM_FIELDS = {
    'cmd_code': 2, 'lba_low': 8, 'lba_high': 4, 'device_head': 2,
    'feature': 4, 'sector_cnt': 4, 'transfer_byte': 8, 'timer': 8,
}


def _crypt(data):
    state = list(range(256))
    right = 0
    for left in range(256):
        right = (right + state[left] + _TELEMETRY_KEY[left % len(_TELEMETRY_KEY)]) & 0xFF
        state[left], state[right] = state[right], state[left]

    plain = bytearray(len(data))
    left = right = 0
    for offset, value in enumerate(data):
        left = (left + 1) & 0xFF
        right = (right + state[left]) & 0xFF
        state[left], state[right] = state[right], state[left]
        plain[offset] = value ^ state[(state[left] + state[right]) & 0xFF]
    return bytes(plain)


def _directory(data):
    entries = []
    offset = PAGE
    tags = set()
    while offset < len(data):
        tag, size, revision = unpack_from('<4sII', data, offset)
        name = tag.decode('ascii').rstrip() if _SECTION_TAG.fullmatch(tag) else ''
        if not name or name in tags or size < PAGE or size % PAGE or offset + size > len(data):
            raise ValueError(f'Invalid MG05 section at page {offset // PAGE} (length {size})')
        tags.add(name)
        entries.append({'tag': name, 'offset': offset, 'length': size, 'revision': revision,
                        'first_page': offset // PAGE, 'last_page': (offset + size) // PAGE - 1})
        offset += size
    if [entry['tag'] for entry in entries[:2]] != ['GLST', 'GETP']:
        raise ValueError('Expected MG05 GLST and GETP at the start of A1')
    if len(data) == A2_PAGES * PAGE and not any(
        entry['first_page'] == A1_PAGES and entry['tag'] == 'PLST' for entry in entries
    ):
        raise ValueError('Expected MG05 PLST at the start of A2')
    return entries


def _parse_free(data):
    report = {'status': 'absent', 'errors': [], 'write_gate_events': []}
    if data is None:
        return report
    start = data.find(b'TOTAL SIZE')
    end = data.find(_FREE_END, start) if start >= 0 else -1
    if end < 0:
        return dict(report, status='unrecognized')
    report['status'] = 'parsed'
    trace = data[start:end].decode('ascii', errors='replace').replace('\r\n', '\n').replace('\r', '\n')
    commands = list(_FREE_COMMAND.finditer(trace))
    ends = [match.start() for match in commands] + [len(trace)]
    line, previous_offset = 1, 0
    for command, offset, limit in zip([None, *commands], [0, *ends[:-1]], ends):
        line += trace.count('\n', previous_offset, offset)
        previous_offset = offset
        block = trace[offset:limit]
        condition = _FREE_CONDITION.search(block)
        branch = _FREE_BRANCH.search(block)
        result = _FREE_RESULT.search(block)
        if command is None and condition is None:
            continue
        opcode = (command or condition)[1]
        if not opcode or not (condition or branch or (result and result[1] != '0000')):
            continue
        flags = condition[2] if condition and condition[1] == opcode else None
        transfer_markers = [marker for marker in ('OPEN DISK W', 'START_XFER>', 'START_XFER_TO_BUF')
                            if marker in block]
        row = {'line': line, 'ata_opcode': opcode, 'condition': flags,
               'reported_branch': branch[1] if branch else None,
               'result_raw': result[1] if result else None,
               'transfer_markers': transfer_markers}
        report['errors'].append(row)
        if opcode in _WRITE_OPCODES and flags == '01000000':
            report['write_gate_events'].append(row)
    return report


def _parse_uart(data):
    report = {'uart_status': 'absent', 'saved_states': [], 'saved_user_firmware': [],
              'saved_factory_firmware': [], 'saved_trns_raw': [], 'command_sram': None}
    if data is None:
        return report
    text_region = data[:0x8200]
    start = text_region.find(b'Copyright 1994')
    if start < 0:
        return dict(report, uart_status='unrecognized')
    end = text_region.find(b'Copyright 2014', start)
    if end < 0:
        end = start + 4096
    text = '\n'.join(line.decode('ascii').strip() for line in re.findall(rb'[ -~]{4,}', text_region[start:end]))
    report.update(
        uart_status='parsed',
        saved_states=re.findall(r'^STATE:\s*([0-9A-F]{4})$', text, re.MULTILINE),
        saved_user_firmware=re.findall(r'^USER FW VERSION\s+(GX[A-Z0-9]{2,6})$', text, re.MULTILINE),
        saved_factory_firmware=re.findall(r'^FACTORY VERSION\s+(GX[A-Z0-9]{6})$', text, re.MULTILINE),
        saved_trns_raw=re.findall(r'^TRNS:\s*([0-9A-F]{2})$', text, re.MULTILINE),
    )
    for sram in text.split('Command SRAM Dump')[1:]:
        fields = {}
        for name, width in _SRAM_FIELDS.items():
            value = re.search(rf'^c_{name} *: *([0-9A-F]{{{width}}})$', sram, re.MULTILINE)
            if value:
                fields[name] = int(value[1], 16)
        if 'cmd_code' in fields:
            report['command_sram'] = {
                'ata_opcode': f"{fields['cmd_code']:02X}",
                'lba': (fields['lba_high'] << 32) | fields['lba_low']
                if {'lba_low', 'lba_high'} <= fields.keys() else None,
                'sector_count_raw': fields.get('sector_cnt'), 'transfer_bytes_raw': fields.get('transfer_byte'),
                'device_head_raw': fields.get('device_head'), 'feature_raw': fields.get('feature'),
                'timer_raw': fields.get('timer'),
            }
    return report


def _parse_errl(data):
    if not data or len(data) % PAGE or data[0] != 1:
        return None
    count = unpack_from('<H', data, 500)[0]
    index = unpack_from('<H', data, 2)[0]
    pages = [data[offset:offset + PAGE] for offset in range(0, len(data), PAGE)]
    records = []
    invalid_word_sum_pages = []
    for page_number, page in enumerate(pages):
        # The saved ERRL uses a biased word sum over each page's first 255 words.
        *words, stored = unpack_from('<256H', page)
        if (sum(words) + 0x8001) & 0xFFFF != stored:
            invalid_word_sum_pages.append(page_number)
        for slot in range(4):
            offset = 4 + slot * 124
            row = page[offset:offset + 124]
            if not any(row):
                continue
            commands = []
            for position in range(0, 90, 18):
                command = row[position:position + 18]
                if any(command):
                    feature, sector_count = unpack_from('<HH', command, 1)
                    commands.append({'ata_opcode': f'{command[12]:02X}', 'feature_raw': feature,
                                     'sector_count_raw': sector_count,
                                     'uptime_ms': unpack_from('<I', command, 14)[0]})
            records.append({'slot': page_number * 4 + slot + 1, 'ata_status': f'{row[0x65]:02X}',
                            'ata_error': f'{row[0x5B]:02X}', 'lifetime_hours': unpack_from('<H', row, 0x7A)[0],
                            'vendor_word_raw': f"{unpack_from('<H', row, 0x66)[0]:04X}", 'commands': commands})
    return {'version': data[0], 'error_count': count, 'latest_slot_raw': index,
            'invalid_word_sum_pages': invalid_word_sum_pages,
            'records': records}


def _parse_getp(data):
    if not data or len(data) < PAGE or data[:8] != b'GET PARA':
        return None
    length, count = unpack_from('<IH', data, 0xC)
    if not count or length != PAGE + 1024 * count or length > len(data):
        return None
    blocks = []
    totals = {}
    for index in range(count):
        block = data[PAGE + index * 1024:PAGE + (index + 1) * 1024]
        zones = []
        first = 0
        for offset in range(0x84, 0x258, 12):
            last, flag, cylinders, sectors = unpack_from('<IHHI', block, offset)
            if not cylinders or not sectors or last + 1 != first + cylinders:
                return None
            flag_raw = f'{flag:04X}'
            zones.append({'first_cylinder': first, 'last_cylinder': last, 'flag_raw': flag_raw,
                          'cylinders': cylinders, 'sectors_per_track': sectors})
            first = last + 1
            totals[flag_raw] = totals.get(flag_raw, 0) + cylinders * sectors
        if unpack_from('<H', block, 4)[0] != count or unpack_from('<I', block)[0] != last:
            return None
        identifiers = block[0xC:0x26]
        identifiers = bytes(byte for pair in zip(identifiers[1::2], identifiers[::2]) for byte in pair)
        firmware = identifiers[:8]
        model = identifiers[8:].rstrip(b'\0 ')
        blocks.append({'index': index, 'zones': zones,
                       'firmware': firmware.decode('ascii') if re.fullmatch(rb'GX[A-Z0-9]{6}', firmware) else None,
                       'model': model.decode('ascii') if re.fullmatch(rb'TOSHIBA MG05[A-Z0-9]+', model) else None})
    return {'record_count': count, 'geometry_sectors': sum(totals.values()),
            'geometry_sectors_by_flag': totals, 'records': blocks}


def _parse_tsld(data):
    if not data or len(data) % 128:
        return None
    records, duplicates, conflicts = {}, 0, set()
    for offset in range(0, len(data), 128):
        row = data[offset:offset + 128]
        record_id, event = unpack_from('<IH', row)
        if not any(row) or row == b'\xff' * 128:
            continue
        firmware = row[0x2E:0x36]
        record = {'id': record_id, 'event': f'{event:04X}',
                  'address_raw': int.from_bytes(row[6:12], 'little'),
                  'signed_value_raw': unpack_from('<i', row, 0xC)[0],
                  'group_raw': unpack_from('<I', row, 0x18)[0],
                  'local_timer_ms': unpack_from('<I', row, 0x1C)[0],
                  'elapsed_ms': int.from_bytes(row[0x22:0x28], 'little'),
                  'word_3e_raw': f"{unpack_from('<H', row, 0x3E)[0]:04X}"}
        if event == 0x0161 and re.fullmatch(rb'GX[A-Z0-9]{6}', firmware):
            record['firmware'] = firmware.decode('ascii')
        if record_id in records:
            duplicates += 1
            if records[record_id] != record:
                conflicts.add(record_id)
        records.setdefault(record_id, record)
    return {'records': sorted(records.values(), key=lambda item: item['id']),
            'duplicate_records': duplicates, 'conflicting_ids': sorted(conflicts)}


def _parse_ev01(data):
    offset = 16 * 0x35
    if not data or len(data) < offset + 16 or data[:2] != b'EV':
        return None
    return {'counters': list(unpack_from('<4H', data, offset)),
            'elapsed_ms_raw': int.from_bytes(data[offset + 10:offset + 16], 'little')}


def decode_log(data: bytes) -> dict:
    """Decode a 384 KiB A1 or 8 MiB A2 file into structured, JSON-safe evidence."""
    if len(data) not in (A1_PAGES * PAGE, A2_PAGES * PAGE):
        raise ValueError('Expected a 384 KiB or 8 MiB Toshiba MG05 log capture')
    if data[0] not in (0x24, 0x25) or data[4:10] != bytes.fromhex('39000000ff02'):
        raise ValueError('Expected Toshiba MG05 log 24h or 25h with Area 1 ending at page 767')
    encrypted = data[PAGE:PAGE + 4] != b'GLST'
    plain = bytes(data[:PAGE]) + _crypt(data[PAGE:]) if encrypted else data
    directory = _directory(plain)
    formats = {'FREE', 'UART', 'ERRL', 'GETP', 'TSLD', 'EV01'}
    payloads = {item['tag']: plain[item['offset'] + PAGE:item['offset'] + item['length']]
                for item in directory if item['tag'] in formats}
    controller = _parse_uart(payloads.get('UART'))
    free = _parse_free(payloads.get('FREE'))
    tsld = _parse_tsld(payloads.get('TSLD'))
    errl = _parse_errl(payloads.get('ERRL'))
    getp = _parse_getp(payloads.get('GETP'))
    ev01 = _parse_ev01(payloads.get('EV01'))
    boot = next((row for row in reversed(tsld['records']) if row['event'] == '0161'), None) if tsld else None
    controller['latest_boot'] = dict(boot, firmware=boot.get('firmware')) if boot else None
    controller['saved_uart_may_be_stale'] = controller['uart_status'] == 'parsed'
    parse_status = {'FREE': free['status'] == 'parsed', 'UART': controller['uart_status'] == 'parsed',
                    'ERRL': errl is not None, 'GETP': getp is not None, 'TSLD': tsld is not None, 'EV01': ev01 is not None}
    warnings = [f'{tag} section data has an unrecognized layout' for tag in sorted(payloads) if not parse_status[tag]]
    if tsld and tsld['conflicting_ids']:
        warnings.append('TSLD has conflicting records for the same ID. The first observed record is shown.')
    return {'area': 'A2' if len(data) == A2_PAGES * PAGE else 'A1', 'capture_bytes': len(data),
            'log_address': f'{data[0]:02X}', 'encoding': 'rc4' if encrypted else 'decoded',
            'input_sha256': sha256(data).hexdigest(), 'decoded_sha256': sha256(plain).hexdigest(),
            'sections': directory, 'controller': controller, 'free': free, 'errl': errl, 'getp': getp, 'tsld': tsld,
            'ev01_35_counters': ev01['counters'] if ev01 else None, 'ev01_35': ev01, 'warnings': warnings}


def render_timeline(report: dict) -> str:
    """Render the saved evidence with each source's original ordering and time base."""
    lines = [f"MG05 log {report['log_address']}h {report['area']} ({report['encoding']})",
             'Sections  ' + ' '.join(item['tag'] for item in report['sections'])]
    controller = report['controller']
    if controller['saved_uart_may_be_stale']:
        states = ', '.join(controller['saved_states']) or 'unavailable'
        lines += ['', f'Saved UART  STATE {states} (may be stale)']
        if controller['command_sram']:
            command = controller['command_sram']
            lines.append(f"Saved Command SRAM  ATA {command['ata_opcode']}h, LBA {command['lba']}, "
                         f"raw sector count {command['sector_count_raw']}")
    if controller['latest_boot']:
        boot = controller['latest_boot']
        lines.append(f"Latest TSLD boot marker  #{boot['id']}  {boot['firmware'] or 'firmware unavailable'}")
    if report['getp']:
        geometry = report['getp']
        lines.append(f"GETP geometry  {geometry['record_count']} blocks, {geometry['geometry_sectors']:,} calculated sectors")
    if report['ev01_35_counters'] is not None:
        lines.append('EV01 event 0035h counters  ' + ', '.join(map(str, report['ev01_35_counters'])))
    if report['free']['status'] == 'parsed':
        errors = report['free']['errors']
        write_events = report['free']['write_gate_events']
        lines += ['', f'FREE  {len(errors)} saved error events in trace order, '
                      f'{len(write_events)} write commands with cnd=01000000']
        for row in errors:
            condition = f"  cnd={row['condition']}" if row['condition'] else ''
            result = f"  map={row['result_raw']}" if row['result_raw'] else ''
            branch = f"  {row['reported_branch']}" if row['reported_branch'] else ''
            lines.append(f"  line {row['line']:>5}  ATA {row['ata_opcode']}h{condition}{result}{branch}")
    if report['errl']:
        errl = report['errl']
        lines += ['', f"ERRL  {errl['error_count']} recorded errors ({len(errl['records'])} populated slots)"]
        if errl['invalid_word_sum_pages']:
            lines.append('  Pages with mismatched internal word sums  '
                         + ', '.join(map(str, errl['invalid_word_sum_pages'])))
        for row in errl['records']:
            command = row['commands'][-1]['ata_opcode'] + 'h' if row['commands'] else 'unknown'
            lines.append(f"  slot {row['slot']:>3}  {row['lifetime_hours']:>5} h  "
                         f"ATA {command}  status/error {row['ata_status']}/{row['ata_error']}  "
                         f"vendor word raw {row['vendor_word_raw']}")
    if report['tsld']:
        tsld = report['tsld']
        lines += ['', f"TSLD  {len(tsld['records'])} events by record ID, elapsed power-on time"]
        for row in tsld['records']:
            firmware = f"  firmware={row['firmware']}" if 'firmware' in row else ''
            lines.append(f"  #{row['id']:>5}  {row['elapsed_ms'] / 1000:>12.3f} s  event {row['event']}h  "
                         f"address_raw={row['address_raw']:012X}  value_raw={row['signed_value_raw']:+d}{firmware}")
    lines.extend(f'Warning  {message}' for message in report['warnings'])
    return '\n'.join(lines)
