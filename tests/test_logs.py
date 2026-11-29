# Copyright (c) 2026 shalexan
# SPDX-License-Identifier: GPL-2.0-or-later

from struct import pack_into, unpack_from
from unittest import TestCase

from mg05_service.logs import _crypt, decode_log, render_timeline


PAGE = 512
A1 = 768 * PAGE
A2 = 16_384 * PAGE


def capture(*, full=False, log=0x24):
    data = bytearray(A2 if full else A1)
    pack_into('<B3xI3H', data, 0, log, 57, 767, 16383, 16383)
    offset = PAGE

    def add(tag, body=b'', *, end=None):
        nonlocal offset
        size = end - offset if end else PAGE * (1 + (len(body) + PAGE - 1) // PAGE)
        pack_into('<4sII', data, offset, tag, size, 1)
        data[offset + PAGE:offset + PAGE + len(body)] = body
        offset += size

    add(b'GLST')
    getp = bytearray(512 + 1024)
    getp[:8] = b'GET PARA'
    pack_into('<IH', getp, 0xC, len(getp), 1)
    pack_into('<IH', getp, 512, 38, 1)
    getp[524:532] = b'XG00A1P1'
    for cylinder in range(39):
        pack_into('<IHHI', getp, 512 + 0x84 + 12 * cylinder, cylinder, 31, 1, 8)
    add(b'GETP', getp)

    ev01 = bytearray(1024)
    ev01[:2] = b'EV'
    pack_into('<4H', ev01, 16 * 0x35, 0, 0, 0, 7)
    add(b'EV01', ev01)

    errl = bytearray(PAGE)
    errl[0] = 1
    pack_into('<H', errl, 2, 1)
    errl[4 + 0x54] = 0x90
    errl[4 + 0x5B] = 5
    errl[4 + 0x65] = 0x50
    pack_into('<H', errl, 4 + 0x66, 0x0500)
    pack_into('<H', errl, 4 + 0x7A, 176)
    pack_into('<H', errl, 500, 1)
    pack_into('<H', errl, 510, (sum(unpack_from('<255H', errl)) + 0x8001) & 0xFFFF)
    add(b'ERRL', errl)
    add(b'RSV1', end=A1)

    if full:
        add(b'PLST')
        add(b'FREE', b'TOTAL SIZE24576\r\nCMD=35\r\nNonNCQ_CMD_ERR>CMD=35 cnd=01000000\r\n'
            b'Report_INV/ADR_Err>IDX=24 que_err=0420 host_state_flag1=0010\r\n'
            b'Report_Abort_Err(ONCE)>\r\nmap_error2>ERR=0420\r\nCMD_END\r\n'
            b'CMD=42\r\nNonNCQ_CMD_ERR>CMD=42 cnd=08000000\r\n'
            b'Report_Address_Err>\r\nmap_error2>ERR=1021\r\nCMD_END\r\n=== FREE LOG END ===')
        add(b'UART', b'Copyright 1994\r\nUSER FW VERSION GXF01A\r\n'
            b'FACTORY VERSION GXF01A1P\r\nSTATE:7788\r\nTRNS:01\r\n'
            b'Serial:EXAMPLE_PRIVATE\r\nCommand SRAM Dump\r\n c_cmd_code : 35\r\n'
            b' c_lba_low : 00000001\r\n c_lba_high : 0000\r\n'
            b' c_sector_cnt : 0021\r\nCopyright 2014')
        tsld = bytearray(512)
        pack_into('<IHi', tsld, 0, 0, 0x18, 0)
        tsld[34] = 1
        pack_into('<IH', tsld, 128, 7, 0x161)
        pack_into('<iII', tsld, 140, -801, 0, 0)
        tsld[162:168] = (75_000).to_bytes(6, 'little')
        tsld[174:182] = b'GX001A1P'
        tsld[256:384] = tsld[128:256]
        add(b'TSLD', tsld)
        add(b'RSVD', end=A2)
    return bytes(data)


class LogTests(TestCase):
    def test_full_dump_keeps_saved_uart_and_tsld_boot_separate(self):
        report = decode_log(capture(full=True))
        self.assertEqual(report['controller']['saved_states'], ['7788'])
        self.assertEqual(report['controller']['latest_boot']['firmware'], 'GX001A1P')
        self.assertEqual(report['controller']['command_sram']['lba'], 1)
        self.assertEqual(report['controller']['command_sram']['sector_count_raw'], 33)
        self.assertEqual(report['ev01_35_counters'], [0, 0, 0, 7])
        self.assertEqual([row['id'] for row in report['tsld']['records']], [0, 7])
        self.assertEqual(report['tsld']['records'][1]['signed_value_raw'], -801)
        self.assertEqual(report['tsld']['duplicate_records'], 1)
        self.assertEqual(report['free']['errors'][1]['result_raw'], '1021')
        self.assertEqual(len(report['free']['write_gate_events']), 1)
        failed = report['free']['write_gate_events'][0]
        self.assertEqual((failed['ata_opcode'], failed['condition'], failed['result_raw']), ('35', '01000000', '0420'))
        self.assertEqual(failed['reported_branch'], 'Report_Abort_Err')
        self.assertEqual(failed['transfer_markers'], [])
        self.assertNotIn('EXAMPLE_PRIVATE', str(report))
        timeline = render_timeline(report)
        self.assertIn('75.000 s', timeline)
        self.assertIn('GX001A1P', timeline)
        self.assertIn('may be stale', timeline)

    def test_area1_plain_and_encrypted_reports_agree(self):
        data = capture(log=0x25)
        plain = decode_log(data)
        encrypted = decode_log(data[:PAGE] + _crypt(data[PAGE:]))
        self.assertEqual(plain['area'], 'A1')
        self.assertEqual(plain['log_address'], '25')
        self.assertEqual(encrypted['encoding'], 'rc4')
        self.assertEqual(encrypted['decoded_sha256'], plain['decoded_sha256'])
        self.assertEqual(encrypted['getp'], plain['getp'])
        self.assertEqual(plain['getp']['geometry_sectors'], 312)
        self.assertEqual(plain['getp']['records'][0]['firmware'], 'GX001A1P')
        self.assertIsNone(plain['controller']['latest_boot'])
        self.assertEqual(plain['free']['status'], 'absent')
        self.assertIsNone(plain['tsld'])
        errl = encrypted['errl']
        self.assertEqual(errl['error_count'], 1)
        self.assertEqual(errl['invalid_word_sum_pages'], [])
        record = errl['records'][0]
        self.assertEqual((record['ata_status'], record['ata_error'], record['commands'][-1]['ata_opcode']), ('50', '05', '90'))
        self.assertEqual(record['vendor_word_raw'], '0500')

    def test_rejects_size_header_and_bad_section_boundary(self):
        data = bytearray(capture())
        with self.assertRaisesRegex(ValueError, '384 KiB or 8 MiB'):
            decode_log(data[:-1])
        header = data[0]
        data[0] = 0x23
        with self.assertRaisesRegex(ValueError, '24h or 25h'):
            decode_log(data)
        data[0] = header
        pack_into('<I', data, 516, PAGE - 1)
        with self.assertRaisesRegex(ValueError, 'section at page 1'):
            decode_log(data)
