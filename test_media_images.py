"""Fully synthetic fixtures for image matching and DAT decode."""
import binascii
import datetime as dt
import hashlib
import os
import shutil
from pathlib import Path
import sqlite3
import struct
import subprocess
import tempfile
import unittest
import zlib

from conversations import PlainDatabase
from media_images import (V2_MAGIC, ImageExportError, decode_dat_parts, decode_image,
                          export_image, image_key_candidates, wxgf_first_frame)


def _chunk(kind, data):
    return (struct.pack('>I', len(data)) + kind + data
            + struct.pack('>I', binascii.crc32(kind + data) & 0xffffffff))


def _png(width=32, height=24):
    raw = b''.join(b'\x00' + b''.join(bytes(((x * 13 + y) % 256, (y * 23 + x) % 256,
                                              (x * y * 3) % 256)) for x in range(width))
                   for y in range(height))
    return (b'\x89PNG\r\n\x1a\n'
            + _chunk(b'IHDR', struct.pack('>IIBBBBB', width, height, 8, 2, 0, 0, 0))
            + _chunk(b'IDAT', zlib.compress(raw)) + _chunk(b'IEND', b''))


def _dat(data, key, xor_key):
    # OpenSSL command-line key is a fixed artificial test key only.
    a, x = 48, 13
    cipher = subprocess.run([shutil.which('openssl') or 'openssl', 'enc', '-aes-128-ecb', '-nosalt', '-K', key.hex()],
                            input=data[:a], capture_output=True, check=True).stdout
    return V2_MAGIC + struct.pack('<II', a, x) + b'\x00' + cipher + data[a:-x] + bytes(v ^ xor_key for v in data[-x:])


def _wxgf():
    # Two generated frames: the first PNG must not be labeled the full source.
    result = subprocess.run(['ffmpeg', '-v', 'error', '-f', 'lavfi', '-i',
                             'testsrc=size=64x48:rate=1', '-frames:v', '2',
                             '-c:v', 'libx265', '-preset', 'ultrafast', '-pix_fmt', 'yuv420p',
                             '-x265-params', 'pools=1:frame-threads=1:log-level=error',
                             '-f', 'hevc', 'pipe:1'], stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=30, check=True)
    assert result.stdout
    return b'wxgf' + b'synthetic-header' + result.stdout


class ImageFixtureTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='synthetic-images-')
        self.base = Path(self.temp.name)
        self.account = self.base / 'account'
        self.root = self.account / 'db_storage'
        (self.root / 'message').mkdir(parents=True)
        self.db = self.root / 'message/message_resource.db'
        self.app = self.base / 'app_data'
        (self.app / 'net/kvcomm').mkdir(parents=True)
        (self.app / 'net/kvcomm/key_42_test.statistic').touch()
        self.assets = self.base / 'assets'
        self.assets.mkdir()
        self.chat = 'synthetic_chat'
        self.identity = 'synthetic_self'
        self.server = 123456789
        self.timestamp = 1700000000
        self.month = dt.datetime.fromtimestamp(self.timestamp).strftime('%Y-%m')
        self.folder = self.account / 'msg/attach' / hashlib.md5(self.chat.encode()).hexdigest() / self.month / 'Img'
        self.folder.mkdir(parents=True)
        self.prefix = 'a1' * 16
        self.key = hashlib.md5(('42' + self.identity).encode()).hexdigest()[:16].encode()
        self.original = _png()
        self.payload = _dat(self.original, self.key, 42)
        self.path = self.folder / (self.prefix + '_h.dat')
        self.path.write_bytes(self.payload)
        with sqlite3.connect(self.db) as db:
            db.executescript('''CREATE TABLE ChatName2Id(user_name TEXT);
                CREATE TABLE MessageResourceInfo(message_id INTEGER,chat_id INTEGER,message_svr_id INTEGER,packed_info BLOB);
                CREATE TABLE MessageResourceDetail(message_id INTEGER,packed_info BLOB,size INTEGER,status INTEGER);''')
            db.execute('INSERT INTO ChatName2Id(user_name) VALUES(?)', (self.chat,))
            db.execute('INSERT INTO MessageResourceInfo VALUES(1,1,?,?)', (self.server, self.prefix.encode()))
            db.execute('INSERT INTO MessageResourceDetail VALUES(1,?,?,1)', (b'', len(self.payload)))

    def tearDown(self):
        self.temp.cleanup()

    def _export(self, **kwargs):
        params = dict(db_root=self.root, account_root=self.account, app_data=self.app,
                      opener=PlainDatabase, chat_id=self.chat, server_id=self.server,
                      timestamp=self.timestamp, identities=[self.identity], assets_dir=self.assets)
        params.update(kwargs)
        return export_image(**params)

    def test_v2_decode_and_original_preservation(self):
        keys = image_key_candidates(self.app, [self.identity])
        self.assertEqual(keys, [(self.key, 42)])
        decoded = decode_image(self.payload, keys)
        self.assertEqual(decoded['bytes'], self.original)
        result = self._export()
        self.assertEqual(result['status'], 'available_unverified_quality')
        self.assertEqual([x['role'] for x in result['assets']], ['encrypted_source', 'decoded'])
        self.assertEqual((self.base / result['assets'][0]['path']).read_bytes(), self.payload)
        self.assertEqual((self.base / result['assets'][1]['path']).read_bytes(), self.original)
        self.assertEqual(result['association'], 'unique_heuristic_metadata_match')

    def test_wrong_key_and_truncation(self):
        with self.assertRaises(ImageExportError):
            decode_image(self.payload, [(bytes(16), 42)])
        with self.assertRaises(ImageExportError):
            decode_dat_parts(self.payload[:30], self.key, 42)

    def test_wxgf_first_frame_preview_preserves_decoded_container(self):
        source = _wxgf()
        self.path.write_bytes(_dat(source, self.key, 42))
        with sqlite3.connect(self.db) as db:
            db.execute('UPDATE MessageResourceDetail SET size=?', (self.path.stat().st_size,))
        result = self._export()
        self.assertEqual(result['status'], 'first_frame_only')
        self.assertEqual([item['role'] for item in result['assets']],
                         ['encrypted_source', 'decoded', 'preview_first_frame'])
        self.assertEqual((self.base / result['assets'][1]['path']).read_bytes(), source)
        self.assertTrue((self.base / result['assets'][2]['path']).read_bytes().startswith(b'\x89PNG\r\n\x1a\n'))
        self.assertFalse(result['quality_verified'])

    def test_invalid_wxgf_remains_unsupported_and_original_retained(self):
        source = b'wxgf' + b'invalid-data-without-a-vps' * 20
        self.path.write_bytes(_dat(source, self.key, 42))
        with sqlite3.connect(self.db) as db:
            db.execute('UPDATE MessageResourceDetail SET size=?', (self.path.stat().st_size,))
        result = self._export()
        self.assertEqual(result['status'], 'unsupported_wxgf')
        self.assertEqual([item['role'] for item in result['assets']], ['encrypted_source', 'decoded'])
        self.assertEqual((self.base / result['assets'][1]['path']).read_bytes(), source)
        with self.assertRaises(ImageExportError):
            wxgf_first_frame(source)

    def test_ambiguous_and_missing_never_emit_asset(self):
        other = self.folder / (self.prefix + '_other.dat')
        other.write_bytes(self.payload)
        result = self._export()
        self.assertEqual(result['status'], 'ambiguous')
        self.assertEqual(result['assets'], [])
        self.assertEqual(list(self.assets.iterdir()), [])
        result = self._export(server_id=self.server + 1)
        self.assertEqual(result['status'], 'metadata_missing')
        self.assertEqual(result['reason'], 'resource_record_missing')
        self.assertEqual(result['assets'], [])

    def test_missing_metadata_is_not_reported_as_missing_file(self):
        with sqlite3.connect(self.db) as db:
            db.execute('UPDATE MessageResourceInfo SET packed_info=?', (b'',))
            db.execute('UPDATE MessageResourceDetail SET packed_info=?', (b'',))
        result = self._export()
        self.assertEqual(result['status'], 'metadata_missing')
        self.assertEqual(result['reason'], 'resource_metadata_missing')

    def test_known_variants_of_same_hash_are_all_preserved(self):
        (self.folder / (self.prefix + '.dat')).write_bytes(self.payload)
        (self.folder / (self.prefix + '_t.dat')).write_bytes(self.payload)
        result = self._export()
        self.assertEqual(result['status'], 'available_unverified_quality')
        self.assertEqual(result['association'], 'same_hash_known_variants_heuristic_metadata_match')
        self.assertEqual([item['variant'] for item in result['variants']], ['plain', 'h', 't'])
        self.assertEqual([item['status'] for item in result['variants']],
                         ['available_unverified_quality', 'available_unverified_quality', 'thumbnail_only'])
        self.assertEqual(len(result['assets']), 6)
        for item in result['variants']:
            self.assertEqual([asset['variant'] for asset in item['assets']], [item['variant']] * 2)
            self.assertEqual((self.base / item['assets'][0]['path']).read_bytes(), self.payload)
            self.assertEqual((self.base / item['assets'][1]['path']).read_bytes(), self.original)

    def test_multi_variant_failures_are_explicit_and_keep_sources(self):
        (self.folder / (self.prefix + '_t.dat')).write_bytes(self.payload)
        result = self._export(identities=[])
        self.assertEqual(result['status'], 'partial')
        self.assertEqual([item['status'] for item in result['variants']], ['decode_failed', 'decode_failed'])
        self.assertEqual(len(result['assets']), 2)
        self.assertTrue(all(asset['role'] == 'encrypted_source' for asset in result['assets']))

    def test_wxgf_and_thumbnail_group_reports_first_frame_only(self):
        wxgf = _wxgf()
        encoded_wxgf = _dat(wxgf, self.key, 42)
        self.path.write_bytes(encoded_wxgf)
        (self.folder / (self.prefix + '.dat')).write_bytes(encoded_wxgf)
        (self.folder / (self.prefix + '_t.dat')).write_bytes(self.payload)
        with sqlite3.connect(self.db) as db:
            db.execute('INSERT INTO MessageResourceDetail VALUES(1,?,?,1)', (b'', len(encoded_wxgf)))
        result = self._export()
        self.assertEqual(result['status'], 'first_frame_only')
        self.assertEqual([item['status'] for item in result['variants']],
                         ['first_frame_only', 'first_frame_only', 'thumbnail_only'])
        for variant in result['variants'][:2]:
            self.assertEqual(variant['assets'][-1]['role'], 'preview_first_frame')
            self.assertEqual((self.base / variant['assets'][1]['path']).read_bytes(), wxgf)

    def test_distinct_sized_variants_use_recorded_detail_sizes(self):
        payloads = [self.payload, _dat(_png(29, 23), self.key, 42), _dat(_png(25, 21), self.key, 42)]
        self.assertEqual(len({len(value) for value in payloads}), 3)
        (self.folder / (self.prefix + '.dat')).write_bytes(payloads[1])
        (self.folder / (self.prefix + '_t.dat')).write_bytes(payloads[2])
        with sqlite3.connect(self.db) as db:
            for value in payloads[1:]:
                db.execute('INSERT INTO MessageResourceDetail VALUES(1,?,?,1)', (b'', len(value)))
        result = self._export()
        self.assertEqual(result['status'], 'available_unverified_quality')
        self.assertEqual(len(result['variants']), 3)
        self.assertEqual({item['assets'][0]['size'] for item in result['variants']},
                         {len(value) for value in payloads})

    def test_distinct_hash_groups_remain_ambiguous(self):
        second = 'b2' * 16
        (self.folder / (second + '_t.dat')).write_bytes(self.payload)
        with sqlite3.connect(self.db) as db:
            db.execute('INSERT INTO MessageResourceDetail VALUES(1,?,?,1)', (second.encode(), len(self.payload)))
        result = self._export()
        self.assertEqual(result['status'], 'ambiguous')
        self.assertEqual(result['assets'], [])
        self.assertEqual(list(self.assets.iterdir()), [])

    def test_symlink_is_rejected(self):
        self.path.unlink()
        outside = self.base / 'outside.dat'
        outside.write_bytes(self.payload)
        self.path.symlink_to(outside)
        result = self._export()
        self.assertEqual(result['status'], 'missing_local')
        self.assertEqual(list(self.assets.iterdir()), [])

    def test_month_boundary_search_preserves_ambiguity(self):
        # A source device in another timezone can store a January timestamp
        # under December. Matching both copies is ambiguous, not deduplicated.
        self.timestamp = 1704067200  # 2024-01-01 00:00 UTC
        previous = dt.datetime.utcfromtimestamp(self.timestamp - 86400).strftime('%Y-%m')
        current = dt.datetime.utcfromtimestamp(self.timestamp).strftime('%Y-%m')
        base = self.account / 'msg/attach' / hashlib.md5(self.chat.encode()).hexdigest()
        old_dir, new_dir = base/previous/'Img', base/current/'Img'
        old_dir.mkdir(parents=True)
        new_dir.mkdir(parents=True)
        old = old_dir/self.path.name
        self.path.rename(old)
        self.assertEqual(self._export()['status'], 'available_unverified_quality')
        (new_dir/old.name).write_bytes(self.payload)
        self.assertEqual(self._export()['status'], 'ambiguous')

    def test_missing_image_key_retains_encrypted_source(self):
        result = self._export(identities=[])
        self.assertEqual(result['status'], 'decode_failed')
        self.assertEqual(result['reason'], 'image_key_unavailable')
        self.assertEqual(len(result['assets']), 1)
        self.assertEqual(result['assets'][0]['role'], 'encrypted_source')

    def test_missing_app_data_retains_encrypted_source(self):
        result = self._export(app_data=self.base / 'not-present')
        self.assertEqual(result['status'], 'decode_failed')
        self.assertEqual(result['reason'], 'image_key_source_unavailable')
        self.assertEqual(len(result['assets']), 1)

    def test_thumbnail_is_distinguished(self):
        self.path.rename(self.folder / (self.prefix + '_t.dat'))
        result = self._export()
        self.assertEqual(result['status'], 'thumbnail_only')
        self.assertEqual(len(result['assets']), 2)

    def test_plain_image_saved_without_duplicate(self):
        self.path.unlink()
        (self.folder / (self.prefix + '.png')).write_bytes(self.original)
        with sqlite3.connect(self.db) as db:
            db.execute('UPDATE MessageResourceDetail SET size=?', (len(self.original),))
        result = self._export()
        self.assertEqual(result['status'], 'available_unverified_quality')
        self.assertEqual(len(result['assets']), 1)
        self.assertEqual(result['assets'][0]['mime_type'], 'image/png')

    def test_plain_image_stored_as_dat_gets_recognizable_copy(self):
        self.path.write_bytes(self.original)
        with sqlite3.connect(self.db) as db:
            db.execute('UPDATE MessageResourceDetail SET size=?', (len(self.original),))
        result = self._export()
        self.assertEqual(result['status'], 'available_unverified_quality')
        self.assertEqual([x['role'] for x in result['assets']], ['source', 'decoded'])
        self.assertTrue(result['assets'][1]['path'].endswith('.png'))


if __name__ == '__main__':
    unittest.main()
