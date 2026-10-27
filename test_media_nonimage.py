"""Synthetic-only tests; no real WeChat paths or account content."""
import datetime
import hashlib
import sqlite3
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from conversations import PlainDatabase
from media_nonimage import MediaResolver


class MediaTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='wx-media-nonimage-')
        self.root = Path(self.temp.name)
        self.account = self.root / 'account'
        self.db = self.root / 'snapshot/db_storage'
        self.assets = self.root / 'out/assets'
        (self.db / 'message').mkdir(parents=True)
        self.account.mkdir()
        self.assets.mkdir(parents=True)
        self.resolver = MediaResolver(self.account, self.db, PlainDatabase, self.assets)
        self.timestamp = 1700000000
        self.month = datetime.datetime.fromtimestamp(self.timestamp).strftime('%Y-%m')

    def tearDown(self):
        self.temp.cleanup()

    def create_voice_db(self, n, rows):
        with sqlite3.connect(self.db / 'message' / ('media_%d.db' % n)) as c:
            c.executescript('CREATE TABLE Name2Id(user_name TEXT); CREATE TABLE VoiceInfo(chat_name_id INTEGER, svr_id INTEGER, voice_data BLOB);')
            ids = {}
            for chat, sid, data in rows:
                if chat not in ids:
                    ids[chat] = c.execute('INSERT INTO Name2Id(user_name) VALUES(?)', (chat,)).lastrowid
                c.execute('INSERT INTO VoiceInfo VALUES(?,?,?)', (ids[chat], sid, data))

    def test_voice_identity_and_ambiguity(self):
        payload = b'\x02#!SILK_V3\x00synthetic'
        self.create_voice_db(0, [('alice', 10, payload), ('bob', 10, b'not alices voice')])
        self.create_voice_db(1, [])
        result = self.resolver.voice('alice', '10')
        self.assertEqual(result['status'], 'available')
        self.assertEqual(result['format'], 'silk')
        self.assertEqual((self.assets.parent / result['path']).read_bytes(), payload)
        self.assertEqual(self.resolver.voice('carol', 10)['status'], 'missing_local')
        self.assertEqual(self.resolver.voice('alice', 0)['status'], 'metadata_missing')
        self.create_voice_db_duplicate()
        self.assertEqual(self.resolver.voice('alice', 10)['status'], 'ambiguous')

    def create_voice_db_duplicate(self):
        with sqlite3.connect(self.db / 'message/media_1.db') as c:
            c.execute('INSERT INTO Name2Id(user_name) VALUES(?)', ('alice',))
            c.execute('INSERT INTO VoiceInfo VALUES(1,?,?)', (10, b'other'))

    def test_file_hash_and_symlink_guard(self):
        source = self.account / 'msg/file' / self.month / 'synthetic.pdf'
        source.parent.mkdir(parents=True)
        payload = b'%PDF artificial fixture bytes'
        source.write_bytes(payload)
        digest = hashlib.md5(payload).hexdigest()
        xml = ('<msg><appmsg><title>synthetic.pdf</title><type>6</type><appattach>'
               '<totallen>%d</totallen><md5>%s</md5></appattach></appmsg></msg>' % (len(payload), digest)).encode()
        result = self.resolver.file(xml, self.timestamp)
        self.assertEqual(result['status'], 'available')
        self.assertEqual((self.assets.parent / result['path']).read_bytes(), payload)
        bad = xml.replace(b'synthetic.pdf', b'../synthetic.pdf')
        self.assertEqual(self.resolver.file(bad, self.timestamp)['status'], 'unsafe_metadata')
        source.unlink()
        external = self.root / 'external.pdf'
        external.write_bytes(payload)
        source.symlink_to(external)
        self.assertNotEqual(self.resolver.file(xml, self.timestamp)['status'], 'available')
        self.assertEqual(self.resolver.file(b'<!DOCTYPE a><a/>', self.timestamp)['status'], 'unsafe_metadata')

    def test_video_candidate_and_ambiguity(self):
        folder = self.account / 'msg/video' / self.month
        folder.mkdir(parents=True)
        digest = 'a' * 32
        video = folder / (digest + '.mp4')
        subprocess.run(['ffmpeg', '-v', 'error', '-f', 'lavfi', '-i', 'color=red:s=16x16:d=0.1',
                        '-an', '-c:v', 'mpeg4', '-y', str(video)], capture_output=True, check=True)
        with sqlite3.connect(self.db / 'message/message_resource.db') as c:
            c.executescript('CREATE TABLE ChatName2Id(user_name TEXT); CREATE TABLE MessageResourceInfo(message_id INTEGER, chat_id INTEGER, message_svr_id INTEGER, packed_info BLOB); CREATE TABLE MessageResourceDetail(message_id INTEGER, size INTEGER, status INTEGER, packed_info BLOB);')
            c.execute('INSERT INTO ChatName2Id(user_name) VALUES(?)', ('alice',))
            c.execute('INSERT INTO MessageResourceInfo VALUES(1,1,10,?)', (digest.encode(),))
            c.execute('INSERT INTO MessageResourceDetail VALUES(1,?,1,?)', (video.stat().st_size, b''))
        result = self.resolver.video('alice', 10, self.timestamp)
        self.assertEqual(result['status'], 'candidate')
        self.assertEqual((self.assets.parent / result['path']).read_bytes(), video.read_bytes())
        original = video.read_bytes()
        real_run = subprocess.run
        def replace_source_after_probe(*args, **kwargs):
            output = real_run(*args, **kwargs)
            if Path(args[0][0]).name == 'ffprobe':
                # Simulate WeChat changing the live source after validation.
                video.write_bytes(b'\x00' * len(original))
            return output
        with patch('media_nonimage.subprocess.run', side_effect=replace_source_after_probe):
            raced = self.resolver.video('alice', 10, self.timestamp)
        self.assertEqual(raced['status'], 'candidate')
        self.assertEqual((self.assets.parent / raced['path']).read_bytes(), original)
        video.write_bytes(original)
        (folder / (digest + '-other.mp4')).write_bytes(video.read_bytes())
        self.assertEqual(self.resolver.video('alice', 10, self.timestamp)['status'], 'ambiguous')

    def test_video_with_same_prefix_poster_and_unrelated_poster(self):
        folder = self.account / 'msg/video' / self.month
        folder.mkdir(parents=True)
        digest = 'a' * 32
        video = folder / (digest + '.mp4')
        poster = folder / (digest + '.jpg')
        subprocess.run(['ffmpeg', '-v', 'error', '-f', 'lavfi', '-i', 'color=red:s=16x16:d=0.1',
                        '-an', '-c:v', 'mpeg4', '-y', str(video)], capture_output=True, check=True)
        subprocess.run(['ffmpeg', '-v', 'error', '-f', 'lavfi', '-i', 'color=blue:s=16x16',
                        '-frames:v', '1', '-update', '1', '-y', str(poster)], capture_output=True, check=True)
        with sqlite3.connect(self.db / 'message/message_resource.db') as c:
            c.executescript('CREATE TABLE ChatName2Id(user_name TEXT); CREATE TABLE MessageResourceInfo(message_id INTEGER, chat_id INTEGER, message_svr_id INTEGER, packed_info BLOB); CREATE TABLE MessageResourceDetail(message_id INTEGER, size INTEGER, status INTEGER, packed_info BLOB);')
            c.execute('INSERT INTO ChatName2Id(user_name) VALUES(?)', ('alice',))
            c.execute('INSERT INTO MessageResourceInfo VALUES(1,1,10,?)', (digest.encode(),))
            c.execute('INSERT INTO MessageResourceDetail VALUES(1,?,1,?)', (video.stat().st_size, b''))
            c.execute('INSERT INTO MessageResourceDetail VALUES(1,?,1,?)', (poster.stat().st_size, b''))
        result = self.resolver.video('alice', 10, self.timestamp)
        self.assertEqual(result['status'], 'candidate')
        self.assertEqual(result['poster']['status'], 'candidate')
        self.assertEqual((self.assets.parent / result['path']).read_bytes(), video.read_bytes())
        self.assertEqual((self.assets.parent / result['poster']['path']).read_bytes(), poster.read_bytes())
        # Multiple videos must never be resolved by choosing one.
        (folder / (digest + '-other.mp4')).write_bytes(video.read_bytes())
        self.assertEqual(self.resolver.video('alice', 10, self.timestamp)['status'], 'ambiguous')
        (folder / (digest + '-other.mp4')).unlink()
        # A different metadata-derived prefix is not a safe poster association.
        other = 'b' * 32
        poster.rename(folder / (other + '.jpg'))
        with sqlite3.connect(self.db / 'message/message_resource.db') as c:
            c.execute('UPDATE MessageResourceInfo SET packed_info=? WHERE message_id=1',
                      ((digest + ' ' + other).encode(),))
        self.assertEqual(self.resolver.video('alice', 10, self.timestamp)['status'], 'ambiguous')


if __name__ == '__main__':
    unittest.main()
