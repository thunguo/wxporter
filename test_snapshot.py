"""Offline snapshots use only artificial data; no real WeChat access."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import snapshot


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='wx-snapshot-fixture-')
        self.base = Path(self.temp.name)
        self.source = self.base/'account/db_storage'
        (self.source/'message').mkdir(parents=True)
        (self.source/'message/message_0.db').write_bytes(b'fixture-database')
        (self.source/'message/message_0.db-wal').write_bytes(b'fixture-wal')
        (self.source/'message/other.kvdb').write_bytes(b'fixture-kvdb')

    def tearDown(self):
        self.temp.cleanup()

    def test_offline_copy_and_no_overwrite(self):
        dest = self.base/'snapshot'
        result = snapshot.create_snapshot(self.source,dest,check_process=False)
        self.assertTrue(result['verified_sha256'])
        self.assertEqual(result['file_count'],3)
        self.assertFalse((dest/'INCOMPLETE').exists())
        self.assertEqual((dest/'db_storage/message/message_0.db-wal').read_bytes(),b'fixture-wal')
        with self.assertRaises(snapshot.SnapshotError):
            snapshot.create_snapshot(self.source,dest,check_process=False)
        self.assertEqual((self.source/'message/message_0.db').read_bytes(),b'fixture-database')

    def test_symlink_rejected(self):
        (self.source/'message/link').symlink_to(self.base)
        with self.assertRaises(snapshot.SnapshotError):
            snapshot.create_snapshot(self.source,self.base/'out',check_process=False)
        self.assertFalse((self.base/'out').exists())

    def test_source_change_leaves_incomplete_marker(self):
        original = snapshot._sha256
        changed = [False]
        def alter(path):
            digest = original(path)
            if not changed[0] and Path(path).resolve().is_relative_to(self.source.resolve()):
                (self.source/'message/message_0.db').write_bytes(b'changed-fixture')
                changed[0] = True
            return digest
        with patch.object(snapshot,'_sha256',side_effect=alter):
            with self.assertRaises(snapshot.SnapshotError):
                snapshot.create_snapshot(self.source,self.base/'broken',check_process=False)
        self.assertTrue((self.base/'broken/INCOMPLETE').exists())


if __name__ == '__main__':
    unittest.main()
