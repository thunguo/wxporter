import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from sqlcipher_reader import Database, DatabaseError


class SyntheticSQLCipherTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='wxexport-fixture-')
        self.path = Path(self.temp.name) / 'fixture.db'
        self.key = os.urandom(32)
        script = (
            "PRAGMA key = \"x'%s'\";\n" % self.key.hex()
            + "CREATE TABLE sample(id INTEGER, txt TEXT, blob BLOB, n INTEGER);\n"
            + "INSERT INTO sample VALUES(1,'中文',X'00010200FF',NULL);\n"
            + "INSERT INTO sample VALUES(2,'other',X'',17);\n"
        )
        subprocess.run(['sqlcipher', '-batch', str(self.path)], input=script,
                       text=True, capture_output=True, check=True)

    def tearDown(self):
        self.temp.cleanup()

    def test_roundtrip_blob_text_null_and_parameters(self):
        with Database(self.path, self.key) as db:
            rows = list(db.query('SELECT id,txt,blob,n FROM sample WHERE id=?', (1,)))
            self.assertEqual(rows, [{'id': 1, 'txt': '中文', 'blob': b'\x00\x01\x02\x00\xff', 'n': None}])
            self.assertEqual(list(db.query('SELECT id FROM sample WHERE txt=?', ('other',))), [{'id': 2}])
            self.assertEqual(list(db.query('SELECT id FROM sample WHERE blob=?', (b'',))), [{'id': 2}])

    def test_wrong_key_and_readonly(self):
        with self.assertRaises(DatabaseError):
            Database(self.path, bytes(32))
        with Database(self.path, self.key) as db:
            with self.assertRaises(DatabaseError):
                db.execute('DELETE FROM sample')
            self.assertEqual(list(db.query('SELECT count(*) AS n FROM sample'))[0]['n'], 2)


if __name__ == '__main__':
    unittest.main()
