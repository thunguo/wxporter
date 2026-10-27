"""Only synthetic fixtures: no user chats, applications, or keys."""
import base64
import hashlib
import importlib.util
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location('conversations', Path(__file__).resolve().parent / 'conversations.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def table(uid):
    return 'Msg_' + hashlib.md5(uid.encode()).hexdigest()


def write_sql(path, sql, rows=()):
    path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(path) as db:
        db.executescript(sql)
        for query, params in rows:
            db.execute(query, params)


class DiscoveryAndExport(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='wx-conversations-fixture-')
        self.base = Path(self.temp.name)
        self.root = self.base / 'db_storage'
        self.alice, self.bob, self.group = 'wxid_alice', 'wxid_bob', '77@chatroom'
        self.hidden = 'unmapped-fixture'
        write_sql(self.root / 'contact/contact.db',
                  'CREATE TABLE contact(username TEXT, nick_name TEXT, remark TEXT);',
                  [('INSERT INTO contact VALUES (?,?,?)', (self.alice, 'Alice', 'Alice Remark')),
                   ('INSERT INTO contact VALUES (?,?,?)', (self.bob, 'Bob', ''))])
        write_sql(self.root / 'session/session.db', 'CREATE TABLE SessionTable(username TEXT);',
                  [('INSERT INTO SessionTable VALUES (?)', (self.group,))])
        schema = 'CREATE TABLE Name2Id(user_name TEXT);'
        cols = '(local_id INTEGER,server_id INTEGER,local_type INTEGER,sort_seq INTEGER,real_sender_id INTEGER,create_time INTEGER,message_content BLOB,packed_info_data BLOB)'
        schema += ''.join('CREATE TABLE "' + table(uid) + '" ' + cols + ';' for uid in (self.alice, self.group, self.hidden))
        write_sql(self.root / 'message/message_0.db', schema,
                  [('INSERT INTO Name2Id VALUES (?)', (self.alice,)),
                   ('INSERT INTO Name2Id VALUES (?)', (self.bob,)),
                   ('INSERT INTO "' + table(self.alice) + '" VALUES (?,?,?,?,?,?,?,?)',
                    (11, 2**60, 1, 1, 1, 1700000001, b'hello\x00world', b'\x00\xff')),
                   ('INSERT INTO "' + table(self.group) + '" VALUES (?,?,?,?,?,?,?,?)',
                    (12, 42, 3, 2, 2, 1700000002, b'\xff\x00', b'payload')),
                   ('INSERT INTO "' + table(self.hidden) + '" VALUES (?,?,?,?,?,?,?,?)',
                    (13, None, 999, 3, None, 1700000003, b'\x00\xff', b''))])
        schema = 'CREATE TABLE Name2Id(user_name TEXT);CREATE TABLE "' + table(self.alice) + '" ' + cols + ';'
        write_sql(self.root / 'message/message_1.db', schema,
                  [('INSERT INTO Name2Id VALUES (?)', (self.bob,)),
                   ('INSERT INTO Name2Id VALUES (?)', (self.alice,)),
                   ('INSERT INTO "' + table(self.alice) + '" VALUES (?,?,?,?,?,?,?,?)',
                    (21, 77, 1, 4, 1, 1700000000, 'from bob', b''))])
        write_sql(self.root / 'message/message_fts.db', 'CREATE TABLE ignored(x);')

    def tearDown(self):
        self.temp.cleanup()

    def test_discovery_coverage_and_selection(self):
        found = module.discover(self.root)
        rows = {x['id']: x for x in found['conversations']}
        self.assertEqual(found['message_tables'], 4)
        self.assertEqual(found['source_rows'], 4)
        self.assertEqual(rows[self.alice]['display_name'], 'Alice Remark')
        self.assertEqual(rows[self.group]['kind'], 'group')
        self.assertEqual(rows[self.alice]['source_rows'], 2)
        unresolved = [x for x in rows if x.startswith('unresolved:')]
        self.assertEqual(len(unresolved), 1)
        self.assertTrue(any(w['code'] == 'table_unresolved' for w in found['warnings']))
        out = self.base / 'export'
        report = module.export(self.root, out, [self.alice])
        messages = [json.loads(x) for x in (out / self.alice / 'history.jsonl').read_text().splitlines()]
        self.assertEqual(len(messages), 2)
        self.assertEqual([x['sender_id'] for x in messages], [self.bob, self.alice])
        self.assertEqual(messages[1]['text'], 'hello\x00world')
        self.assertEqual(messages[1]['raw_fields']['server_id'], {'encoding': 'int64_decimal', 'data': str(2**60)})
        self.assertEqual(base64.b64decode(messages[1]['raw_fields']['packed_info_data']['data']), b'\x00\xff')
        self.assertFalse((out / self.group).exists())
        self.assertEqual(report['exported_rows'], 2)
        self.assertEqual(report['status'], 'partial')  # unresolved source table was disclosed

    def test_media_and_unresolved_are_explicit(self):
        found = module.discover(self.root)
        unknown = next(x['id'] for x in found['conversations'] if x['resolution'] == 'unresolved')
        out = self.base / 'multiple'
        report = module.export(self.root, out, [self.group, unknown])
        record = json.loads((out / self.group / 'history.jsonl').read_text().splitlines()[0])
        self.assertEqual(record['attachments'][0]['status'], 'not_processed')
        self.assertEqual(record['parse_status'], 'unsupported_message_type')
        self.assertEqual(report['messages_without_media_export'], 1)
        unresolved_record = json.loads((out / module._safe_component(unknown) / 'history.jsonl').read_text())
        self.assertEqual(base64.b64decode(unresolved_record['raw_fields']['message_content']['data']), b'\x00\xff')
        self.assertEqual(unresolved_record['type'], 'unknown')

    def test_never_overwrite_or_escape(self):
        self.assertNotIn('/', module._safe_component('../evil/path'))
        out = self.base / 'existing'
        out.mkdir()
        (out / 'sentinel').write_text('keep')
        with self.assertRaises(module.ConversationError):
            module.export(self.root, out, [self.alice])
        self.assertEqual((out / 'sentinel').read_text(), 'keep')
        with self.assertRaises(module.ConversationError):
            module.export(self.root, self.base / 'new', ['not-a-conversation'])

    def test_encrypted_sqlcipher_adapter(self):
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from sqlcipher_reader import Database
        passphrase = 'only-artificial-fixture'
        keys = {}
        for path in sorted(self.root.rglob('*.db')):
            encrypted = path.with_suffix('.encrypted')
            command = "ATTACH DATABASE '%s' AS encrypted KEY '%s';SELECT sqlcipher_export('encrypted');DETACH DATABASE encrypted;" % (encrypted, passphrase)
            subprocess.run(['sqlcipher', '-batch', str(path)], input=command, text=True,
                           capture_output=True, check=True)
            salt = encrypted.read_bytes()[:16]
            keys[path.resolve()] = hashlib.pbkdf2_hmac('sha512', passphrase.encode(), salt, 256000, 32)
            os.replace(encrypted, path)

        def opener(path):
            return Database(path, keys[Path(path).resolve()])

        found = module.discover(self.root, opener=opener)
        self.assertEqual(found['source_rows'], 4)
        out = self.base / 'encrypted_export'
        report = module.export(self.root, out, [self.alice], opener=opener)
        self.assertEqual(report['exported_rows'], 2)
        record = json.loads((out / self.alice / 'history.jsonl').read_text().splitlines()[1])
        self.assertEqual(base64.b64decode(record['raw_fields']['packed_info_data']['data']), b'\x00\xff')


if __name__ == '__main__':
    unittest.main(verbosity=2)
