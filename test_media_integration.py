"""Synthetic end-to-end selected chat + voice artifact association."""
import hashlib
import json
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path

from conversations import PlainDatabase, export
from selected_media import SelectedMedia


class MediaIntegrationTests(unittest.TestCase):
    def test_parallel_media_keeps_order_and_message_association(self):
        with tempfile.TemporaryDirectory(prefix='wx-export-concurrency-') as temp:
            base = Path(temp)
            root = base/'db_storage'
            for part in ('message', 'contact', 'session'):
                (root/part).mkdir(parents=True)
            chat = 'wxid_order_fixture'
            table = 'Msg_' + hashlib.md5(chat.encode()).hexdigest()
            with sqlite3.connect(root/'contact/contact.db') as db:
                db.execute('CREATE TABLE contact(username TEXT)')
                db.execute('INSERT INTO contact VALUES (?)', (chat,))
            with sqlite3.connect(root/'session/session.db') as db:
                db.execute('CREATE TABLE SessionTable(username TEXT)')
            with sqlite3.connect(root/'message/message_0.db') as db:
                db.execute('CREATE TABLE Name2Id(user_name TEXT)')
                db.execute('INSERT INTO Name2Id VALUES (?)', (chat,))
                db.execute('CREATE TABLE "' + table + '"(local_id INTEGER,server_id INTEGER,local_type INTEGER,real_sender_id INTEGER,create_time INTEGER,message_content BLOB)')
                db.executemany('INSERT INTO "' + table + '" VALUES (?,?,34,1,?,?)',
                               [(i, i, 1700000000+i, b'fixture') for i in range(1, 9)])
            lock = threading.Lock()
            active = [0, 0]
            def factory(uid, assets):
                def handler(row, kind):
                    with lock:
                        active[0] += 1
                        active[1] = max(active)
                    time.sleep((9-row['local_id']) * 0.005)
                    with lock:
                        active[0] -= 1
                    return {'status':'candidate','attachments':[{'path':None, 'fixture_id':row['local_id']}]}
                return handler
            out = base/'out'
            export(root, out, [chat], media_factory=factory, media_workers=4)
            records = [json.loads(line) for line in (out/chat/'history.jsonl').read_text().splitlines()]
            self.assertGreater(active[1], 1)
            self.assertEqual([x['attachments'][0]['fixture_id'] for x in records], list(range(1,9)))

    def test_selected_voice_is_attached_to_its_message(self):
        with tempfile.TemporaryDirectory(prefix='wx-export-integration-') as temp:
            base = Path(temp)
            root, account, app_data = base/'db_storage', base/'account', base/'app_data'
            (root/'message').mkdir(parents=True)
            (root/'contact').mkdir()
            (root/'session').mkdir()
            account.mkdir()
            app_data.mkdir()
            chat = 'wxid_synthetic_alice'
            table = 'Msg_' + hashlib.md5(chat.encode()).hexdigest()
            with sqlite3.connect(root/'contact/contact.db') as db:
                db.execute('CREATE TABLE contact(username TEXT, nick_name TEXT)')
                db.execute('INSERT INTO contact VALUES (?, ?)', (chat, 'Alice'))
            with sqlite3.connect(root/'session/session.db') as db:
                db.execute('CREATE TABLE SessionTable(username TEXT)')
            with sqlite3.connect(root/'message/message_0.db') as db:
                db.execute('CREATE TABLE Name2Id(user_name TEXT)')
                db.execute('INSERT INTO Name2Id VALUES (?)', (chat,))
                db.execute('CREATE TABLE "' + table + '"(local_id INTEGER,server_id INTEGER,local_type INTEGER,real_sender_id INTEGER,create_time INTEGER,message_content BLOB)')
                db.execute('INSERT INTO "' + table + '" VALUES (1,123,34,1,1700000000,?)', (b'fixture',))
            silk = b'\x02#!SILK_V3\x00synthetic voice'
            with sqlite3.connect(root/'message/media_0.db') as db:
                db.execute('CREATE TABLE Name2Id(user_name TEXT)')
                db.execute('CREATE TABLE VoiceInfo(chat_name_id INTEGER, svr_id INTEGER, voice_data BLOB)')
                db.execute('INSERT INTO Name2Id VALUES (?)', (chat,))
                db.execute('INSERT INTO VoiceInfo VALUES (1,123,?)', (silk,))
            out = base/'out'
            factory = lambda uid, assets: SelectedMedia(root, account, app_data, PlainDatabase, uid, assets)
            report = export(root, out, [chat], media_factory=factory)
            record = json.loads((out/chat/'history.jsonl').read_text())
            self.assertEqual(record['media_status'], 'available')
            self.assertEqual((out/chat/record['attachments'][0]['path']).read_bytes(), silk)
            self.assertEqual(report['media_status_counts'], {'voice:available': 1})
            self.assertEqual(report['messages_without_media_export'], 0)
            self.assertEqual(report['status'], 'partial')


if __name__ == '__main__':
    unittest.main()
