"""CLI integration tests with synthetic SQLCipher fixtures only."""
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from unittest.mock import patch

import wxexport


HERE = Path(__file__).resolve().parent


class CLIIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='wx-cli-fixture-')
        self.base = Path(self.temp.name)
        self.root = self.base/'db_storage'
        self.key_file = self.base/'keys.json'
        self.key = os.urandom(32)
        self.alice, self.bob = 'wxid_fixture_a', 'wxid_fixture_b'
        self.table_a = 'Msg_' + hashlib.md5(self.alice.encode()).hexdigest()
        self.table_b = 'Msg_' + hashlib.md5(self.bob.encode()).hexdigest()
        self._database('contact/contact.db', "CREATE TABLE contact(username TEXT,nick_name TEXT);"
                       "INSERT INTO contact VALUES('wxid_fixture_a','Alice');"
                       "INSERT INTO contact VALUES('wxid_fixture_b','Bob');")
        self._database('session/session.db', 'CREATE TABLE SessionTable(username TEXT);')
        self._database('message/message_0.db',
                       'CREATE TABLE Name2Id(user_name TEXT);'
                       "INSERT INTO Name2Id VALUES('wxid_fixture_a');"
                       "INSERT INTO Name2Id VALUES('wxid_fixture_b');"
                       'CREATE TABLE "'+self.table_a+'"(local_id INTEGER,server_id INTEGER,local_type INTEGER,real_sender_id INTEGER,create_time INTEGER,message_content BLOB);'
                       'CREATE TABLE "'+self.table_b+'"(local_id INTEGER,server_id INTEGER,local_type INTEGER,real_sender_id INTEGER,create_time INTEGER,message_content BLOB);'
                       'INSERT INTO "'+self.table_a+'" VALUES(1,11,1,1,1700000000,\'hello\');'
                       'INSERT INTO "'+self.table_b+'" VALUES(2,12,3,2,1700000001,X\'0102\');')
        values = {p.relative_to(self.root).as_posix():{'enc_key':self.key.hex()} for p in self.root.rglob('*.db')}
        self.key_file.write_text(json.dumps({'keys':values}), encoding='utf8')
        self.key_file.chmod(0o600)

    def tearDown(self):
        self.temp.cleanup()

    def _database(self, rel, statements):
        file = self.root/rel
        file.parent.mkdir(parents=True, exist_ok=True)
        sql = 'PRAGMA key="x\'%s\'";\n%s\n' % (self.key.hex(), statements)
        subprocess.run(['sqlcipher','-batch',str(file)], input=sql, text=True, capture_output=True, check=True)

    def _run(self, *arguments, input=None):
        cmd = [sys.executable,str(HERE/'wxexport.py'),'--snapshot',str(self.root),
               '--key-file',str(self.key_file),*arguments]
        return subprocess.run(cmd,input=input,text=True,capture_output=True,timeout=30)

    def test_manifest_bound_selection_and_stale_or_tampered_list(self):
        manifest = self.base/'list.json'
        listed = self._run('list','--manifest-out',str(manifest))
        self.assertEqual(listed.returncode, 0, listed.stderr)
        self.assertEqual(manifest.stat().st_mode & 0o777, 0o600)
        out = self.base/'out'
        result = self._run('export','--output',str(out),'--manifest',str(manifest),'--select','1')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((out/self.alice/'history.jsonl').is_file())
        self.assertFalse((out/self.bob).exists())
        data = json.loads(manifest.read_text())
        data['conversations'][0]['display_name'] = 'forged'
        manifest.write_text(json.dumps(data),encoding='utf8')
        result = self._run('export','--output',str(self.base/'tampered'),'--manifest',str(manifest),'--select','1')
        self.assertEqual(result.returncode, 2)
        self.assertFalse((self.base/'tampered').exists())
        self.assertIn('manifest list changed', result.stderr)

    def test_stable_id_and_partial_status(self):
        out = self.base/'partial'
        result = self._run('export','--output',str(out),'--id',self.bob)
        self.assertEqual(result.returncode, 3, result.stderr)
        record = json.loads((out/self.bob/'history.jsonl').read_text())
        self.assertEqual(record['attachments'][0]['status'],'not_processed')
        self.assertFalse((out/'INCOMPLETE').exists())
        result = self._run('export','--output',str(self.base/'bad'),'--select','1')
        self.assertEqual(result.returncode,2)
        self.assertFalse((self.base/'bad').exists())

    def test_changed_snapshot_rejected_for_number_selection(self):
        manifest = self.base/'list.json'
        self.assertEqual(self._run('list','--manifest-out',str(manifest)).returncode,0)
        changed = self.root/'message/message_0.db'
        sql = ('PRAGMA key="x\'%s\'"; INSERT INTO "%s" VALUES(3,13,1,1,1700000002,\'new\');' %
               (self.key.hex(), self.table_a))
        subprocess.run(['sqlcipher','-batch',str(changed)],input=sql,text=True,capture_output=True,check=True)
        result = self._run('export','--output',str(self.base/'changed'),'--manifest',str(manifest),'--select','1')
        self.assertEqual(result.returncode,2)
        self.assertIn('changed snapshot',result.stderr)

    def test_interactive_choice_and_no_overwrite(self):
        out = self.base/'choice'
        result = self._run('choose','--output',str(out),input='1\n')
        self.assertEqual(result.returncode,0,result.stderr)
        record = json.loads((out/self.alice/'history.jsonl').read_text())
        self.assertEqual(record['text'],'hello')
        result = self._run('choose','--output',str(out),input='1\n')
        self.assertEqual(result.returncode,2)
        self.assertTrue((out/self.alice/'history.jsonl').is_file())

    def test_partial_keys_continue_only_when_required_roles_ready(self):
        import key_capture
        fake = {'status':'partial','required_ready':True,'media_ready':True}
        args = ['--snapshot',str(self.root),'--key-file',str(self.key_file),
                'run','--no-media','--output',str(self.base/'run')]
        with patch.object(key_capture,'verify_existing',return_value=fake), patch('builtins.input',return_value='1'), \
             patch.object(wxexport,'_verify',return_value={'status':'complete','integrity':'passed'}), \
             redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            rc = wxexport.main(args)
        self.assertEqual(rc,3)
        self.assertTrue((self.base/'run'/self.alice/'history.jsonl').exists())
        fake['required_ready'] = False
        args[-1] = str(self.base/'blocked')
        with patch.object(key_capture,'verify_existing',return_value=fake), \
             redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            rc = wxexport.main(args)
        self.assertEqual(rc,2)
        self.assertFalse((self.base/'blocked').exists())

    def test_run_existing_snapshot_to_export_and_verify(self):
        out = self.base/'full_run'
        result = self._run('run','--no-media','--output',str(out),input='1\n')
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertTrue((out/self.alice/'history.jsonl').is_file())
        self.assertIn('"integrity": "passed"',result.stdout)
        result = subprocess.run([sys.executable,str(HERE/'wxexport.py'),'verify',str(out)],
                                text=True,capture_output=True,timeout=30)
        self.assertEqual(result.returncode,0,result.stderr)

    def test_snapshot_subcommand_uses_only_synthetic_data(self):
        import snapshot
        account = self.base/'account'
        account.mkdir()
        (account/'db_storage').symlink_to(self.root,target_is_directory=True)
        dest = self.base/'private_snapshot'
        with patch.object(snapshot,'running_under',return_value=0), \
             redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            rc = wxexport.main(['snapshot','--account-root',str(account),'--destination',str(dest)])
        self.assertEqual(rc,0)
        self.assertTrue((dest/'snapshot.json').is_file())
        self.assertFalse((dest/'INCOMPLETE').exists())

    def test_refuses_private_snapshot_and_keys_inside_source_tree(self):
        target = HERE/'private-state-test'
        with self.assertRaises(wxexport.UserError):
            wxexport.require_private_path(target)

    def test_rejects_incomplete_snapshot_and_run_defaults_to_media(self):
        marker = self.root.parent/'INCOMPLETE'
        marker.touch()
        result = self._run('list')
        self.assertEqual(result.returncode, 2)
        self.assertIn('INCOMPLETE', result.stderr)
        parser = wxexport._parser()
        self.assertTrue(parser.parse_args(['run', '--output', 'dest']).include_media)
        self.assertFalse(parser.parse_args(['run', '--output', 'dest', '--no-media']).include_media)

    def test_media_account_mismatch_never_creates_output(self):
        account = self.base/'account'
        live = account/'db_storage/message'
        live.mkdir(parents=True)
        # Use a differently keyed synthetic database as the live account.
        shutil.copy2(self.root/'contact/contact.db', live/'message_0.db')
        dest = self.base/'wrong_account_output'
        result = self._run('export','--output',str(dest),'--id',self.alice,
                           '--include-media','--account-root',str(account))
        self.assertEqual(result.returncode,2)
        self.assertIn('could not be matched',result.stderr)
        self.assertFalse(dest.exists())

    def test_capture_cleanup_must_be_complete_and_signature_unchanged(self):
        import key_capture
        state = self.base/'capture-state'
        state.mkdir()
        app = self.base/'fixture.app'
        app.mkdir()
        (state/'temporary-WeChat.disabled').mkdir()
        fingerprint = 'a'*64
        values = {'stage':'copy_disabled','original':str(app.resolve()),
                  'copy':str(state.resolve()/'temporary-WeChat.app'),'db_root':str(self.root.resolve()),
                  'original_signature_fingerprint':fingerprint}
        state_file = state/'state.json'
        state_file.write_text(json.dumps(values),encoding='utf8')
        state_file.chmod(0o600)
        with patch.object(key_capture,'processes_under',return_value=[]), \
             patch.object(key_capture,'signature_fingerprint',return_value=fingerprint), \
             patch.object(wxexport.subprocess,'run',return_value=subprocess.CompletedProcess([],0)):
            wxexport._assert_capture_cleanup(state,app,self.root)
            values['stage'] = 'manual_recovery_required'
            state_file.write_text(json.dumps(values),encoding='utf8')
            with self.assertRaises(wxexport.UserError):
                wxexport._assert_capture_cleanup(state,app,self.root)
            values['stage'] = 'copy_disabled'
            values['original_signature_fingerprint'] = 'b'*64
            state_file.write_text(json.dumps(values),encoding='utf8')
            with self.assertRaises(wxexport.UserError):
                wxexport._assert_capture_cleanup(state,app,self.root)


if __name__ == '__main__':
    unittest.main()
