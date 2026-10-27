"""Synthetic-only key reuse and cleanup tests: never opens a real WeChat app."""
import hashlib
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

import key_capture as module


class KeyReuseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='wx-key-verify-fixture-')
        self.base = Path(self.temp.name)
        self.dbroot = self.base/'db_storage'
        fixture = self.base/'fixture.db'
        password = b'synthetic-only-password'
        sql = ("PRAGMA key='synthetic-only-password';"
               "CREATE TABLE fixture(x);INSERT INTO fixture VALUES(1);")
        subprocess.run(['sqlcipher','-batch',str(fixture)], input=sql, text=True,
                       capture_output=True, check=True)
        page = fixture.read_bytes()[:4096]
        raw = hashlib.pbkdf2_hmac('sha512',password,page[:16],256000,32)
        self.keys = {}
        self.paths = ('contact/contact.db','session/session.db','message/message_0.db',
                      'message/message_resource.db','message/media_0.db','migrate/extra.db')
        for rel in self.paths:
            path = self.dbroot/rel
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(fixture,path)
            self.keys[rel] = {'enc_key':raw.hex()}
        self.keyfile = self.base/'keys.json'
        self.save_keys()

    def tearDown(self):
        self.temp.cleanup()

    def save_keys(self):
        self.keyfile.write_text(json.dumps({'keys':self.keys}), encoding='utf8')
        os.chmod(self.keyfile,0o600)

    def test_full_and_optional_missing_coverage(self):
        full = module.verify_existing(self.dbroot,self.keyfile)
        self.assertEqual(full['status'],'complete')
        self.assertTrue(full['required_ready'])
        self.assertTrue(full['media_ready'])
        self.assertEqual(full['verified_databases'],6)
        self.keys.pop('migrate/extra.db')
        self.save_keys()
        partial = module.verify_existing(self.dbroot,self.keyfile)
        self.assertEqual(partial['status'],'partial')
        self.assertEqual(partial['missing_databases'],1)
        self.assertTrue(partial['required_ready'])
        self.assertEqual(partial['roles']['other']['missing'],1)

    def test_wrong_essential_key_does_not_pass(self):
        self.keys['message/message_0.db']['enc_key'] = '00'*32
        self.save_keys()
        result = module.verify_existing(self.dbroot,self.keyfile)
        self.assertEqual(result['status'],'partial')
        self.assertFalse(result['required_ready'])
        self.assertEqual(result['roles']['message_shards']['invalid'],1)

    def test_media_missing_or_invalid_does_not_block_text(self):
        self.keys.pop('message/media_0.db')
        self.save_keys()
        result = module.verify_existing(self.dbroot,self.keyfile)
        self.assertTrue(result['required_ready'])
        self.assertFalse(result['media_ready'])
        self.keys['message/media_0.db'] = {'enc_key':'00'*32}
        self.save_keys()
        result = module.verify_existing(self.dbroot,self.keyfile)
        self.assertTrue(result['required_ready'])
        self.assertFalse(result['media_ready'])
        self.assertEqual(result['roles']['voice_shards']['invalid'],1)

    def test_short_empty_and_plaintext_are_reported_not_complete(self):
        (self.dbroot/'migrate/empty.db').write_bytes(b'')
        (self.dbroot/'migrate/short.kvdb').write_bytes(b'short')
        (self.dbroot/'migrate/plain.db').write_bytes(b'SQLite format 3\x00'+bytes(4080))
        result = module.verify_existing(self.dbroot,self.keyfile)
        self.assertEqual(result['status'],'partial')
        self.assertEqual(result['skipped_databases'],{'empty':1,'short':1,'plaintext_sqlite':1})
        self.assertEqual(result['skipped_roles']['other'],{'empty':1,'short':1,'plaintext_sqlite':1})
        self.assertTrue(result['required_ready'])

    def test_skipped_core_or_media_marks_corresponding_readiness(self):
        (self.dbroot/'message/message_1.db').write_bytes(b'short')
        result = module.verify_existing(self.dbroot,self.keyfile)
        self.assertFalse(result['required_ready'])
        self.assertTrue(result['media_ready'])
        (self.dbroot/'message/media_1.db').write_bytes(b'short')
        result = module.verify_existing(self.dbroot,self.keyfile)
        self.assertFalse(result['required_ready'])
        self.assertFalse(result['media_ready'])

    def test_only_skipped_databases_return_structured_failure(self):
        for rel in self.paths:
            (self.dbroot/rel).write_bytes(b'')
        result = module.verify_existing(self.dbroot,self.keyfile)
        self.assertEqual(result['status'],'failed')
        self.assertEqual(result['skipped_databases']['empty'],6)
        self.assertFalse(result['required_ready'])

    def test_permissions_symlink_and_missing_sqlcipher(self):
        os.chmod(self.keyfile,0o644)
        with self.assertRaises(ValueError):
            module.verify_existing(self.dbroot,self.keyfile)
        os.chmod(self.keyfile,0o600)
        link = self.base/'keys-link.json'
        link.symlink_to(self.keyfile)
        with self.assertRaises(ValueError):
            module.verify_existing(self.dbroot,link)
        with mock.patch.object(module.shutil,'which',return_value=None):
            result = module.verify_existing(self.dbroot,self.keyfile)
        self.assertFalse(result['required_ready'])
        self.assertFalse(result['sqlcipher_available'])
        self.assertEqual(result['unverified_databases'],6)
        self.assertEqual(result['invalid_databases'],0)

    def test_symlinked_candidate_is_not_silently_skipped(self):
        link = self.dbroot/'message'/'message_2.db'
        link.symlink_to(self.dbroot/'message'/'message_0.db')
        with self.assertRaises(ValueError):
            module.verify_existing(self.dbroot,self.keyfile)
        link.unlink()
        (self.dbroot/'other').symlink_to(self.dbroot/'message',target_is_directory=True)
        with self.assertRaises(ValueError):
            module.verify_existing(self.dbroot,self.keyfile)


class CleanupTests(unittest.TestCase):
    def test_capture_cleanup_failure_has_distinct_exit_code(self):
        with tempfile.TemporaryDirectory(prefix='wx-capture-flow-fixture-') as tmp:
            base=Path(tmp)
            app, root, state=base/'fake.app',base/'db',base/'private'
            app.mkdir()
            root.mkdir()
            args=argparse.Namespace(app=str(app),db_root=str(root),state_dir=str(state),timeout=10)
            with mock.patch.object(module.os,'uname') as uname, \
                 mock.patch.object(module,'processes_under',return_value=[]), \
                 mock.patch.object(module,'signature_fingerprint',return_value='synthetic'), \
                 mock.patch.object(module,'find_pages',return_value={'fake.db':bytes(4096)}), \
                 mock.patch.object(module.subprocess,'run') as run, \
                 mock.patch.object(module,'cleanup_capture',return_value=False), \
                 mock.patch.object(module,'emit'):
                uname.return_value.machine='arm64'
                run.return_value.returncode=3
                self.assertEqual(module.capture(args),2)

    def test_partial_capture_after_successful_cleanup_is_three(self):
        with tempfile.TemporaryDirectory(prefix='wx-capture-flow-fixture-') as tmp:
            base=Path(tmp)
            app, root, state=base/'fake.app',base/'db',base/'private'
            app.mkdir()
            root.mkdir()
            args=argparse.Namespace(app=str(app),db_root=str(root),state_dir=str(state),timeout=10)
            with mock.patch.object(module.os,'uname') as uname, \
                 mock.patch.object(module,'processes_under',return_value=[]), \
                 mock.patch.object(module,'signature_fingerprint',return_value='synthetic'), \
                 mock.patch.object(module,'find_pages',return_value={'fake.db':bytes(4096)}), \
                 mock.patch.object(module.subprocess,'run') as run, \
                 mock.patch.object(module,'cleanup_capture',return_value=True), \
                 mock.patch.object(module,'emit'):
                uname.return_value.machine='arm64'
                run.return_value.returncode=3
                self.assertEqual(module.capture(args),3)

    def test_waits_for_helpers_to_exit_without_signalling(self):
        with mock.patch.object(module,'processes_under',side_effect=[[123],[123],[]]), \
             mock.patch.object(module.time,'sleep'):
            self.assertEqual(module.wait_for_temporary_processes('/synthetic/app',timeout=5),[])

    def test_keeps_helper_running_after_timeout(self):
        with mock.patch.object(module,'processes_under',return_value=[123]), \
             mock.patch.object(module.time,'sleep'), \
             mock.patch.object(module.time,'monotonic',side_effect=[0,0,11]):
            self.assertEqual(module.wait_for_temporary_processes('/synthetic/app',timeout=10),[123])

    def test_cleanup_failure_still_checks_original(self):
        with tempfile.TemporaryDirectory(prefix='wx-cleanup-fixture-') as tmp:
            state = Path(tmp)
            copy = state/'temporary-WeChat.app'
            copy.mkdir()
            with mock.patch.object(module,'wait_for_temporary_processes',return_value=[123]), \
                 mock.patch.object(module,'signature_fingerprint',return_value='same'), \
                 mock.patch.object(module.subprocess,'run') as run, \
                 mock.patch.object(module,'emit') as emit:
                run.return_value.returncode=0
                result = module.cleanup_capture(state,copy,'/synthetic/original','/synthetic/db','same')
            self.assertFalse(result)
            self.assertTrue(copy.exists())
            self.assertEqual(json.loads((state/'state.json').read_text())['stage'],'manual_recovery_required')
            self.assertTrue(any(x.args[0]=='cleanup' and x.kwargs['original_signature_valid'] for x in emit.call_args_list))

    def test_original_signature_change_prevents_success_even_after_cleanup(self):
        with tempfile.TemporaryDirectory(prefix='wx-cleanup-fixture-') as tmp:
            state = Path(tmp)
            copy = state/'temporary-WeChat.app'
            copy.mkdir()
            with mock.patch.object(module,'wait_for_temporary_processes',return_value=[]), \
                 mock.patch.object(module,'signature_fingerprint',return_value='changed'), \
                 mock.patch.object(module.subprocess,'run') as run, \
                 mock.patch.object(module,'emit'):
                run.return_value.returncode=0
                result = module.cleanup_capture(state,copy,'/synthetic/original','/synthetic/db','baseline')
            self.assertFalse(result)
            self.assertFalse(copy.exists())
            self.assertTrue((state/'temporary-WeChat.disabled').is_dir())
            self.assertEqual(json.loads((state/'state.json').read_text())['stage'],'copy_disabled')


if __name__ == '__main__':
    unittest.main()
