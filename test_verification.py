"""Artifact verifier checks synthetic records, paths and media only."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from verification import VerificationError, verify_export


class VerificationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='wx-verify-fixture-')
        self.root = Path(self.temp.name)/'export'
        self.chat = self.root/'wxid_fixture'
        (self.chat/'assets').mkdir(parents=True)
        self.payload = b'artificial media'
        self.sha = hashlib.sha256(self.payload).hexdigest()
        self.asset = self.chat/'assets'/(self.sha+'.bin')
        self.asset.write_bytes(self.payload)
        self.row = {'id':'synthetic:1','type':'voice','parse_status':'unsupported_message_type',
                    'media_status':'available','raw_fields':{},
                    'attachments':[{'path':'assets/'+self.asset.name,'sha256':self.sha}]}
        self._write_row()
        report = {'status':'partial','coverage_scope':'fixture', 'conversations':[
            {'directory':'wxid_fixture','source_rows':1,'exported_rows':1}]}
        (self.root/'report.json').write_text(json.dumps(report),encoding='utf8')

    def tearDown(self):
        self.temp.cleanup()

    def _write_row(self):
        (self.chat/'history.jsonl').write_text(json.dumps(self.row)+'\n',encoding='utf8')

    def test_partial_but_integrity_passed(self):
        result = verify_export(self.root,check_video=False)
        self.assertEqual(result['status'],'partial')
        self.assertEqual(result['integrity'],'passed')
        self.assertEqual(result['counts']['unique_asset_files'],1)

    def test_tamper_and_unsafe_reference(self):
        self.asset.write_bytes(b'tampered')
        self.assertEqual(verify_export(self.root,check_video=False)['status'],'failed')
        self.row['attachments'][0]['path'] = 'assets/../../outside'
        self._write_row()
        with self.assertRaises(VerificationError):
            verify_export(self.root,check_video=False)

    def test_unsafe_int_and_incomplete_marker(self):
        self.row['raw_fields']['server_id'] = 2**60
        self._write_row()
        self.assertEqual(verify_export(self.root,check_video=False)['counts']['unsafe_json_int64'],1)
        (self.root/'INCOMPLETE').write_text('in progress')
        with self.assertRaises(VerificationError):
            verify_export(self.root,check_video=False)


if __name__ == '__main__':
    unittest.main()
