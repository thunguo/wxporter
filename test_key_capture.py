"""Only synthetic test fixtures; does not access or start WeChat."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile

MODULE = Path(__file__).resolve().parent / 'key_capture.py'
spec = importlib.util.spec_from_file_location('key_capture', MODULE)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def main():
    with tempfile.TemporaryDirectory(prefix='wx-key-worker-fixture-') as tmp:
        root = Path(tmp)
        dbroot = root / 'db'
        dbroot.mkdir()
        db = dbroot / 'fixture.db'
        password = secrets.token_hex(16).encode('ascii')
        sql = "PRAGMA key='%s'; CREATE TABLE t(x); INSERT INTO t VALUES(1);" % password.decode()
        subprocess.run(['sqlcipher', '-batch', str(db)], input=sql, text=True, capture_output=True, check=True)
        page = db.read_bytes()[:4096]
        raw = hashlib.pbkdf2_hmac('sha512', password, page[:16], 256000, 32)
        assert module.verify_page(raw, page)
        assert not module.verify_page(bytes(32), page)
        results = []
        for mode in (2, 256000):
            state = root / ('state-%s' % mode)
            state.mkdir(mode=0o700)
            salt = bytes(b ^ 0x3a for b in page[:16]) if mode == 2 else page[:16]
            secret = raw if mode == 2 else password
            carray = lambda b: ','.join(str(x) for x in b)
            src = state / 'fixture.c'
            exe = state / 'fixture'
            src.write_text('''#include <CommonCrypto/CommonKeyDerivation.h>\n#include <stdint.h>\nint main(void) {\nuint8_t secret[32]={SECRET}; uint8_t salt[16]={SALT}; uint8_t out[32]={0};\nreturn CCKeyDerivationPBKDF(kCCPBKDF2,(const char*)secret,32,salt,16,kCCPRFHmacAlgSHA512,ROUNDS,out,32);}\n'''.replace('SECRET',carray(secret)).replace('SALT',carray(salt)).replace('ROUNDS',str(mode)))
            subprocess.run(['xcrun','clang','-g',str(src),'-o',str(exe)],check=True,capture_output=True)
            keyfile = state / 'keys.json'
            call = ['/usr/bin/python3',str(MODULE),'_worker','--executable',str(exe),'--db-root',str(dbroot),
                    '--state-dir',str(state),'--output',str(keyfile),'--timeout','15']
            p = subprocess.run(call,text=True,capture_output=True,timeout=25)
            if p.returncode != 0:
                raise RuntimeError('synthetic worker failed: %s %s' % (p.returncode, p.stdout))
            values = json.loads(keyfile.read_text())['keys']
            assert values['fixture.db']['enc_key'] == raw.hex()
            assert keyfile.stat().st_mode & 0o777 == 0o600
            verified = module.check_sqlcipher(dbroot, values)
            assert verified['verified'] == 1 and verified['failed'] == 0
            results.append(mode)
        print(json.dumps({'synthetic_modes_verified':results,'wrong_key_rejected':True,
                          'sqlcipher_second_check':True,'key_file_mode_0600':True}))


if __name__ == '__main__':
    main()
