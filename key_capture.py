#!/usr/bin/env python3
"""Research prototype for user-owned WeChat databases, macOS arm64 only.

The LLDB capture and page-HMAC procedure follows the MIT-licensed research at
https://gist.github.com/acmerfight/0a01249ef72970d07a2603dbb629e80f .
See THIRD_PARTY_NOTICES.txt for the copyright and license notice.

The capture command launches a re-signed *temporary copy* of the app; it never
modifies the original app, changes SIP or attaches to an existing process. The
copy may access and modify the user's real WeChat container. See README before
running. Do not execute the worker on an untrusted executable.
"""
import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time


def emit(kind, **values):
    print(json.dumps({'event': kind, **values}, ensure_ascii=False), flush=True)


def private_write(path, data):
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    fd, name = tempfile.mkstemp(prefix='.tmp-', dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False)
            f.write('\n')
            f.flush()
            os.fsync(f.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def private_state_forbidden(path):
    """Avoid leaking key state into this task's deliverables or source tree."""
    project = Path(__file__).resolve().parent
    blocked = project.parent if project.parent.name == 'outputs' else project
    return path == blocked or blocked in path.parents


def verify_page(key, page):
    if len(key) != 32 or len(page) != 4096:
        return False
    mac_salt = bytes(x ^ 0x3a for x in page[:16])
    mac_key = hashlib.pbkdf2_hmac('sha512', key, mac_salt, 2, 32)
    digest = hmac.new(mac_key, page[16:4032] + b'\x01\x00\x00\x00', hashlib.sha512).digest()
    return hmac.compare_digest(digest, page[4032:4096])


def scan_pages(root):
    """Return encrypted-page candidates and reasons other databases were skipped."""
    root = Path(root).resolve(strict=True)
    if not root.is_dir():
        raise ValueError('database_root_not_directory')
    pages = {}
    skipped = {'empty': 0, 'short': 0, 'plaintext_sqlite': 0}
    skipped_roles = {}
    def fail_walk(error):
        raise error
    for parent, dirs, files in os.walk(root, followlinks=False, onerror=fail_walk):
        for name in dirs:
            if (Path(parent) / name).is_symlink():
                raise ValueError('symlinked_database_directory')
        for name in sorted(files):
            path = Path(parent) / name
            if path.suffix not in ('.db', '.kvdb'):
                continue
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode):
                raise ValueError('database_not_regular_file')
            resolved = path.resolve(strict=True)
            if root not in resolved.parents:
                raise ValueError('database_path_escapes_selected_root')
            fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
            try:
                stream = os.fdopen(fd, 'rb')
            except BaseException:
                os.close(fd)
                raise
            with stream:
                page = stream.read(4096)
            relative = str(path.relative_to(root))
            reason = ('empty' if not page else
                      'plaintext_sqlite' if page.startswith(b'SQLite format 3\0') else
                      'short' if len(page) < 4096 else None)
            if reason:
                skipped[reason] += 1
                role = database_role(relative)
                bucket = skipped_roles.setdefault(role, {'empty': 0, 'short': 0, 'plaintext_sqlite': 0})
                bucket[reason] += 1
            else:
                pages[relative] = page
    return pages, skipped, skipped_roles


def find_pages(root):
    """Compatibility wrapper for capture; verify_existing also reports skips."""
    return scan_pages(root)[0]


def processes_under(app):
    result = subprocess.run(['/bin/ps', '-axo', 'pid=,comm='], text=True, capture_output=True, check=True)
    prefix = str(Path(app).resolve()) + '/'
    found = []
    for line in result.stdout.splitlines():
        bits = line.strip().split(maxsplit=1)
        if len(bits) == 2 and bits[1].startswith(prefix):
            found.append(int(bits[0]))
    return found


def wait_for_temporary_processes(app, timeout=10):
    """Wait for helpers to exit on their own; never kill a process by name."""
    deadline = time.monotonic() + timeout
    while True:
        remaining = processes_under(app)
        if not remaining or time.monotonic() >= deadline:
            return remaining
        time.sleep(0.25)


def signature_fingerprint(app):
    """Non-secret fingerprint used to detect a change to the original signature."""
    result = subprocess.run(['/usr/bin/codesign', '-dvv', str(app)],
                            capture_output=True, check=True)
    return hashlib.sha256(result.stdout + result.stderr).hexdigest()


def check_sqlcipher(root, mapping):
    binary = shutil.which('sqlcipher')
    if not binary:
        return {'verified': 0, 'failed': len(mapping), 'available': False}
    ok, failed = 0, 0
    for rel, info in mapping.items():
        p = (Path(root) / rel).resolve(strict=True)
        if Path(root).resolve() not in p.parents:
            raise ValueError('database_path_escapes_selected_root')
        key = info['enc_key']
        if len(key) != 64 or any(c not in '0123456789abcdef' for c in key):
            raise ValueError('invalid_key_material')
        sql = 'PRAGMA key = "x\'%s\'";\nPRAGMA cipher_compatibility=4;\nSELECT count(*) FROM sqlite_master;\n' % key
        try:
            run = subprocess.run([binary, '-batch', '-bail', '-noinit', '-readonly', str(p)], input=sql, text=True,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
            info['sql_verified'] = run.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            info['sql_verified'] = False
        if info['sql_verified']:
            ok += 1
        else:
            failed += 1
    return {'verified': ok, 'failed': failed, 'available': True}


def database_role(relative):
    """Classify observed WeChat 4.x databases, without claiming full coverage."""
    path = Path(relative)
    rel = path.as_posix()
    name = path.name
    if rel == 'contact/contact.db':
        return 'contacts'
    if rel == 'session/session.db':
        return 'sessions'
    if path.parent.as_posix() == 'message' and re.fullmatch(r'message_\d+\.db', name):
        return 'message_shards'
    if path.parent.as_posix() == 'message' and re.fullmatch(r'biz_message_\d+\.db', name):
        return 'business_shards'
    if rel == 'message/message_resource.db':
        return 'media_resources'
    if path.parent.as_posix() == 'message' and re.fullmatch(r'media_\d+\.db', name):
        return 'voice_shards'
    return 'other'


def verify_existing(db_root, key_file):
    """Verify existing private keys against the current selected snapshot.

    Counts and role labels are returned; key material and database names are
    deliberately omitted. 'complete' only covers recognized candidates.
    """
    root = Path(db_root).resolve(strict=True)
    key_path = Path(key_file).expanduser()
    if key_path.is_symlink():
        raise ValueError('key_file_is_symlink')
    st = key_path.stat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise ValueError('key_file_requires_private_owner_and_permissions')
    resolved = key_path.resolve(strict=True)
    if private_state_forbidden(resolved):
        raise ValueError('private_key_file_must_not_be_inside_outputs')
    content = json.loads(resolved.read_text(encoding='utf8'))
    mapping = content.get('keys') if isinstance(content, dict) else None
    if not isinstance(mapping, dict):
        raise ValueError('invalid_key_manifest')
    pages, skipped, skipped_roles = scan_pages(root)
    counts = {}
    valid = {}
    for rel, page in pages.items():
        role = database_role(rel)
        bucket = counts.setdefault(role, {'total': 0, 'verified': 0, 'missing': 0, 'invalid': 0, 'unverified': 0})
        bucket['total'] += 1
        entry = mapping.get(rel)
        if entry is None:
            bucket['missing'] += 1
            continue
        try:
            key_hex = entry['enc_key']
            if not isinstance(key_hex, str) or not re.fullmatch(r'[0-9a-fA-F]{64}', key_hex):
                raise ValueError('invalid_key')
            key = bytes.fromhex(key_hex)
        except (KeyError, ValueError, TypeError):
            bucket['invalid'] += 1
            continue
        if not verify_page(key, page):
            bucket['invalid'] += 1
            continue
        # A normalized independent mapping: do not rewrite the user's key file.
        valid[rel] = {'enc_key': key_hex.lower()}
    sql = check_sqlcipher(root, valid)
    for rel, info in valid.items():
        bucket = counts[database_role(rel)]
        if not sql['available']:
            bucket['unverified'] += 1
        elif info.get('sql_verified'):
            bucket['verified'] += 1
        else:
            bucket['invalid'] += 1
    must_exist = ('contacts', 'sessions', 'message_shards')
    roles_absent = [role for role in must_exist if role not in counts]
    missing = sum(v['missing'] for v in counts.values())
    invalid = sum(v['invalid'] for v in counts.values())
    unverified = sum(v['unverified'] for v in counts.values())
    required_roles = {'contacts', 'sessions', 'message_shards', 'business_shards'}
    required_missing = sum(v['missing'] for k, v in counts.items() if k in required_roles)
    required_invalid = sum(v['invalid'] for k, v in counts.items() if k in required_roles)
    required_skipped = sum(sum(v.values()) for k, v in skipped_roles.items() if k in required_roles)
    essential_ready = not roles_absent and not required_missing and not required_invalid and not required_skipped and sql['available']
    media_roles = ('media_resources', 'voice_shards')
    media_absent = [role for role in media_roles if role not in counts]
    media_ready = (sql['available'] and not media_absent and
                   all(counts[role]['verified'] == counts[role]['total'] for role in media_roles) and
                   not any(sum(skipped_roles.get(role, {}).values()) for role in media_roles))
    verified = sum(v['verified'] for v in counts.values())
    overall = ('complete' if pages and verified == len(pages) and not roles_absent and not sum(skipped.values()) else
               'partial' if verified else 'failed')
    return {'status': overall, 'required_ready': essential_ready, 'media_ready': media_ready,
            'absent_media_roles': media_absent, 'candidate_databases': len(pages),
            'verified_databases': verified, 'missing_databases': missing, 'invalid_databases': invalid,
            'unverified_databases': unverified,
            'skipped_databases': skipped, 'skipped_roles': skipped_roles,
            'absent_essential_roles': roles_absent, 'roles': counts, 'sqlcipher_available': sql['available'],
            'extra_key_entries': len(set(mapping) - set(pages)),
            'coverage_note': 'nonempty encrypted .db and .kvdb candidates only; skipped and other formats are not assessed'}


def worker(args):
    # Use the system Python that is ABI-compatible with the installed LLDB.
    lldb_path = subprocess.check_output(['/usr/bin/lldb', '-P'], text=True).strip()
    sys.path.insert(0, lldb_path)
    import lldb
    pages = find_pages(args.db_root)
    if not pages:
        emit('worker_error', reason='no_candidate_database_pages')
        return 2
    salts = {page[:16] for page in pages.values()}
    mac_salts = {bytes(x ^ 0x3a for x in salt): salt for salt in salts}
    found = {}
    debugger = lldb.SBDebugger.Create()
    debugger.SetAsync(True)
    debugger.SkipLLDBInitFiles(True)
    target = debugger.CreateTarget(str(Path(args.executable).resolve(strict=True)))
    if not target.IsValid() or not target.GetTriple().startswith('arm64'):
        raise RuntimeError('unsupported_debug_target')
    bp = target.BreakpointCreateByName('CCKeyDerivationPBKDF')
    if not bp.IsValid():
        raise RuntimeError('breakpoint_unavailable')
    launch = lldb.SBLaunchInfo([])
    launch.AddSuppressFileAction(0, True, False)
    launch.AddSuppressFileAction(1, False, True)
    launch.AddSuppressFileAction(2, False, True)
    launch.SetWorkingDirectory(str(Path(args.executable).resolve().parent))
    error, process = lldb.SBError(), None
    breakpoint_hits = 0
    try:
        process = target.Launch(launch, error)
        if error.Fail() or not process.IsValid():
            emit('launch_failed')
            return 2
        # State is private and contains no key. Recovery checks the path and PID.
        private_write(Path(args.state_dir) / 'worker.json', {'pid': process.GetProcessID(),
                      'executable': str(Path(args.executable).resolve())})
        emit('launched', candidate_databases=len(pages))
        deadline = time.monotonic() + args.timeout
        listener = debugger.GetListener()
        while time.monotonic() < deadline:
            event = lldb.SBEvent()
            if not listener.WaitForEvent(1, event):
                continue
            if not lldb.SBProcess.EventIsProcessEvent(event):
                continue
            state = lldb.SBProcess.GetStateFromEvent(event)
            if state in (lldb.eStateExited, lldb.eStateCrashed, lldb.eStateDetached):
                emit('process_ended', state={lldb.eStateExited: 'exited', lldb.eStateCrashed: 'crashed',
                                             lldb.eStateDetached: 'detached'}[state],
                     exit_status=process.GetExitStatus(), breakpoint_hits=breakpoint_hits)
                break
            if state != lldb.eStateStopped:
                continue
            for thread in process:
                if thread.GetStopReason() != lldb.eStopReasonBreakpoint:
                    continue
                if thread.GetStopReasonDataCount() < 2 or thread.GetStopReasonDataAtIndex(0) != bp.GetID():
                    continue
                breakpoint_hits += 1
                frame = thread.GetFrameAtIndex(0)
                vals = [frame.FindRegister('x%d' % i).GetValueAsUnsigned() for i in range(1, 7)]
                pp, plen, sp, slen, prf, rounds = vals
                if slen != 16 or not 0 < plen <= 256 or prf != 5 or rounds not in (2, 256000):
                    continue
                err = lldb.SBError()
                salt_arg = bytes(process.ReadMemory(sp, 16, err))
                if not err.Success() or len(salt_arg) != 16:
                    continue
                salt = salt_arg if rounds == 256000 else mac_salts.get(salt_arg)
                if salt not in salts:
                    continue
                err = lldb.SBError()
                secret = bytes(process.ReadMemory(pp, plen, err))
                if not err.Success() or len(secret) != plen:
                    continue
                candidate = hashlib.pbkdf2_hmac('sha512', secret, salt, 256000, 32) if rounds == 256000 else secret
                changed = False
                for rel, page in pages.items():
                    if rel not in found and page[:16] == salt and verify_page(candidate, page):
                        found[rel] = {'enc_key': candidate.hex()}
                        changed = True
                if changed:
                    private_write(args.output, {'format': 1, 'keys': found})
                    emit('progress', verified_pages=len(found), candidate_databases=len(pages))
            if len(found) == len(pages):
                break
            continued = process.Continue()
            if continued.Fail():
                raise RuntimeError('debug_continue_failed')
        emit('capture_finished', verified_pages=len(found), candidate_databases=len(pages))
        return 0 if len(found) == len(pages) else 3 if found else 2
    finally:
        if process is not None and process.IsValid() and process.GetState() not in (
                lldb.eStateExited, lldb.eStateDetached, lldb.eStateInvalid):
            process.Kill()
        lldb.SBDebugger.Destroy(debugger)


def cleanup_capture(state, app_copy, app, root, original_fingerprint):
    """Disable only the temporary bundle and separately verify the original."""
    stage = 'manual_recovery_required'
    try:
        remaining = wait_for_temporary_processes(app_copy) if app_copy.exists() else []
        if remaining:
            emit('manual_recovery_required', reason='temporary_copy_process_still_running', count=len(remaining))
        elif app_copy.exists():
            disabled = state / 'temporary-WeChat.disabled'
            if disabled.exists() or disabled.is_symlink():
                emit('manual_recovery_required', reason='disabled_copy_already_exists')
            else:
                app_copy.rename(disabled)
                stage = 'copy_disabled'
        else:
            stage = 'copy_disabled'
    except (OSError, subprocess.SubprocessError):
        emit('manual_recovery_required', reason='temporary_copy_cleanup_failed')
    try:
        private_write(state / 'state.json', {'stage': stage, 'original': str(app),
                      'copy': str(app_copy), 'db_root': str(root),
                      'original_signature_fingerprint': original_fingerprint})
    except OSError:
        stage = 'manual_recovery_required'
        emit('manual_recovery_required', reason='state_write_failed')
    try:
        original_ok = subprocess.run(['/usr/bin/codesign', '--verify', '--deep', '--strict', str(app)],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
        unchanged = signature_fingerprint(app) == original_fingerprint
    except (OSError, subprocess.SubprocessError):
        original_ok, unchanged = False, False
    emit('cleanup', stage=stage, original_signature_valid=original_ok,
         original_signature_unchanged=unchanged, original_relaunch='not_started_open_original_manually')
    return stage == 'copy_disabled' and original_ok and unchanged


def capture(args):
    if os.uname().machine != 'arm64':
        raise RuntimeError('only_native_arm64_supported')
    app = Path(args.app).resolve(strict=True)
    root = Path(args.db_root).resolve(strict=True)
    state = Path(args.state_dir).expanduser().resolve()
    if private_state_forbidden(state):
        raise RuntimeError('private_state_must_not_be_inside_outputs')
    if state.exists():
        raise RuntimeError('state_directory_exists_choose_new_directory')
    if processes_under(app):
        raise RuntimeError('quit_original_wechat_and_helpers_normally_first')
    subprocess.run(['/usr/bin/codesign', '--verify', '--deep', '--strict', str(app)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    original_fingerprint = signature_fingerprint(app)
    pages = find_pages(root)
    if not pages:
        raise RuntimeError('no_candidate_database_pages')
    os.umask(0o077)
    state.mkdir(parents=True, mode=0o700)
    app_copy = state / 'temporary-WeChat.app'
    private_write(state / 'state.json', {'stage': 'prepared', 'original': str(app),
                  'copy': str(app_copy), 'db_root': str(root),
                  'original_signature_fingerprint': original_fingerprint})
    exit_code = 3
    clean = False
    try:
        subprocess.run(['/usr/bin/ditto', str(app), str(app_copy)], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        private_write(state / 'state.json', {'stage': 'copied', 'original': str(app),
                      'copy': str(app_copy), 'db_root': str(root),
                      'original_signature_fingerprint': original_fingerprint})
        subprocess.run(['/usr/bin/codesign', '--force', '--deep', '--sign', '-', str(app_copy)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(['/usr/bin/codesign', '--verify', '--deep', '--strict', str(app_copy)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if processes_under(app):
            raise RuntimeError('original_wechat_restarted_before_capture')
        private_write(state / 'state.json', {'stage': 'capturing', 'original': str(app),
                      'copy': str(app_copy), 'db_root': str(root),
                      'original_signature_fingerprint': original_fingerprint})
        emit('ready', instruction='Use the temporary WeChat window and approve login if required.',
             candidate_databases=len(pages))
        command = ['/usr/bin/python3', str(Path(__file__).resolve()), '_worker',
                   '--executable', str(app_copy / 'Contents/MacOS/WeChat'),
                   '--db-root', str(root), '--output', str(state / 'keys.json'),
                   '--state-dir', str(state), '--timeout', str(args.timeout)]
        result = subprocess.run(command)
        keyfile = state / 'keys.json'
        if keyfile.exists():
            manifest = json.loads(keyfile.read_text(encoding='utf-8'))
            verified = check_sqlcipher(root, manifest['keys'])
            private_write(keyfile, manifest)
            emit('sqlcipher_check', **verified)
        else:
            verified = {'verified': 0, 'failed': 0, 'available': bool(shutil.which('sqlcipher'))}
        exit_code = 0 if result.returncode == 0 and verified['verified'] == len(pages) and not verified['failed'] else 3
    finally:
        clean = cleanup_capture(state, app_copy, app, root, original_fingerprint)
    return exit_code if clean else 2


def recover(args):
    state = Path(args.state_dir).resolve(strict=True)
    data = json.loads((state / 'state.json').read_text(encoding='utf-8'))
    copy = Path(data['copy'])
    if copy.parent != state or copy.name != 'temporary-WeChat.app':
        raise RuntimeError('invalid_recovery_state')
    if copy.exists() and wait_for_temporary_processes(copy):
        emit('manual_recovery_required', reason='temporary_copy_still_running')
        return 3
    if copy.exists():
        if (state / 'temporary-WeChat.disabled').exists():
            emit('manual_recovery_required', reason='disabled_copy_already_exists')
            return 3
        copy.rename(state / 'temporary-WeChat.disabled')
    data['stage'] = 'copy_disabled'
    private_write(state / 'state.json', data)
    ok = subprocess.run(['/usr/bin/codesign', '--verify', '--deep', '--strict', data['original']],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
    baseline = data.get('original_signature_fingerprint')
    try:
        unchanged = signature_fingerprint(data['original']) == baseline if baseline else None
    except (OSError, subprocess.SubprocessError):
        unchanged = False
    emit('recovered', original_signature_valid=ok, original_signature_unchanged=unchanged,
         original_relaunch='not_started_open_original_manually')
    return 0 if ok and unchanged is not False else 3


def verify_command(args):
    result = verify_existing(args.db_root, args.key_file)
    emit('key_verification', **result)
    return 0 if result['status'] == 'complete' else 3 if result['status'] == 'partial' else 2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest='command', required=True)
    p = subs.add_parser('capture')
    p.add_argument('--app', default='/Applications/WeChat.app')
    p.add_argument('--db-root', required=True)
    p.add_argument('--state-dir', required=True)
    p.add_argument('--timeout', type=int, default=180, choices=range(10, 301), metavar='10..300')
    p = subs.add_parser('recover')
    p.add_argument('--state-dir', required=True)
    p = subs.add_parser('verify', help='verify existing private keys without launching WeChat')
    p.add_argument('--db-root', required=True)
    p.add_argument('--key-file', required=True)
    p = subs.add_parser('_worker')
    p.add_argument('--executable', required=True)
    p.add_argument('--db-root', required=True)
    p.add_argument('--state-dir', required=True)
    p.add_argument('--output', required=True)
    p.add_argument('--timeout', type=int, default=180)
    args = parser.parse_args()
    try:
        return (worker(args) if args.command == '_worker' else
                capture(args) if args.command == 'capture' else
                verify_command(args) if args.command == 'verify' else recover(args))
    except KeyboardInterrupt:
        emit('interrupted')
        return 130
    except Exception as exc:
        # Do not dump tracebacks, command lines, paths, secrets or database bytes.
        emit('error', reason=type(exc).__name__, detail=str(exc) if type(exc) is RuntimeError else 'see_local_configuration')
        return 2


if __name__ == '__main__':
    sys.exit(main())
