#!/usr/bin/env python3
"""Local macOS WeChat export CLI. Media and schema support are experimental."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import stat
import subprocess
import sys
import time

import conversations
from sqlcipher_reader import Database, DatabaseError


class UserError(RuntimeError):
    pass


def _within(path, root):
    try:
        Path(path).resolve().relative_to(Path(root).resolve())
        return True
    except ValueError:
        return False


def require_private_path(path):
    """Keep snapshots, keys and state outside the source/deliverables tree."""
    path = Path(path).expanduser().absolute()
    project = Path(__file__).resolve().parent
    blocked = project.parent if project.parent.name == 'outputs' else project
    if _within(path, blocked):
        raise UserError('private state, snapshots, and keys must not be stored in the source/deliverables tree')
    return path


def validate_snapshot_root(path):
    root = require_private_path(path).resolve(strict=True)
    if not root.is_dir():
        raise UserError('snapshot must be a directory')
    live = Path.home()/'Library/Containers/com.tencent.xinWeChat'
    if _within(root, live):
        raise UserError('live WeChat data is not an offline snapshot')
    if (root/'INCOMPLETE').exists() or (root.parent/'INCOMPLETE').exists():
        raise UserError('snapshot has an INCOMPLETE marker')
    return root


def build_opener(root, key_file):
    root = validate_snapshot_root(root)
    original = Path(key_file).expanduser()
    if original.is_symlink():
        raise UserError('key file must not be a symlink')
    path = require_private_path(original).resolve(strict=True)
    metadata = path.stat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.getuid() or stat.S_IMODE(metadata.st_mode) & 0o077:
        raise UserError('key file must be a private regular file (0600)')
    data = json.loads(path.read_text(encoding='utf-8'))
    mapping = data.get('keys')
    if not isinstance(mapping, dict):
        raise UserError('invalid key file')

    def open_db(path):
        try:
            relative = Path(path).resolve(strict=True).relative_to(root).as_posix()
        except ValueError:
            raise UserError('database path escapes snapshot')
        item = mapping.get(relative)
        if not isinstance(item, dict) or not isinstance(item.get('enc_key'), str):
            raise UserError('key missing for a required database')
        try:
            key = bytes.fromhex(item['enc_key'])
        except ValueError:
            raise UserError('key file contains invalid key material')
        return Database(path, key)
    return open_db


def parse_selection(text, size):
    if text.strip().lower() == 'all':
        return list(range(size))
    found = set()
    for token in text.split(','):
        token = token.strip()
        if not token:
            raise UserError('empty selection item')
        if '-' in token:
            pieces = token.split('-')
            if len(pieces) != 2 or not all(x.isdigit() for x in pieces):
                raise UserError('invalid range')
            start, end = map(int, pieces)
            if start < 1 or end < start or end > size:
                raise UserError('selection outside displayed range')
            found.update(range(start - 1, end))
        elif token.isdigit() and 1 <= int(token) <= size:
            found.add(int(token) - 1)
        else:
            raise UserError('selection outside displayed range')
    if not found:
        raise UserError('empty selection')
    return sorted(found)


def _safe_display(value):
    return re.sub(r'[\x00-\x1f\x7f-\x9f]', ' ', str(value))[:1200]


def print_list(result):
    for index, row in enumerate(result['conversations'], 1):
        label = _safe_display(row['display_name'] or '(name unavailable)')
        uid = _safe_display(row['id'])
        print(f"{index:4d}  {row['kind']:<12} {label}  [{uid}]  messages={row['source_rows']}")
    print('Conversations:', len(result['conversations']), 'message tables:', result['message_tables'],
          'source rows:', result['source_rows'], 'warnings:', len(result['warnings']))
    print('Coverage: recognized message and business shards only; other schemas may contain additional data.')


def _snapshot_files(root):
    root = Path(root).resolve(strict=True)
    files = []
    errors = []
    for parent, dirs, names in os.walk(root, followlinks=False, onerror=lambda e: errors.append(e.errno)):
        for name in dirs:
            if (Path(parent) / name).is_symlink():
                raise UserError('snapshot contains symlinked directory')
        for name in names:
            path = Path(parent) / name
            if not (name.endswith(('.db', '.kvdb', '-wal'))):
                continue
            if path.is_symlink() or not path.is_file():
                raise UserError('snapshot has unsafe database file')
            files.append(path)
    if errors:
        raise UserError('cannot enumerate snapshot database files')
    if not files:
        raise UserError('snapshot has no databases')
    return sorted(files, key=lambda p: p.relative_to(root).as_posix())


def snapshot_fingerprint(root):
    """Hash immutable DB/WAL bytes and fail on detectable changes while hashing."""
    root = Path(root).resolve(strict=True)
    files = _snapshot_files(root)
    signatures = {}
    digest = hashlib.sha256()
    total = 0
    for path in files:
        rel = path.relative_to(root).as_posix().encode('utf8')
        before = path.stat()
        if not stat.S_ISREG(before.st_mode):
            raise UserError('snapshot database is not a regular file')
        signatures[path] = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
        digest.update(len(rel).to_bytes(8, 'big'))
        digest.update(rel)
        digest.update(before.st_size.to_bytes(8, 'big'))
        with path.open('rb') as stream:
            opened = os.fstat(stream.fileno())
            if (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns) != signatures[path]:
                raise UserError('snapshot changed during fingerprinting')
            for chunk in iter(lambda: stream.read(1024 * 1024), b''):
                digest.update(chunk)
                total += len(chunk)
            after = os.fstat(stream.fileno())
            if (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns) != signatures[path]:
                raise UserError('snapshot changed during fingerprinting')
    if _snapshot_files(root) != files:
        raise UserError('snapshot file set changed during fingerprinting')
    for path, prior in signatures.items():
        now = path.stat()
        if (now.st_dev, now.st_ino, now.st_size, now.st_mtime_ns) != prior:
            raise UserError('snapshot changed during fingerprinting')
    return {'algorithm':'sha256-db-and-wal-v1','digest':digest.hexdigest(),
            'file_count':len(files),'bytes':total}


def _manifest_conversations(found):
    return [{k: row.get(k) for k in ('id', 'display_name', 'kind', 'source_rows')}
            for row in found['conversations']]


def save_manifest(path, root, found):
    path = Path(path).expanduser().absolute()
    if path.exists() or path.is_symlink():
        raise UserError('manifest destination already exists')
    payload = {'schema_version':1, 'snapshot':snapshot_fingerprint(root),
               'conversations':_manifest_conversations(found)}
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, 'w', encoding='utf8') as stream:
            json.dump(payload, stream, ensure_ascii=False, indent=2)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def selections_from_manifest(path, root, found, selection):
    path = Path(path).expanduser()
    if path.is_symlink() or not path.is_file():
        raise UserError('manifest is missing or is a symlink')
    if path.stat().st_size > 64 * 1024 * 1024:
        raise UserError('manifest exceeds size limit')
    data = json.loads(path.read_text(encoding='utf8'))
    if not isinstance(data, dict) or data.get('schema_version') != 1:
        raise UserError('unsupported manifest format')
    if data.get('snapshot') != snapshot_fingerprint(root):
        raise UserError('manifest belongs to another or changed snapshot')
    rows = data.get('conversations')
    if rows != _manifest_conversations(found):
        raise UserError('manifest list changed; regenerate it before using indexes')
    return [rows[i]['id'] for i in parse_selection(selection, len(rows))]


def _required(value, flag):
    if not value:
        raise UserError(flag + ' is required for this command')
    return value


def _read_keys(key_file):
    path = require_private_path(key_file)
    if path.is_symlink() or not path.is_file() or stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise UserError('key file must be a private regular file (0600)')
    data = json.loads(path.read_text(encoding='utf8'))
    if not isinstance(data.get('keys'), dict):
        raise UserError('invalid key file')
    return data['keys']


def _account_root(value):
    from snapshot import discover_accounts
    if value:
        root = Path(value).expanduser().resolve(strict=True)
        if not (root / 'db_storage').is_dir():
            raise UserError('account root must contain db_storage')
        return root
    accounts = discover_accounts()
    if len(accounts) != 1:
        raise UserError('multiple or no accounts found; provide --account-root')
    return Path(accounts[0]).resolve(strict=True)


def _media_factory(root, opener, account_root=None):
    from selected_media import SelectedMedia
    account = _account_root(account_root)
    documents = Path.home() / 'Library/Containers/com.tencent.xinWeChat/Data/Documents'
    snapshot = Path(root).resolve(strict=True)
    # A match is evidence for the selected live account, not a cryptographic identity proof.
    compared, matched = 0, 0
    for candidate in (snapshot / 'message').glob('message_[0-9]*.db'):
        original = account / 'db_storage/message' / candidate.name
        if not original.is_file():
            continue
        with candidate.open('rb') as left, original.open('rb') as right:
            a, b = left.read(16), right.read(16)
        compared += 1
        if len(a) == 16 and a == b:
            matched += 1
    if not compared or not matched:
        raise UserError('live account could not be matched to snapshot')
    if matched != compared:
        raise UserError('some live message databases do not match the snapshot')
    return lambda uid, assets: SelectedMedia(snapshot, account, documents/'app_data', opener, uid, assets)


def _do_export(root, key_file, output, selected, include_media=False, account_root=None, workers=4):
    root = Path(root).resolve(strict=True)
    out = Path(output).expanduser().absolute()
    if _within(out, root):
        raise UserError('output cannot be inside the source snapshot')
    documents = Path.home() / 'Library/Containers/com.tencent.xinWeChat'
    if _within(out, documents):
        raise UserError('output cannot be inside the live WeChat container')
    if account_root and _within(out, Path(account_root)):
        raise UserError('output cannot be inside the live account directory')
    opener = build_opener(root, key_file)
    factory = _media_factory(root, opener, account_root) if include_media else None
    result = conversations.export(root, out, selected, opener, factory,
                                  lambda done, total: print(f'Progress: {done}/{total}', flush=True),
                                  media_workers=workers)
    print('Export status:', result['status'], 'rows:', result['exported_rows'],
          'messages without a local asset:', result['messages_without_media_export'])
    print('Review report.json for unsupported, missing and heuristic media.')
    return result


def _verify(root, *, check_video=True):
    from verification import verify_export
    result = verify_export(Path(root), check_video=check_video)
    print(json.dumps(result, ensure_ascii=False))
    return result


def _result_code(result):
    if result.get('integrity') != 'passed':
        return 2
    if result.get('status') == 'complete':
        return 0
    return 3 if result.get('status') == 'partial' else 2


def _capture(root, state_dir, app, timeout):
    root = validate_snapshot_root(root)
    state = require_private_path(state_dir)
    script = Path(__file__).resolve().parent / 'key_capture.py'
    command = ['/usr/bin/python3', str(script), 'capture', '--db-root', str(root),
               '--state-dir', str(state), '--app', str(app), '--timeout', str(timeout)]
    print('A temporary WeChat copy will be started. Quit the original normally first; confirm phone login if prompted.', flush=True)
    print('The copy may update the account container. The original app is not automatically reopened.', flush=True)
    rc = subprocess.run(command).returncode
    if rc in (0, 3):
        _assert_capture_cleanup(state, app, root)
    return rc


def _assert_capture_cleanup(state_dir, app, root):
    """Independently verify the captured-copy state and unchanged original."""
    import key_capture
    state = require_private_path(state_dir).resolve(strict=True)
    state_file = state/'state.json'
    if state_file.is_symlink() or not state_file.is_file():
        raise UserError('capture cleanup state missing; use keys recover before continuing')
    info = state_file.stat()
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o077:
        raise UserError('capture state permissions are not private')
    data = json.loads(state_file.read_text(encoding='utf8'))
    copy = state/'temporary-WeChat.app'
    disabled = state/'temporary-WeChat.disabled'
    original = Path(app).resolve(strict=True)
    source = Path(root).resolve(strict=True)
    if (data.get('stage') != 'copy_disabled' or data.get('copy') != str(copy)
            or data.get('original') != str(original) or data.get('db_root') != str(source)):
        raise UserError('capture cleanup not confirmed; use keys recover before continuing')
    if copy.exists() or copy.is_symlink() or disabled.is_symlink():
        raise UserError('temporary application is not safely disabled')
    if key_capture.processes_under(copy) or (disabled.exists() and key_capture.processes_under(disabled)):
        raise UserError('temporary application processes are still running')
    fingerprint = data.get('original_signature_fingerprint')
    if not isinstance(fingerprint, str) or not re.fullmatch(r'[0-9a-f]{64}', fingerprint):
        raise UserError('original application signature baseline missing')
    check = subprocess.run(['/usr/bin/codesign', '--verify', '--deep', '--strict', str(original)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if check.returncode or key_capture.signature_fingerprint(original) != fingerprint:
        raise UserError('original application signature changed or failed verification')


def _doctor(app):
    import snapshot
    apps = snapshot.discover_accounts()
    output = {'platform':platform.system(), 'macos':platform.mac_ver()[0], 'machine':platform.machine(),
              'python':platform.python_version(), 'wechat_app_present':Path(app).is_dir(),
              'accounts_detected':len(apps), 'sqlcipher_cli':bool(shutil.which('sqlcipher')),
              'ffmpeg':bool(shutil.which('ffmpeg')), 'ffprobe':bool(shutil.which('ffprobe')),
              'lldb':Path('/usr/bin/lldb').exists()}
    print(json.dumps(output, ensure_ascii=False))
    if output['platform'] != 'Darwin' or output['machine'] != 'arm64' or not output['wechat_app_present']:
        return 3
    return 0


def _parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--snapshot', help='private db_storage snapshot directory')
    parser.add_argument('--key-file', help='private keys.json (0600)')
    subs = parser.add_subparsers(dest='command', required=True)
    p = subs.add_parser('doctor', help='check environment and account access')
    p.add_argument('--app', default='/Applications/WeChat.app')
    p = subs.add_parser('snapshot', help='make a private offline database snapshot')
    p.add_argument('--account-root')
    p.add_argument('--destination', required=True)
    p.add_argument('--app', default='/Applications/WeChat.app')
    p = subs.add_parser('keys', help='capture, verify or recover private keys')
    keys = p.add_subparsers(dest='key_command', required=True)
    p = keys.add_parser('capture')
    p.add_argument('--state-dir', required=True)
    p.add_argument('--app', default='/Applications/WeChat.app')
    p.add_argument('--timeout', type=int, default=180, choices=range(10,301), metavar='10..300')
    keys.add_parser('verify')
    p = keys.add_parser('recover')
    p.add_argument('--state-dir', required=True)
    p = subs.add_parser('list')
    p.add_argument('--manifest-out', help='save a snapshot-bound index manifest (private, no overwrite)')
    p = subs.add_parser('choose')
    _export_args(p)
    p = subs.add_parser('export')
    _export_args(p)
    select = p.add_mutually_exclusive_group(required=True)
    select.add_argument('--id', action='append', help='stable conversation ID, repeat as needed')
    select.add_argument('--select', help='numbers or ranges from --manifest, e.g. 1,3-5')
    select.add_argument('--all', action='store_true')
    p.add_argument('--manifest', help='snapshot-bound manifest required with --select')
    p = subs.add_parser('verify')
    p.add_argument('output')
    p.add_argument('--no-video', action='store_true', help='skip FFprobe video checks')
    p = subs.add_parser('run', help='snapshot, capture keys, choose, export, and verify')
    _export_args(p, media_default=True)
    p.add_argument('--state-dir', help='new private state directory outside outputs')
    p.add_argument('--app', default='/Applications/WeChat.app')
    p.add_argument('--timeout', type=int, default=180, choices=range(10,301), metavar='10..300')
    return parser


def _export_args(parser, media_default=False):
    parser.add_argument('--output', required=True, help='new destination; refuses to overwrite')
    media = parser.add_mutually_exclusive_group()
    media.add_argument('--include-media', dest='include_media', action='store_true', help='best-effort local media export')
    media.add_argument('--no-media', dest='include_media', action='store_false', help='export messages without media')
    parser.set_defaults(include_media=media_default)
    parser.add_argument('--account-root', help='live account root with msg/; required for multiple accounts')
    parser.add_argument('--workers', type=int, default=3, choices=range(1,9), metavar='1..8')


def main(argv=None):
    args = _parser().parse_args(argv)
    os.umask(0o077)
    try:
        if args.command == 'doctor':
            return _doctor(args.app)
        if args.command == 'snapshot':
            from snapshot import create_snapshot
            account = _account_root(args.account_root)
            dest = require_private_path(args.destination)
            if _within(dest, account):
                raise UserError('snapshot cannot be placed in the live account directory')
            result = create_snapshot(account/'db_storage', dest, app_path=Path(args.app))
            print(json.dumps(result, ensure_ascii=False))
            return 0
        if args.command == 'keys':
            import key_capture
            if args.key_command == 'recover':
                command = ['/usr/bin/python3', str(Path(__file__).resolve().parent/'key_capture.py'),
                           'recover', '--state-dir', str(require_private_path(args.state_dir))]
                return subprocess.run(command).returncode
            root = validate_snapshot_root(_required(args.snapshot, '--snapshot'))
            if args.key_command == 'capture':
                return _capture(root, args.state_dir, args.app, args.timeout)
            key_file = require_private_path(_required(args.key_file, '--key-file'))
            result = key_capture.verify_existing(root, key_file)
            print(json.dumps(result, ensure_ascii=False))
            return 0 if result['status'] == 'complete' else 3 if result['status'] == 'partial' else 2
        if args.command == 'verify':
            return _result_code(_verify(args.output, check_video=not args.no_video))
        if args.command == 'run':
            from snapshot import create_snapshot
            from snapshot import running_under
            import key_capture
            account = _account_root(args.account_root) if not args.snapshot or args.include_media else None
            state = None
            if not args.snapshot and running_under(args.app):
                raise UserError('quit WeChat and its app processes normally before snapshot')
            if not args.snapshot or not args.key_file:
                default_parent = Path.home()/'.local/share/wxporter/runs'
                state = require_private_path(args.state_dir or
                    default_parent/('run-'+time.strftime('%Y%m%d-%H%M%S')+'-'+secrets.token_hex(4)))
                if state.exists() or state.is_symlink() or (account and _within(state, account)):
                    raise UserError('run state must be a new private directory outside the live account')
                state.mkdir(mode=0o700, parents=True)
                print('Private state directory:', state, flush=True)
            if args.snapshot:
                root = validate_snapshot_root(args.snapshot)
            else:
                result = create_snapshot(account/'db_storage', state/'snapshot', app_path=Path(args.app))
                root = Path(result['db_root'])
                print('Private snapshot created:', root, flush=True)
            if args.key_file:
                key_file = require_private_path(args.key_file).resolve(strict=True)
                rc = 0
            else:
                rc = _capture(root, state/'key_capture', args.app, args.timeout)
                key_file = state/'key_capture/keys.json'
                if rc not in (0,3) or not key_file.is_file():
                    raise UserError('key capture failed; preserve private state for recovery')
                _assert_capture_cleanup(state/'key_capture', args.app, root)
            print('Private key file:', key_file, flush=True)
            key_status = key_capture.verify_existing(root, key_file)
            print('Key verification:', json.dumps(key_status, ensure_ascii=False), flush=True)
            if not key_status['required_ready']:
                raise UserError('required database keys are missing or invalid; cannot export reliably')
            if key_status['status'] != 'complete':
                print('Warning: key coverage is partial; required databases are ready.', flush=True)
                rc = 3
            if args.include_media and not key_status['media_ready']:
                print('Warning: some media databases are unavailable; media export may be incomplete.', flush=True)
                rc = 3
            opener = build_opener(root, key_file)
            found = conversations.discover(root, opener)
            print_list(found)
            if not found['conversations']:
                raise UserError('no supported conversations discovered')
            indexes = parse_selection(input('Select numbers (e.g. 1,3-5 or all): '), len(found['conversations']))
            ids = [found['conversations'][i]['id'] for i in indexes]
            result = _do_export(root, key_file, args.output, ids, args.include_media, account, args.workers)
            verify = _verify(args.output)
            verify_rc = _result_code(verify)
            return 2 if verify_rc == 2 else 3 if rc == 3 or result['status'] != 'complete' or verify_rc == 3 else 0

        root = validate_snapshot_root(_required(args.snapshot, '--snapshot'))
        key_file = _required(args.key_file, '--key-file')
        opener = build_opener(root, key_file)
        found = conversations.discover(root, opener)
        if args.command == 'list':
            print_list(found)
            if args.manifest_out:
                save_manifest(args.manifest_out, root, found)
                print('Snapshot-bound manifest saved (contains private conversation identifiers).')
            return 3 if found['warnings'] else 0
        if args.command == 'choose':
            print_list(found)
            if not found['conversations']:
                raise UserError('no supported conversations discovered')
            indices = parse_selection(input('Select numbers (e.g. 1,3-5 or all): '), len(found['conversations']))
            selected = [found['conversations'][i]['id'] for i in indices]
        elif args.id:
            selected = args.id
            if args.manifest:
                raise UserError('--manifest is only valid with --select')
        elif args.all:
            if args.manifest:
                raise UserError('--manifest is only valid with --select')
            selected = [x['id'] for x in found['conversations']]
        else:
            if not args.manifest:
                raise UserError('--select requires a snapshot-bound --manifest')
            selected = selections_from_manifest(args.manifest, root, found, args.select)
        result = _do_export(root, key_file, args.output, selected, args.include_media, args.account_root, args.workers)
        return 3 if result['status'] != 'complete' else 0
    except KeyboardInterrupt:
        print('Interrupted; any unfinished export retains an INCOMPLETE marker.', file=sys.stderr)
        return 130
    except (EOFError, UserError, conversations.ConversationError, DatabaseError, OSError, ValueError, RuntimeError) as exc:
        print('Cannot complete:', str(exc), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
