"""Read-only verification of JSONL rows and content-addressed media."""
from __future__ import annotations

import collections
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess


class VerificationError(RuntimeError):
    pass


_SHA256 = re.compile(r'^[0-9a-f]{64}$')
_MAX_LINE_BYTES = 32 * 1024 * 1024


def _reject_constant(_):
    raise ValueError('non-finite JSON value')


def _safe_directory(root, name):
    if not isinstance(name, str) or not name or '/' in name or '\\' in name or name in ('.','..'):
        raise VerificationError('invalid conversation directory')
    path = root/name
    if path.is_symlink() or not path.is_dir() or path.resolve().parent != root:
        raise VerificationError('conversation directory missing or unsafe')
    return path


def _asset(chat_dir, value):
    if not isinstance(value, str) or '\\' in value or '\x00' in value:
        raise VerificationError('invalid asset reference')
    p = PurePosixPath(value)
    if p.is_absolute() or len(p.parts) != 2 or p.parts[0] != 'assets' or p.parts[1] in ('.','..'):
        raise VerificationError('invalid asset reference')
    assets = chat_dir/'assets'
    path = assets/p.parts[1]
    if assets.is_symlink() or path.is_symlink() or not path.is_file() or path.resolve().parent != assets.resolve():
        raise VerificationError('asset missing or unsafe')
    return path


def _file_hash(path):
    digest = hashlib.sha256()
    with path.open('rb') as file:
        for chunk in iter(lambda: file.read(1024*1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def _valid_video(path):
    binary = shutil.which('ffprobe')
    if not binary:
        return None
    try:
        result = subprocess.run([binary,'-v','error','-threads','1','-protocol_whitelist','file,pipe',
                                 '-show_entries','stream=codec_type','-of','json',str(path)],
                                text=True,capture_output=True,timeout=30)
        if result.returncode:
            return False
        data = json.loads(result.stdout)
        return any(x.get('codec_type')=='video' for x in data.get('streams',[]))
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return False


def verify_export(root, *, check_video=True):
    """Verify exported artifacts without modifying them or printing chat data.

    Returns `status` = complete, partial, or failed. Structural integrity and
    limitations are separate: a structurally sound partial export remains
    partial. Only referenced files are hash checked.
    """
    root = Path(root).resolve(strict=True)
    if not root.is_dir():
        raise VerificationError('export root is not a directory')
    if (root/'INCOMPLETE').exists() or (root/'VERIFYING').exists():
        raise VerificationError('export is incomplete or undergoing verification')
    report_path = root/'report.json'
    if report_path.is_symlink() or not report_path.is_file():
        raise VerificationError('export report missing or unsafe')
    try:
        report = json.loads(report_path.read_text(encoding='utf8'))
    except (ValueError, OSError) as exc:
        raise VerificationError('export report unreadable') from exc
    summaries = report.get('conversations')
    if not isinstance(summaries, list) or not summaries:
        raise VerificationError('export report has no conversations')
    counts = collections.Counter()
    types, statuses, media = collections.Counter(), collections.Counter(), collections.Counter()
    refs, videos, seen_dirs, all_assets = {}, set(), set(), set()
    for summary in summaries:
        directory = summary.get('directory')
        if directory in seen_dirs:
            raise VerificationError('duplicate conversation directory')
        seen_dirs.add(directory)
        chat_dir = _safe_directory(root, directory)
        assets_dir = chat_dir/'assets'
        if assets_dir.is_symlink() or not assets_dir.is_dir():
            raise VerificationError('assets directory missing or unsafe')
        for entry in assets_dir.iterdir():
            if entry.is_symlink() or not entry.is_file():
                raise VerificationError('unsafe or unexpected asset entry')
            all_assets.add(entry)
        history = chat_dir/'history.jsonl'
        if history.is_symlink() or not history.is_file():
            raise VerificationError('history file missing or unsafe')
        count, ids = 0, set()
        with history.open('rb') as file:
            while True:
                line = file.readline(_MAX_LINE_BYTES+1)
                if not line:
                    break
                if len(line)>_MAX_LINE_BYTES or not line.endswith(b'\n'):
                    raise VerificationError('invalid or oversized JSONL line')
                try:
                    row = json.loads(line, parse_constant=_reject_constant)
                except (ValueError,UnicodeDecodeError) as exc:
                    raise VerificationError('invalid JSONL content') from exc
                if not isinstance(row,dict) or not isinstance(row.get('id'),str):
                    raise VerificationError('JSONL record identity missing')
                count += 1
                if row['id'] in ids:
                    counts['duplicate_source_ids'] += 1
                ids.add(row['id'])
                types[str(row.get('type','unknown'))] += 1
                statuses[str(row.get('parse_status','unknown'))] += 1
                if row.get('media_status') is not None:
                    media[str(row.get('type','unknown'))+':'+str(row['media_status'])] += 1
                raw = row.get('raw_fields')
                if isinstance(raw,dict):
                    counts['unsafe_json_int64'] += sum(isinstance(x,int) and not isinstance(x,bool) and abs(x)>2**53-1
                                                       for x in raw.values())
                attachments = row.get('attachments',[])
                if not isinstance(attachments,list):
                    raise VerificationError('invalid attachment list')
                for attachment in attachments:
                    if not isinstance(attachment,dict):
                        raise VerificationError('invalid attachment object')
                    relative = attachment.get('path')
                    if relative is None:
                        continue
                    path = _asset(chat_dir,relative)
                    expected = attachment.get('sha256')
                    if not isinstance(expected,str) or not _SHA256.fullmatch(expected):
                        raise VerificationError('attachment digest missing or malformed')
                    previous = refs.get(path)
                    if previous is not None and previous!=expected:
                        raise VerificationError('conflicting attachment digest')
                    refs[path] = expected
                    if attachment.get('kind') == 'video':
                        videos.add(path)
        if count != summary.get('source_rows') or count != summary.get('exported_rows'):
            counts['row_count_mismatches'] += 1
        counts['message_rows'] += count
    counts['conversation_count'] = len(summaries)
    counts['unique_asset_files'] = len(refs)
    counts['unreferenced_asset_files'] = len(all_assets-set(refs))
    for path, expected in refs.items():
        counts['asset_bytes'] += path.stat().st_size
        if _file_hash(path) != expected:
            counts['digest_mismatches'] += 1
    if check_video:
        for path in videos:
            outcome = _valid_video(path)
            if outcome is None:
                counts['videos_unchecked'] += 1
            else:
                counts['videos_checked'] += 1
                if not outcome:
                    counts['video_format_failures'] += 1
    structural_bad = any(counts[x] for x in ('duplicate_source_ids','row_count_mismatches',
                                              'digest_mismatches','video_format_failures'))
    partial = (report.get('status') != 'complete' or counts['unsafe_json_int64'] > 0
               or counts['videos_unchecked'] > 0 or counts['unreferenced_asset_files'] > 0
               or not report.get('coverage_scope'))
    return {'status':'failed' if structural_bad else 'partial' if partial else 'complete',
            'integrity':'failed' if structural_bad else 'passed', 'counts':dict(counts),
            'message_types':dict(types),'parse_statuses':dict(statuses),'media_statuses':dict(media),
            'limitations':['Scope depends on recognised database schemas and available keys.',
                           'Resource association may be heuristic; image quality and media completeness can vary.',
                           'Live media and the database snapshot are not necessarily from one atomic time.']}
