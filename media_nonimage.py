"""Conservative local-only WeChat audio/video/file materializer.

This module is experimental and has only been tested against synthetic data.
Callers must supply an authorized account root and a read-only DB opener. It
does not download data, execute attachments, or log source paths or content.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

_VOICE_DB = re.compile(r'^media_\d+\.db$')
_HASH = re.compile(rb'(?<![a-fA-F0-9])[a-fA-F0-9]{32}(?![a-fA-F0-9])')
_HEX = re.compile(r'^[a-f0-9]{32}$')


def _status(kind, status, **extra):
    return {'kind': kind, 'status': status, 'path': None, **extra}


def _within_no_symlinks(root, path):
    """Check each path segment without following links; reject root escapes."""
    root = Path(root).resolve(strict=True)
    path = Path(path)
    if not path.is_absolute():
        path = root / path
    try:
        relative = path.relative_to(root)
    except ValueError:
        raise ValueError('unsafe_path')
    current = root
    for component in relative.parts:
        if component in ('', '.', '..'):
            raise ValueError('unsafe_path')
        current = current / component
        if current.is_symlink():
            raise ValueError('unsafe_path')
    return current


def _months(timestamp):
    """Metadata may be stored using device local time; include boundary alternatives."""
    try:
        timestamp = int(timestamp)
        values = set()
        for shifted in (timestamp - 86400, timestamp, timestamp + 86400):
            values.add(datetime.datetime.fromtimestamp(shifted).strftime('%Y-%m'))
            values.add(datetime.datetime.utcfromtimestamp(shifted).strftime('%Y-%m'))
        return sorted(values)
    except (ValueError, OverflowError, OSError, TypeError):
        return []


def _safe_id(value):
    try:
        n = int(value)
        return n if 0 < n < 2 ** 63 else None
    except (TypeError, ValueError, OverflowError):
        return None


def _as_bytes(value):
    if isinstance(value, bytes):
        return value
    if isinstance(value, str):
        return value.encode('utf-8')
    return b''


class MediaResolver:
    def __init__(self, account_root, db_root, opener, assets_dir):
        self.account_root = Path(account_root).resolve(strict=True)
        self.db_root = Path(db_root).resolve(strict=True)
        self.opener = opener
        self.assets = Path(assets_dir)
        if self.assets.is_symlink() or not self.assets.is_dir():
            raise ValueError('assets_dir_must_be_real_directory')

    def _db_file(self, relative):
        path = _within_no_symlinks(self.db_root, self.db_root / relative)
        if not path.is_file():
            raise FileNotFoundError('missing_media_database')
        return path

    def _stage(self, source, expected_md5=None):
        """Create a private immutable-to-us copy; validate and publish separately."""
        fd, temporary = tempfile.mkstemp(prefix='.asset-', dir=self.assets)
        os.fchmod(fd, 0o600)
        digest, md5, size = hashlib.sha256(), hashlib.md5(), 0
        try:
            with os.fdopen(fd, 'wb') as out:
                if isinstance(source, bytes):
                    chunks = [source]
                    before = None
                    stream = None
                else:
                    path = _within_no_symlinks(self.account_root, source)
                    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
                    source_fd = os.open(path, flags)
                    stream = os.fdopen(source_fd, 'rb')
                    before = os.fstat(stream.fileno())
                    if not stat.S_ISREG(before.st_mode):
                        stream.close()
                        raise ValueError('unsafe_source')
                    chunks = iter(lambda: stream.read(1024 * 1024), b'')
                try:
                    for chunk in chunks:
                        digest.update(chunk)
                        md5.update(chunk)
                        out.write(chunk)
                        size += len(chunk)
                    if stream:
                        after = os.fstat(stream.fileno())
                        if (before.st_ino, before.st_size, before.st_mtime_ns) != (after.st_ino, after.st_size, after.st_mtime_ns):
                            raise ValueError('source_changed')
                finally:
                    if stream:
                        stream.close()
                out.flush()
                os.fsync(out.fileno())
            if expected_md5 and md5.hexdigest() != expected_md5:
                raise ValueError('digest_mismatch')
            return Path(temporary), digest.hexdigest(), size
        except BaseException:
            if os.path.exists(temporary):
                os.unlink(temporary)
            raise

    def _commit(self, temporary, sha, size, extension):
        name = sha + extension
        destination = self.assets / name
        try:
            os.link(temporary, destination, follow_symlinks=False)
        except FileExistsError:
            if destination.is_symlink() or not destination.is_file():
                raise ValueError('unsafe_destination')
            with destination.open('rb') as existing:
                other = hashlib.sha256()
                for block in iter(lambda: existing.read(1024 * 1024), b''):
                    other.update(block)
            if other.hexdigest() != sha:
                raise ValueError('destination_collision')
        return {'path': 'assets/' + name, 'sha256': sha, 'size': size}

    def _store(self, source, extension, expected_md5=None):
        """Hash while copying; use content-addressed names, never overwrite."""
        temporary, sha, size = self._stage(source, expected_md5)
        try:
            return self._commit(temporary, sha, size, extension)
        finally:
            temporary.unlink(missing_ok=True)

    def voice(self, chat_id, server_id):
        sid = _safe_id(server_id)
        if not isinstance(chat_id, str) or not chat_id or sid is None:
            return _status('voice', 'metadata_missing')
        folder = self.db_root / 'message'
        try:
            folder = _within_no_symlinks(self.db_root, folder)
            shards = sorted(p for p in folder.iterdir() if _VOICE_DB.fullmatch(p.name))
            if not shards:
                return _status('voice', 'source_database_missing')
            found = []
            query = ('SELECT length(v.voice_data) AS n FROM VoiceInfo v JOIN Name2Id n '
                     'ON n.rowid=v.chat_name_id WHERE n.user_name=? AND v.svr_id=?')
            for shard in shards:
                shard = self._db_file(Path('message') / shard.name)
                with self.opener(shard) as db:
                    for row in db.query(query, (chat_id, sid)):
                        found.append((shard, row['n']))
                        if len(found) > 1:
                            return _status('voice', 'ambiguous')
            if not found:
                return _status('voice', 'missing_local')
            shard, length = found[0]
            if length is None or length <= 0:
                return _status('voice', 'missing_local')
            if length > 64 * 1024 * 1024:
                return _status('voice', 'size_limit')
            with self.opener(shard) as db:
                rows = list(db.query('SELECT v.voice_data AS data FROM VoiceInfo v JOIN Name2Id n '
                                     'ON n.rowid=v.chat_name_id WHERE n.user_name=? AND v.svr_id=?',
                                     (chat_id, sid)))
            if len(rows) != 1 or not isinstance(rows[0]['data'], bytes) or len(rows[0]['data']) != length:
                return _status('voice', 'source_changed')
            data = rows[0]['data']
            silk = data.startswith(b'#!SILK_V3') or data.startswith(b'\x02#!SILK_V3')
            result = self._store(data, '.silk' if silk else '.bin')
            return {'kind':'voice', 'status':'available', 'role':'raw',
                    'format':'silk' if silk else 'unknown', **result}
        except (OSError, ValueError, RuntimeError, KeyError, TypeError):
            return _status('voice', 'source_unreadable')

    def file(self, content, timestamp):
        raw = _as_bytes(content)
        if raw.startswith(b'\x28\xb5\x2f\xfd'):
            try:
                from zstd_fallback import decompress
                raw = decompress(raw, 8 * 1024 * 1024)
            except Exception:
                return _status('file', 'decode_failed')
        if len(raw) > 8 * 1024 * 1024 or b'<!DOCTYPE' in raw.upper() or b'<!ENTITY' in raw.upper():
            return _status('file', 'unsafe_metadata')
        start = raw.find(b'<')
        if start < 0:
            return _status('file', 'metadata_missing')
        # Restrict to UTF-8-style XML. NUL-padded UTF-16/32 could hide a DTD
        # from the byte-level check above; never expand entities from metadata.
        if b'\x00' in raw[start:]:
            return _status('file', 'unsafe_metadata')
        try:
            xml = ET.fromstring(raw[start:])
            if xml.findtext('.//appmsg/type') != '6':
                return _status('file', 'unsupported_message_type')
            name = xml.findtext('.//appmsg/title') or ''
            raw_size = xml.findtext('.//appattach/totallen') or ''
            digest = (xml.findtext('.//appattach/md5') or xml.findtext('.//md5') or '').lower()
            if (not name or name in ('.', '..') or len(name.encode('utf-8')) > 255
                    or any(c in name for c in ('/', '\\', '\x00'))):
                return _status('file', 'unsafe_metadata')
            if not raw_size.isdigit() or int(raw_size) <= 0 or not _HEX.fullmatch(digest):
                return _status('file', 'metadata_missing')
            expected_size = int(raw_size)
            candidates = []
            for month in _months(timestamp):
                candidate = _within_no_symlinks(self.account_root, self.account_root / 'msg/file' / month / name)
                if not candidate.is_file() or candidate.stat().st_size != expected_size:
                    continue
                md5 = hashlib.md5()
                with candidate.open('rb') as stream:
                    for chunk in iter(lambda: stream.read(1024 * 1024), b''):
                        md5.update(chunk)
                if md5.hexdigest() == digest:
                    candidates.append(candidate)
            if not candidates:
                return _status('file', 'missing_local')
            if len(candidates) != 1:
                return _status('file', 'ambiguous')
            suffix = Path(name).suffix.lower()
            suffix = suffix if re.fullmatch(r'\.[a-z0-9]{1,12}', suffix) else '.bin'
            result = self._store(candidates[0], suffix, expected_md5=digest)
            return {'kind':'file', 'status':'available', 'role':'original',
                    'original_filename':name, 'association':'filename_size_md5', **result}
        except (ET.ParseError, UnicodeError, ValueError):
            return _status('file', 'unsafe_or_invalid_metadata')
        except OSError:
            return _status('file', 'source_unreadable')

    def video(self, chat_id, server_id, timestamp):
        sid = _safe_id(server_id)
        months = _months(timestamp)
        if not isinstance(chat_id, str) or not chat_id or sid is None or not months:
            return _status('video', 'metadata_missing')
        try:
            path = self._db_file(Path('message') / 'message_resource.db')
            sql = ('SELECT i.packed_info AS info, d.packed_info AS detail, d.size, d.status '
                   'FROM MessageResourceInfo i JOIN MessageResourceDetail d ON d.message_id=i.message_id '
                   'JOIN ChatName2Id c ON c.rowid=i.chat_id WHERE c.user_name=? AND i.message_svr_id=?')
            with self.opener(path) as db:
                rows = list(db.query(sql, (chat_id, sid)))
            hashes = {m.group(0).decode('ascii').lower() for row in rows
                      for field in ('info', 'detail') for m in _HASH.finditer(_as_bytes(row[field]))}
            sizes = {int(row['size']) for row in rows if str(row['status']) == '1' and row['size'] and int(row['size']) > 0}
            if not hashes or not sizes:
                return _status('video', 'metadata_missing')
            matches = set()
            for month in months:
                folder = _within_no_symlinks(self.account_root, self.account_root / 'msg/video' / month)
                if not folder.is_dir():
                    continue
                for digest in hashes:
                    for candidate in folder.glob(digest + '*'):
                        candidate = _within_no_symlinks(self.account_root, candidate)
                        if candidate.is_file() and candidate.stat().st_size in sizes:
                            matches.add(candidate)
            if not matches:
                return _status('video', 'missing_local')
            poster = None
            if len(matches) == 1:
                candidate = next(iter(matches))
            else:
                # One resource can have both an MP4 and its JPG poster.  Only
                # accept one of each with the same metadata-derived prefix;
                # never choose between two videos or unrelated resource hashes.
                videos = [p for p in matches if p.suffix.lower() == '.mp4']
                posters = [p for p in matches if p.suffix.lower() == '.jpg']
                if len(matches) != 2 or len(videos) != 1 or len(posters) != 1:
                    return _status('video', 'ambiguous')
                left, right = videos[0].name[:32].lower(), posters[0].name[:32].lower()
                if left != right or left not in hashes:
                    return _status('video', 'ambiguous')
                candidate, poster = videos[0], posters[0]
            staged, digest, size = self._stage(candidate)
            try:
                with staged.open('rb') as src:
                    header = src.read(16)
                # Inspect the private copy, then commit that exact file. Never
                # validate a live file and later reopen it for publication.
                if len(header) < 8 or header[4:8] not in (b'ftyp', b'moov', b'mdat', b'free', b'wide'):
                    return _status('video', 'format_unsupported')
                probe = shutil.which('ffprobe')
                if not probe:
                    return _status('video', 'ffprobe_unavailable')
                checked = subprocess.run([probe, '-v', 'error', '-protocol_whitelist', 'file,pipe',
                                         '-show_entries', 'stream=codec_type:format=format_name',
                                         '-of', 'json', str(staged)], text=True, capture_output=True, timeout=30)
                if checked.returncode:
                    return _status('video', 'format_unrecognized')
                details = json.loads(checked.stdout)
                if not any(stream.get('codec_type') == 'video' for stream in details.get('streams', [])):
                    return _status('video', 'format_unrecognized')
                formats = details.get('format', {}).get('format_name', '').split(',')
                stored = self._commit(staged, digest, size, '.mp4' if 'mp4' in formats else '.bin')
            finally:
                staged.unlink(missing_ok=True)
            # Metadata/size matching is heuristic: successful ffprobe confirms format only.
            result = {'kind':'video', 'status':'candidate', 'role':'local_video',
                      'association':'resource_name_and_size_heuristic', 'format':'video', **stored}
            if poster is not None:
                try:
                    staged_poster, poster_digest, poster_size = self._stage(poster)
                    try:
                        with staged_poster.open('rb') as stream:
                            first = stream.read(2)
                            stream.seek(-2, os.SEEK_END)
                            last = stream.read(2)
                        if first != b'\xff\xd8' or last != b'\xff\xd9':
                            result['poster'] = _status('image', 'format_unrecognized', role='poster')
                        else:
                            materialized = self._commit(staged_poster, poster_digest, poster_size, '.jpg')
                            result['poster'] = {'kind':'image', 'status':'candidate', 'role':'poster',
                                                'association':'shared_resource_prefix_and_size_heuristic',
                                                'format':'jpeg_signature_only', **materialized}
                    finally:
                        staged_poster.unlink(missing_ok=True)
                except (OSError, ValueError):
                    result['poster'] = _status('image', 'source_unreadable', role='poster')
            return result
        except (OSError, ValueError, RuntimeError, KeyError, TypeError, subprocess.TimeoutExpired):
            return _status('video', 'source_unreadable')
