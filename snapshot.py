"""Private offline database snapshots with source-change and digest checks."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import time


class SnapshotError(RuntimeError):
    pass


def discover_accounts(base=None):
    root = Path(base) if base is not None else (Path.home() /
        'Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files')
    try:
        with os.scandir(root) as entries:
            found = []
            for entry in entries:
                if entry.is_dir() and (Path(entry.path)/'db_storage').is_dir():
                    found.append(Path(entry.path).resolve(strict=True))
        return sorted(found, key=lambda x: x.name)
    except PermissionError as exc:
        raise SnapshotError('WeChat data directory access denied by macOS') from exc
    except OSError as exc:
        raise SnapshotError('WeChat data directory unavailable') from exc


def running_under(app_path):
    app = Path(app_path).resolve()
    result = subprocess.run(['/bin/ps', '-axo', 'comm='], text=True,
                            capture_output=True, check=True)
    prefix = str(app) + '/'
    return sum(line.strip().startswith(prefix) for line in result.stdout.splitlines())


def _inventory(root):
    result, errors = {}, []
    root = Path(root)
    for parent, dirs, files in os.walk(root, followlinks=False, onerror=lambda e: errors.append(e.errno)):
        parent = Path(parent)
        for name in dirs:
            path = parent/name
            if path.is_symlink():
                raise SnapshotError('symlinked snapshot directory requires manual review')
        for name in files:
            path = parent/name
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode):
                raise SnapshotError('non-regular snapshot file requires manual review')
            rel = path.relative_to(root).as_posix()
            result[rel] = (info.st_size, info.st_mtime_ns, info.st_ino)
    if errors:
        raise SnapshotError('snapshot inventory failed')
    return result


def _sha256(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as file:
        for chunk in iter(lambda: file.read(1024*1024), b''):
            digest.update(chunk)
    return digest.digest()


def create_snapshot(source_db_storage, destination, app_path='/Applications/WeChat.app', *, check_process=True):
    """Create a new private container holding db_storage, marker and metadata.

    The caller must normally quit WeChat and ensure other writers stopped.
    Hashing and metadata checks detect ordinary changes but do not prove a
    system-wide atomic snapshot. An interrupted/failed destination is kept
    with INCOMPLETE; the source is never modified.
    """
    source = Path(source_db_storage).resolve(strict=True)
    dest = Path(destination).expanduser().absolute()
    if not source.is_dir() or source.name != 'db_storage':
        raise SnapshotError('source must be an existing db_storage directory')
    parent = dest.parent.resolve(strict=True)
    dest = parent/dest.name
    if dest == source or source in dest.parents or dest in source.parents:
        raise SnapshotError('snapshot and source must not overlap')
    if check_process and running_under(app_path):
        raise SnapshotError('quit WeChat and its app processes normally before snapshot')
    before = _inventory(source)
    if not before:
        raise SnapshotError('source database directory is empty')
    try:
        dest.mkdir(mode=0o700)
    except FileExistsError as exc:
        raise SnapshotError('snapshot destination already exists') from exc
    os.chmod(dest, 0o700)
    marker = dest/'INCOMPLETE'
    marker.write_text('Snapshot incomplete or in progress.\n', encoding='utf8')
    copy = dest/'db_storage'
    started = time.time()
    mode = 'copy'
    try:
        # APFS clone is an optimization, not an online-consistency guarantee.
        cloned = subprocess.run(['/bin/cp', '-cR', str(source), str(copy)],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
        if cloned:
            mode = 'apfs_clone'
        else:
            if copy.exists():
                shutil.rmtree(copy)
            shutil.copytree(source, copy, symlinks=False)
        for parent_dir, dirs, files in os.walk(copy, followlinks=False):
            os.chmod(parent_dir, 0o700)
            for name in files:
                os.chmod(Path(parent_dir)/name, 0o600)
        after = _inventory(source)
        copied = _inventory(copy)
        if before != after or set(before) != set(copied):
            raise SnapshotError('source changed during snapshot')
        for name, (size, _, _) in before.items():
            if copied[name][0] != size:
                raise SnapshotError('snapshot file size mismatch')
            if _sha256(source/name) != _sha256(copy/name):
                raise SnapshotError('snapshot file digest mismatch')
        if before != _inventory(source) or (check_process and running_under(app_path)):
            raise SnapshotError('source changed or WeChat restarted during verification')
        summary = {'format_version':1, 'file_count':len(before),
                   'logical_bytes':sum(v[0] for v in before.values()),
                   'method':mode, 'verified_sha256':True,
                   'consistency':'offline_best_effort',
                   'started_unix':int(started), 'finished_unix':int(time.time()),
                   'db_root':str(copy)}
        with (dest/'snapshot.json').open('x', encoding='utf8') as file:
            json.dump(summary, file, ensure_ascii=False, indent=2)
            file.flush()
            os.fsync(file.fileno())
        marker.unlink()
        return summary
    except BaseException:
        # A private marker remains after error or interruption.
        raise
