"""Discover and selectively export conversations from a local database snapshot.

Default opener is for synthetic/plain SQLite fixtures only. For encrypted WeChat
snapshots supply an opener(path) returning a context manager with query(sql,
params=()) yielding dictionaries; sqlcipher_reader.Database provides that API.
This experimental adapter has NOT been validated against real WeChat data.
"""
from __future__ import annotations

import base64
import collections
import concurrent.futures
import hashlib
import heapq
import io
import json
import os
from pathlib import Path
import re
import sqlite3
import time
from urllib.parse import quote

TABLE = re.compile(r'^Msg_[0-9a-f]{32}$')
SHARD = re.compile(r'^(?:message|biz_message)_\d+\.db$')
ZSTD_MAGIC = b'\x28\xb5\x2f\xfd'
MAX_DECOMPRESSED = 16 * 1024 * 1024
MEDIA_TYPES = {3: 'image', 34: 'voice', 43: 'video', 47: 'sticker', 49: 'app_message'}


class ConversationError(RuntimeError):
    pass


class PlainDatabase:
    def __init__(self, path):
        self.connection = sqlite3.connect(Path(path).resolve().as_uri() + '?mode=ro', uri=True)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute('PRAGMA query_only=ON')

    def query(self, sql, params=()):
        cursor = self.connection.execute(sql, params)
        try:
            for row in cursor:
                yield dict(row)
        finally:
            cursor.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.connection.close()


def _opener(opener):
    return opener if opener is not None else PlainDatabase


def _tables(db):
    return {r['name'] for r in db.query("SELECT name FROM sqlite_master WHERE type='table'")}


def _columns(db, table):
    # Table name is always taken from the source schema; quote embedded quotes.
    quoted = table.replace('"', '""')
    return {row['name'] for row in db.query('PRAGMA table_info("' + quoted + '")')}


def _first(options, columns):
    lookup = {c.casefold(): c for c in columns}
    return next((lookup[x.casefold()] for x in options if x.casefold() in lookup), None)


def _q(identifier):
    return '"' + identifier.replace('"', '""') + '"'


def _inside(root, path):
    try:
        Path(path).resolve(strict=True).relative_to(root)
        return True
    except (OSError, ValueError):
        return False


def _shards(root):
    folder = Path(root) / 'message'
    if not folder.is_dir() or not _inside(root, folder):
        raise ConversationError('snapshot message directory missing')
    shards = []
    for path in folder.iterdir():
        if SHARD.fullmatch(path.name):
            if path.is_symlink() or not path.is_file() or not _inside(root, path):
                raise ConversationError('message shard is not a safe regular file')
            shards.append(path)
    shards.sort()
    if not shards:
        raise ConversationError('no supported message shard found')
    return shards


def _record_candidates(db, table, candidates, display, *, contact=False):
    cols = _columns(db, table)
    username = _first(('username', 'user_name', 'talker', 'chat_name', 'chat_username'), cols)
    if username is None:
        return False
    nick = _first(('nick_name', 'nickname', 'display_name'), cols)
    remark = _first(('remark', 'remark_name'), cols)
    columns = [username] + ([nick] if nick and nick != username else [])
    if remark and remark not in columns:
        columns.append(remark)
    for row in db.query('SELECT ' + ','.join(_q(x) for x in columns) + ' FROM ' + _q(table)):
        uid = row.get(username)
        if not isinstance(uid, str) or not uid or len(uid) > 1024 or '\x00' in uid:
            continue
        candidates.add(uid)
        if contact:
            label = (row.get(remark) if remark else None) or (row.get(nick) if nick else None)
            if isinstance(label, str) and label:
                display[uid] = label
    return True


def discover(root, opener=None):
    """Return conversation rows plus coverage warnings; does not query messages.

    Returned mapping has conversations [{id,display_name,kind,shard_tables,
    resolution,source_rows}], warnings [{code,...}]. IDs on unresolved tables
    are opaque `unresolved:<shard>:<table>` strings for explicit selection.
    """
    root, open_db = Path(root).resolve(strict=True), _opener(opener)
    candidates, display, warnings, indexed = set(), {}, [], []
    for rel, names, is_contact in [('contact/contact.db', ('contact', 'stranger', 'chat_room'), True),
                                    ('session/session.db', ('SessionTable',), False)]:
        path = root / rel
        if not path.is_file():
            warnings.append({'code': 'candidate_database_missing', 'database': rel})
            continue
        if path.is_symlink() or not _inside(root, path):
            warnings.append({'code': 'candidate_database_unsafe', 'database': rel})
            continue
        try:
            with open_db(path) as db:
                present = _tables(db)
                for name in names:
                    if name in present and not _record_candidates(db, name, candidates, display, contact=is_contact):
                        warnings.append({'code': 'candidate_schema_unsupported', 'database': rel, 'table': name})
        except Exception as exc:
            warnings.append({'code': 'candidate_database_unreadable', 'database': rel, 'error_type': type(exc).__name__})

    for path in _shards(root):
        with open_db(path) as db:
            tables = _tables(db)
            if 'Name2Id' in tables:
                if not _record_candidates(db, 'Name2Id', candidates, display):
                    warnings.append({'code': 'name_mapping_schema_unsupported', 'database': path.name})
            else:
                warnings.append({'code': 'name_mapping_missing', 'database': path.name})
            for table in sorted(tables):
                if TABLE.fullmatch(table):
                    count = next(db.query('SELECT COUNT(*) AS n FROM ' + _q(table)))['n']
                    indexed.append((path.name, table, int(count)))
                elif table.startswith('Msg_'):
                    warnings.append({'code': 'message_table_unrecognized', 'database': path.name, 'table': table})

    mapping = collections.defaultdict(list)
    for uid in candidates:
        digest = hashlib.md5(uid.encode('utf-8')).hexdigest()
        mapping['Msg_' + digest].append(uid)
    grouped = {}
    for shard, table, count in indexed:
        matches = sorted(mapping.get(table, []))
        if len(matches) == 1:
            uid = matches[0]
            row = grouped.setdefault(uid, {'id': uid, 'display_name': display.get(uid, uid),
                'kind': 'group' if uid.endswith('@chatroom') else 'conversation',
                'resolution': 'mapped', 'shard_tables': [], 'source_rows': 0})
        else:
            uid = 'unresolved:' + shard + ':' + table
            row = grouped.setdefault(uid, {'id': uid, 'display_name': None, 'kind': 'unknown',
                'resolution': 'ambiguous' if matches else 'unresolved', 'shard_tables': [], 'source_rows': 0})
            warnings.append({'code': 'table_ambiguous' if matches else 'table_unresolved',
                             'database': shard, 'table': table, 'source_rows': count})
        row['shard_tables'].append({'database': shard, 'table': table, 'source_rows': count})
        row['source_rows'] += count
    return {'conversations': sorted(grouped.values(), key=lambda x: x['id']), 'warnings': warnings,
            'message_tables': len(indexed), 'source_rows': sum(x[2] for x in indexed)}


def _safe_component(uid):
    encoded = quote(uid, safe='@-_')
    if encoded in ('', '.', '..', '_unresolved') or len(encoded.encode('utf-8')) > 180:
        return 'id-' + hashlib.sha256(uid.encode('utf-8')).hexdigest()
    return encoded


def _raw(value):
    if isinstance(value, bytes):
        return {'encoding': 'base64', 'data': base64.b64encode(value).decode('ascii')}
    if isinstance(value, int) and not isinstance(value, bool) and abs(value) > 2**53 - 1:
        return {'encoding': 'int64_decimal', 'data': str(value)}
    return value


def _body(value):
    if value is None:
        return None, 'empty'
    if isinstance(value, str):
        return value, 'ok'
    if not isinstance(value, bytes):
        return None, 'unsupported_value_type'
    data = value
    if data.startswith(ZSTD_MAGIC):
        try:
            import zstandard
        except ImportError:
            try:
                from zstd_fallback import decompress, ZstdError, ZstdLimit, ZstdUnavailable
                data = decompress(data, MAX_DECOMPRESSED)
            except ZstdUnavailable:
                return None, 'zstd_dependency_missing'
            except ZstdLimit:
                return None, 'decompressed_size_limit'
            except ZstdError:
                return None, 'zstd_decode_failed'
        else:
            try:
                with zstandard.ZstdDecompressor().stream_reader(io.BytesIO(data)) as stream:
                    data = stream.read(MAX_DECOMPRESSED + 1)
                if len(data) > MAX_DECOMPRESSED:
                    return None, 'decompressed_size_limit'
            except Exception:
                return None, 'zstd_decode_failed'
    try:
        return data.decode('utf-8', 'strict'), 'ok'
    except UnicodeDecodeError:
        return None, 'utf8_decode_failed'


def _int(value, fallback=0):
    try:
        return int(value) if value is not None else fallback
    except (ValueError, TypeError, OverflowError):
        return fallback


def _table_rows(root, entry, uid, open_db, media_handler=None):
    shard, table = entry['database'], entry['table']
    if not SHARD.fullmatch(shard) or not TABLE.fullmatch(table):
        raise ConversationError('unsafe source identifier')
    with open_db(root / 'message' / shard) as db:
        cols = _columns(db, table)
        required = {'local_id', 'create_time', 'local_type', 'message_content'}
        if not required.issubset(cols):
            raise ConversationError('unsupported message table schema')
        # Name2Id rowid belongs to this shard only.
        names = {}
        if 'Name2Id' in _tables(db) and 'user_name' in _columns(db, 'Name2Id'):
            for item in db.query('SELECT rowid AS mapping_id, user_name FROM Name2Id'):
                names[item['mapping_id']] = item['user_name']
        sql = 'SELECT * FROM ' + _q(table) + ' ORDER BY create_time, local_id'
        for row in db.query(sql):
            local_id = row.get('local_id')
            timestamp = row.get('create_time')
            raw_type = _int(row.get('local_type'))
            base_type = raw_type & 0xffffffff
            sender = names.get(row.get('real_sender_id'))
            text, status = _body(row.get('message_content'))
            if base_type == 1 and status == 'ok' and isinstance(sender, str) and uid.endswith('@chatroom'):
                prefix = sender + ':\n'
                if text and text.startswith(prefix):
                    text = text[len(prefix):]
            kind = 'text' if base_type == 1 else MEDIA_TYPES.get(base_type, 'unknown')
            record = {'schema_version': 1,
                      'id': 'src:' + shard + ':' + table + ':' + str(local_id),
                      'conversation_id': uid, 'sender_id': sender,
                      'timestamp_raw': timestamp, 'type': kind,
                      'text': text if base_type == 1 and status == 'ok' else None,
                      'attachments': ([{'status': 'not_processed', 'path': None}]
                                      if base_type in MEDIA_TYPES else []),
                      'parse_status': status if base_type == 1 else 'unsupported_message_type',
                      'source': {'database': shard, 'table': table, 'local_id': str(local_id),
                                 'server_id': str(row['server_id']) if row.get('server_id') is not None else None,
                                 'local_type': str(raw_type),
                                 'sort_seq': str(row['sort_seq']) if row.get('sort_seq') is not None else None},
                      'raw_fields': {k: _raw(v) for k, v in row.items()}}
            if media_handler is not None and base_type in (3, 34, 43, 49):
                record['_pending_media'] = media_handler(row, base_type)
            yield ((_int(timestamp), shard, _int(local_id), str(local_id)), record)


def export(root, output, selected, opener=None, media_factory=None, progress=None, media_workers=4):
    """Export selected conversation IDs to a new destination.

    Never overwrites an existing directory. Non-text rows and all original
    fields are preserved, but callers must treat raw_fields as sensitive data.
    """
    root, output, open_db = Path(root).resolve(strict=True), Path(output).absolute(), _opener(opener)
    found = discover(root, opener=open_db)
    index = {c['id']: c for c in found['conversations']}
    if not selected or len(set(selected)) != len(selected):
        raise ConversationError('select at least one unique conversation ID')
    if any(uid not in index for uid in selected):
        raise ConversationError('selected conversation not discovered')
    if output.exists() or output.is_symlink():
        raise ConversationError('output directory already exists')
    components = {}
    for uid in selected:
        component = _safe_component(uid)
        key = component.casefold()
        if key in components and components[key] != uid:
            raise ConversationError('conversation directory collision')
        components[key] = uid
    output.mkdir(mode=0o700, parents=False)
    marker = output / 'INCOMPLETE'
    marker.write_text('Export in progress; do not treat as complete.\n', encoding='utf-8')
    report = {'status': 'complete', 'selected_count': len(selected), 'exported_rows': 0,
              'messages_without_media_export': 0, 'conversations': [],
              'media_status_counts': {},
              'coverage_scope': 'recognized message_N and biz_message_N shards only; other database schemas are not fully classified',
              'discovery_warnings': found['warnings'],
              'ordering': 'create_time_then_source_database_then_local_id; WeChat display order not verified',
              'media_export_supported': media_factory is not None}
    try:
        for uid in selected:
            item = index[uid]
            folder = output / _safe_component(uid)
            folder.mkdir(mode=0o700)
            (folder / 'assets').mkdir(mode=0o700)
            handler = media_factory(uid, folder / 'assets') if media_factory else None
            if media_workers < 1 or media_workers > 8:
                raise ConversationError('media worker count must be between 1 and 8')
            pool = concurrent.futures.ThreadPoolExecutor(max_workers=media_workers) if handler else None
            def schedule(row, base_type):
                return pool.submit(handler, row, base_type)
            streams = [_table_rows(root, entry, uid, open_db, schedule if pool else None)
                       for entry in item['shard_tables']]
            counts = collections.Counter()
            last_progress = time.monotonic()
            try:
                with (folder / 'history.jsonl').open('x', encoding='utf-8') as dst:
                    def write_record(record):
                        nonlocal last_progress
                        future = record.pop('_pending_media', None)
                        if future is not None:
                            try:
                                media_result = future.result()
                                if media_result is not None:
                                    record['attachments'] = media_result['attachments']
                                    record['media_status'] = media_result['status']
                                    if media_result.get('variants'):
                                        record['media_variants'] = media_result['variants']
                            except Exception as exc:
                                record['media_status'] = 'processing_error'
                                record['attachments'] = [{'status': 'processing_error', 'path': None,
                                                          'error_type': type(exc).__name__}]
                        dst.write(json.dumps(record, ensure_ascii=False, allow_nan=False, separators=(',', ':')) + '\n')
                        counts['exported'] += 1
                        if record['parse_status'] != 'ok':
                            counts['partial'] += 1
                        if record.get('media_status'):
                            key = record['type'] + ':' + record['media_status']
                            report['media_status_counts'][key] = report['media_status_counts'].get(key, 0) + 1
                        if record['attachments'] and not any(a.get('path') for a in record['attachments']):
                            counts['media_not_processed'] += 1
                        if progress is not None and time.monotonic() - last_progress >= 10:
                            progress(counts['exported'], item['source_rows'])
                            last_progress = time.monotonic()
                    pending = collections.deque()
                    limit = media_workers * 4 if pool else 1
                    for _, record in heapq.merge(*streams, key=lambda pair: pair[0]):
                        pending.append(record)
                        if len(pending) >= limit:
                            write_record(pending.popleft())
                    while pending:
                        write_record(pending.popleft())
            finally:
                for stream in streams:
                    stream.close()
                if pool:
                    pool.shutdown(wait=True, cancel_futures=True)
            if counts['exported'] != item['source_rows']:
                raise ConversationError('source row count changed during export')
            if counts['partial'] or counts['media_not_processed']:
                report['status'] = 'partial'
            report['exported_rows'] += counts['exported']
            report['messages_without_media_export'] += counts['media_not_processed']
            report['conversations'].append({'id': uid, 'directory': folder.name, 'source_rows': item['source_rows'],
                                             'exported_rows': counts['exported'], 'partial_rows': counts['partial']})
        if found['warnings']:
            report['status'] = 'partial'
        with (output / 'report.json').open('x', encoding='utf-8') as dst:
            json.dump(report, dst, ensure_ascii=False, indent=2)
        marker.unlink()
        return report
    except BaseException:
        # Keep a machine-readable marker; do not mistake an interrupted export for a complete one.
        try:
            (output / 'INCOMPLETE').write_text('Export interrupted or failed; do not treat as complete.\n', encoding='utf-8')
        except OSError:
            pass
        raise
