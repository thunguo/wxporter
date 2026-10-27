"""Experimental local WeChat image export; association is conservative.

The schema and DAT layouts are reverse-engineered, version-dependent, and not
an official WeChat interface. No network operations or WeChat writes occur.
Image candidates are selected only when resource metadata yields a single
eligible local file. Content validation is separate from association confidence.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import tempfile


V1_MAGIC = bytes.fromhex('070856310807')
V2_MAGIC = bytes.fromhex('070856320807')
MAX_IMAGE_BYTES = 128 * 1024 * 1024
MAX_PREVIEW_BYTES = 64 * 1024 * 1024
MAX_PREVIEW_DIMENSION = 8192
MAX_PREVIEW_PIXELS = 32 * 1024 * 1024
_HEX = re.compile(rb'(?<![a-fA-F0-9])[a-fA-F0-9]{32}(?![a-fA-F0-9])')
_CODE = re.compile(r'key_(\d{1,20})_.*\.statistic\Z')
_KNOWN_VARIANT = re.compile(r'^([0-9a-f]{32})(?:(_h|_t))?\.dat$')
_crypto = None


class ImageExportError(RuntimeError):
    pass


def _libcrypto():
    global _crypto
    if _crypto is not None:
        return _crypto
    names = [os.environ.get('WX_LIBCRYPTO'), '/opt/homebrew/opt/openssl@3/lib/libcrypto.dylib',
             '/usr/local/opt/openssl@3/lib/libcrypto.dylib', ctypes.util.find_library('crypto')]
    for name in names:
        if not name:
            continue
        try:
            lib = ctypes.CDLL(name)
            ptr = ctypes.c_void_p
            signatures = {
                'EVP_CIPHER_CTX_new': ([], ptr),
                'EVP_CIPHER_CTX_free': ([ptr], None),
                'EVP_aes_128_ecb': ([], ptr),
                'EVP_DecryptInit_ex': ([ptr, ptr, ptr, ptr, ptr], ctypes.c_int),
                'EVP_DecryptUpdate': ([ptr, ptr, ctypes.POINTER(ctypes.c_int), ptr, ctypes.c_int], ctypes.c_int),
                'EVP_DecryptFinal_ex': ([ptr, ptr, ctypes.POINTER(ctypes.c_int)], ctypes.c_int),
            }
            for function, (args, result) in signatures.items():
                fn = getattr(lib, function)
                fn.argtypes, fn.restype = args, result
            _crypto = lib
            return lib
        except (OSError, AttributeError):
            continue
    raise ImageExportError('crypto_unavailable')


def _decrypt_aes_ecb(data, key):
    if len(key) != 16 or not data or len(data) % 16:
        raise ImageExportError('invalid_encrypted_image_head')
    lib = _libcrypto()
    ctx = lib.EVP_CIPHER_CTX_new()
    if not ctx:
        raise ImageExportError('crypto_context_failed')
    try:
        key_buffer = ctypes.create_string_buffer(key)
        source = ctypes.create_string_buffer(data)
        output = ctypes.create_string_buffer(len(data) + 16)
        produced, last = ctypes.c_int(), ctypes.c_int()
        if lib.EVP_DecryptInit_ex(ctx, lib.EVP_aes_128_ecb(), None, key_buffer, None) != 1:
            raise ImageExportError('crypto_init_failed')
        if lib.EVP_DecryptUpdate(ctx, output, ctypes.byref(produced), source, len(data)) != 1:
            raise ImageExportError('crypto_decrypt_failed')
        end = ctypes.c_void_p(ctypes.addressof(output) + produced.value)
        if lib.EVP_DecryptFinal_ex(ctx, end, ctypes.byref(last)) != 1:
            raise ImageExportError('image_key_or_padding_invalid')
        return output.raw[:produced.value + last.value]
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)


def _kind(data):
    if data.startswith(b'\x89PNG\r\n\x1a\n'):
        return 'png', 'image/png'
    if data.startswith(b'\xff\xd8\xff'):
        return 'jpg', 'image/jpeg'
    if data.startswith((b'GIF87a', b'GIF89a')):
        return 'gif', 'image/gif'
    if len(data) >= 12 and data[:4] == b'RIFF' and data[8:12] == b'WEBP':
        return 'webp', 'image/webp'
    if data.startswith(b'wxgf'):
        return 'wxgf', 'application/x-wechat-wxgf'
    return None


def _validated_image(data):
    kind = _kind(data)
    if kind is None:
        return None
    if kind[0] == 'wxgf':
        # Keep the decoded container, but do not misrepresent a static frame as the original.
        return kind
    ffmpeg = shutil.which('ffmpeg')
    if not ffmpeg:
        raise ImageExportError('ffmpeg_unavailable')
    try:
        check = subprocess.run([ffmpeg, '-v', 'error', '-xerror', '-threads', '1', '-protocol_whitelist', 'pipe',
                                '-i', 'pipe:0', '-f', 'null', '-'],
                               input=data, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=40)
    except (OSError, subprocess.TimeoutExpired):
        raise ImageExportError('image_validation_failed')
    return kind if check.returncode == 0 else None


def decode_dat_parts(data, aes_key, xor_key):
    """Decode a V1/V2 container with one already-selected candidate key."""
    if len(data) < 15 or data[:6] not in (V1_MAGIC, V2_MAGIC):
        raise ImageExportError('not_supported_dat')
    aes_length, xor_length = struct.unpack('<II', data[6:14])
    encrypted_length = aes_length + (16 - aes_length % 16) if aes_length else 0
    if 15 + encrypted_length + xor_length > len(data):
        raise ImageExportError('truncated_dat')
    plain = _decrypt_aes_ecb(data[15:15 + encrypted_length], aes_key) if encrypted_length else b''
    if len(plain) != aes_length:
        raise ImageExportError('invalid_dat_aes_length')
    rest = data[15 + encrypted_length:]
    return plain + (rest[:-xor_length] if xor_length else rest) + (
        bytes(c ^ xor_key for c in rest[-xor_length:]) if xor_length else b'')


def wxgf_first_frame(data):
    """Decode a bounded PNG preview; never describe it as the original image."""
    if not data.startswith(b'wxgf') or len(data) > MAX_IMAGE_BYTES:
        raise ImageExportError('unsupported_wxgf')
    # The documented research route locates an HEVC VPS NAL start, not a
    # complete documented WXGF parser. Unsupported layouts remain unsupported.
    starts = [pos for marker in (b'\x00\x00\x00\x01\x40', b'\x00\x00\x01\x40')
              for pos in [data.find(marker)] if pos >= 0]
    if not starts:
        raise ImageExportError('unsupported_wxgf')
    stream = data[min(starts):]
    ffprobe, ffmpeg = shutil.which('ffprobe'), shutil.which('ffmpeg')
    if not ffprobe or not ffmpeg:
        raise ImageExportError('wxgf_decoder_unavailable')
    try:
        probe = subprocess.run([ffprobe, '-v', 'error', '-threads', '1', '-protocol_whitelist', 'pipe', '-f', 'hevc',
                                '-select_streams', 'v:0', '-show_entries', 'stream=width,height',
                                '-of', 'json', '-i', 'pipe:0'], input=stream,
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=20)
        if probe.returncode or len(probe.stdout) > 65536:
            raise ImageExportError('wxgf_probe_failed')
        streams = json.loads(probe.stdout).get('streams', [])
        if len(streams) != 1:
            raise ImageExportError('wxgf_probe_failed')
        width, height = int(streams[0]['width']), int(streams[0]['height'])
        if not (0 < width <= MAX_PREVIEW_DIMENSION and 0 < height <= MAX_PREVIEW_DIMENSION
                and width * height <= MAX_PREVIEW_PIXELS):
            raise ImageExportError('wxgf_preview_size_limit')
        # An anonymous, mode-0600 temporary file bounds RAM used by the output.
        with tempfile.TemporaryFile(mode='w+b') as temp:
            result = subprocess.run([ffmpeg, '-v', 'error', '-xerror', '-threads', '1', '-protocol_whitelist', 'pipe',
                                     '-f', 'hevc', '-i', 'pipe:0', '-frames:v', '1',
                                     '-threads', '1', '-c:v', 'png', '-f', 'image2pipe', '-fs', str(MAX_PREVIEW_BYTES),
                                     'pipe:1'], input=stream, stdout=temp,
                                    stderr=subprocess.DEVNULL, timeout=40)
            if result.returncode or temp.tell() > MAX_PREVIEW_BYTES:
                raise ImageExportError('wxgf_preview_failed')
            temp.seek(0)
            preview = temp.read(MAX_PREVIEW_BYTES + 1)
        if len(preview) > MAX_PREVIEW_BYTES or not preview.startswith(b'\x89PNG\r\n\x1a\n'):
            raise ImageExportError('wxgf_preview_failed')
        if _validated_image(preview) != ('png', 'image/png'):
            raise ImageExportError('wxgf_preview_failed')
        return preview
    except (OSError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError) as exc:
        raise ImageExportError('wxgf_preview_failed') from exc


def image_key_candidates(app_data, identities):
    """Derive only candidates from known kvcomm filenames; never print keys."""
    root = Path(app_data).resolve(strict=True)
    values, out = set(), set()
    for sub in ('net/kvcomm', 'ilink/kvcomm'):
        folder = root / sub
        if not folder.is_dir() or not _within(root, folder):
            continue
        with os.scandir(folder) as entries:
            for entry in entries:
                if entry.is_symlink() or not entry.is_file():
                    continue
                match = _CODE.fullmatch(entry.name)
                if match:
                    values.add(int(match.group(1)))
    for code in values:
        for identity in identities:
            if isinstance(identity, str) and identity and len(identity) <= 1024:
                key = hashlib.md5((str(code) + identity).encode('utf-8')).hexdigest()[:16].encode('ascii')
                out.add((key, code & 0xff))
    return sorted(out)


def decode_image(data, key_candidates=()):
    """Return decoded bytes and format metadata; do not infer source association."""
    if len(data) > MAX_IMAGE_BYTES:
        raise ImageExportError('image_size_limit')
    formats = []
    if data.startswith((V1_MAGIC, V2_MAGIC)):
        if data.startswith(V1_MAGIC):
            candidates = [(b'cfcd208495d565ef', xor) for xor in range(256)]
        else:
            candidates = list(key_candidates)
            if not candidates:
                raise ImageExportError('image_key_unavailable')
        # Avoid thousands of decoder subprocesses: check magic before full decode.
        for key, xor in candidates:
            try:
                decoded = decode_dat_parts(data, key, xor)
                if _kind(decoded):
                    formats.append(decoded)
            except ImageExportError:
                continue
    elif _kind(data):
        formats = [data]
    else:
        # Older one-byte XOR; infer from image header and validate full decode.
        for x in {data[0] ^ v for v in (0xff, 0x89, 0x47)} if data else ():
            decoded = bytes(ch ^ x for ch in data)
            if _kind(decoded):
                formats.append(decoded)
    seen = set()
    valid = []
    for decoded in formats:
        digest = hashlib.sha256(decoded).digest()
        if digest in seen:
            continue
        seen.add(digest)
        info = _validated_image(decoded)
        if info:
            valid.append((decoded, info))
    if not valid:
        raise ImageExportError('image_decode_failed')
    if len(valid) != 1:
        raise ImageExportError('image_key_ambiguous')
    decoded, (extension, mime) = valid[0]
    return {'bytes': decoded, 'extension': extension, 'mime_type': mime,
            'format_complete': extension != 'wxgf'}


def _within(root, path):
    try:
        Path(path).resolve(strict=True).relative_to(root)
        return True
    except (OSError, ValueError):
        return False


def _regular_under(root, path):
    root, path = Path(root).resolve(strict=True), Path(path)
    try:
        rel = path.relative_to(root)
    except ValueError:
        return False
    current = root
    for part in rel.parts:
        current = current / part
        if current.is_symlink():
            return False
    return _within(root, path) and path.is_file()


def locate_image_candidates(db_root, account_root, opener, chat_id, server_id, timestamp):
    """Resource-metadata heuristic; return zero/one/many without choosing."""
    root = Path(db_root).resolve(strict=True)
    account = Path(account_root).resolve(strict=True)
    if not isinstance(chat_id, str) or not chat_id or len(chat_id) > 1024:
        raise ImageExportError('invalid_chat_id')
    try:
        server_id = int(server_id)
        timestamp = int(timestamp)
    except (ValueError, TypeError, OverflowError):
        raise ImageExportError('invalid_message_identity')
    if server_id <= 0:
        raise ImageExportError('missing_server_id')
    resource = root / 'message/message_resource.db'
    if not _regular_under(root, resource):
        raise ImageExportError('resource_database_missing')
    sql = ('SELECT i.packed_info AS info,d.packed_info AS detail,d.size,d.status '
           'FROM MessageResourceInfo i JOIN MessageResourceDetail d ON d.message_id=i.message_id '
           'JOIN ChatName2Id c ON c.rowid=i.chat_id '
           'WHERE c.user_name=? AND i.message_svr_id=?')
    try:
        with opener(resource) as db:
            rows = list(db.query(sql, (chat_id, server_id)))
    except Exception as exc:
        raise ImageExportError('resource_query_failed') from exc
    if not rows:
        raise ImageExportError('resource_record_missing')
    hashes, sizes = set(), set()
    for row in rows:
        for column in ('info', 'detail'):
            value = row.get(column)
            if isinstance(value, str):
                value = value.encode('utf-8')
            if isinstance(value, bytes):
                hashes.update(match.decode('ascii').lower() for match in _HEX.findall(value))
        try:
            if str(row.get('status')) == '1' and 0 < int(row.get('size')) <= MAX_IMAGE_BYTES:
                sizes.add(int(row['size']))
        except (ValueError, TypeError, OverflowError):
            continue
    if not hashes or not sizes:
        raise ImageExportError('resource_metadata_missing')
    try:
        # Account files may have been named in another timezone. Probe nearby
        # months at boundaries, but keep every eligible match for ambiguity
        # handling rather than silently selecting a different image.
        months = set()
        for offset in (-86400, 0, 86400):
            months.add(dt.datetime.fromtimestamp(timestamp + offset).strftime('%Y-%m'))
            months.add(dt.datetime.utcfromtimestamp(timestamp + offset).strftime('%Y-%m'))
    except (ValueError, OverflowError, OSError):
        raise ImageExportError('invalid_message_timestamp')
    dirname = hashlib.md5(chat_id.encode('utf-8')).hexdigest()
    candidates = set()
    for month in sorted(months):
        folder = account / 'msg/attach' / dirname / month / 'Img'
        if not folder.is_dir() or not _within(account, folder):
            continue
        try:
            with os.scandir(folder) as entries:
                for entry in entries:
                    path = Path(entry.path)
                    name = entry.name.lower()
                    if (not entry.is_symlink() and entry.is_file(follow_symlinks=False)
                            and any(name.startswith(prefix) for prefix in hashes)
                            and _regular_under(account, path) and entry.stat(follow_symlinks=False).st_size in sizes):
                        candidates.add(path)
        except OSError as exc:
            raise ImageExportError('media_directory_unreadable') from exc
    return sorted(candidates)


def _read_bounded(root, path):
    if not _regular_under(root, path):
        raise ImageExportError('unsafe_media_path')
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(path, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= MAX_IMAGE_BYTES:
            raise ImageExportError('unsupported_media_size')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            data = stream.read(MAX_IMAGE_BYTES + 1)
        if len(data) != info.st_size or len(data) > MAX_IMAGE_BYTES:
            raise ImageExportError('media_changed_during_read')
        after = os.fstat(fd)
        if (after.st_size, after.st_mtime_ns) != (info.st_size, info.st_mtime_ns):
            raise ImageExportError('media_changed_during_read')
        return data
    finally:
        os.close(fd)


def _write_asset(folder, data, extension, role, mime):
    folder = Path(folder)
    if folder.is_symlink() or not folder.is_dir():
        raise ImageExportError('invalid_asset_directory')
    digest = hashlib.sha256(data).hexdigest()
    dest = folder / (digest + '.' + extension)
    if dest.is_symlink():
        raise ImageExportError('unsafe_asset_path')
    if dest.exists():
        if not dest.is_file() or hashlib.sha256(dest.read_bytes()).hexdigest() != digest:
            raise ImageExportError('existing_asset_mismatch')
    else:
        fd, name = tempfile.mkstemp(prefix='.image-', dir=str(folder))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, 'wb') as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            # Atomic file creation avoids overwriting any other existing file.
            try:
                os.link(name, dest)
            except FileExistsError:
                if dest.is_symlink() or hashlib.sha256(dest.read_bytes()).hexdigest() != digest:
                    raise ImageExportError('existing_asset_mismatch')
        finally:
            if os.path.exists(name):
                os.unlink(name)
    return {'role': role, 'path': 'assets/' + dest.name, 'sha256': digest,
            'size': len(data), 'mime_type': mime}


def _export_one(source, account_root, app_data, identities, assets_dir, variant):
    original = _read_bounded(account_root, source)
    is_dat = source.suffix.lower() == '.dat' or original.startswith((V1_MAGIC, V2_MAGIC))
    raw_kind = _kind(original)
    source_ext = 'dat' if is_dat else (raw_kind or ('bin', None))[0]
    encrypted = is_dat and raw_kind is None
    items = [_write_asset(assets_dir, original, source_ext,
                          'encrypted_source' if encrypted else 'source',
                          raw_kind[1] if raw_kind else 'application/octet-stream')]
    try:
        keys = image_key_candidates(app_data, identities) if original.startswith(V2_MAGIC) else ()
        decoded = decode_image(original, keys)
        if decoded['bytes'] != original or source_ext != decoded['extension']:
            items.append(_write_asset(assets_dir, decoded['bytes'], decoded['extension'],
                                      'decoded', decoded['mime_type']))
        elif not is_dat:
            items[0]['mime_type'] = decoded['mime_type']
        if not decoded['format_complete']:
            try:
                preview = wxgf_first_frame(decoded['bytes'])
                items.append(_write_asset(assets_dir, preview, 'png', 'preview_first_frame', 'image/png'))
                status = 'first_frame_only'
            except ImageExportError as exc:
                return {'status': 'unsupported_wxgf', 'reason': str(exc), 'assets': items}
        elif variant == 't':
            status = 'thumbnail_only'
        else:
            # Source quality is not proven from the filename.
            status = 'available_unverified_quality'
        return {'status': status, 'assets': items}
    except ImageExportError as exc:
        return {'status': 'decode_failed', 'reason': str(exc), 'assets': items}
    except OSError:
        return {'status': 'decode_failed', 'reason': 'image_key_source_unavailable', 'assets': items}


def _group_variants(candidates):
    """Recognize at most one each of .dat, _h.dat, _t.dat per resource hash."""
    groups, variants = set(), {}
    for source in candidates:
        match = _KNOWN_VARIANT.fullmatch(source.name.lower())
        if not match:
            return None
        groups.add(match.group(1))
        variant = (match.group(2) or '').lstrip('_') or 'plain'
        if variant in variants:
            return None
        variants[variant] = source
    if len(groups) != 1:
        return None
    return [(variant, variants[variant]) for variant in ('plain', 'h', 't') if variant in variants]


def export_image(*, db_root, account_root, app_data, opener, chat_id, server_id,
                 timestamp, identities, assets_dir):
    """Export one resource and conservative known .dat variants.

    Returns status, assets, association and optional per-variant results. Does
    not expose keys or absolute source paths. Unrecognized multi-file groups
    and different hashes remain ambiguous. Variants are heuristic matches;
    their filenames alone do not establish image quality or authenticity.
    """
    try:
        candidates = locate_image_candidates(db_root, account_root, opener, chat_id, server_id, timestamp)
        if not candidates:
            return {'status': 'missing_local', 'assets': [], 'association': 'not_resolved'}
        variants = _group_variants(candidates)
        if len(candidates) > 1 and variants is None:
            return {'status': 'ambiguous', 'assets': [], 'association': 'not_resolved',
                    'candidate_count': len(candidates)}
        if variants is None:
            # A single file can also be an ordinary image rather than a .dat variant.
            variants = [('unclassified', candidates[0])]
        account = Path(account_root).resolve(strict=True)
        results, assets = [], []
        for variant, source in variants:
            try:
                item = _export_one(source, account, app_data, identities, assets_dir, variant)
            except (ImageExportError, OSError) as exc:
                item = {'status': 'error', 'reason': str(exc) if isinstance(exc, ImageExportError) else 'io_error',
                        'assets': []}
            variant_assets = [{**asset, 'variant': variant} for asset in item.pop('assets')]
            assets.extend(variant_assets)
            results.append({'variant': variant, 'quality_verified': False, **item, 'assets': variant_assets})
        association = ('same_hash_known_variants_heuristic_metadata_match' if len(candidates) > 1
                       else 'unique_heuristic_metadata_match')
        if len(results) == 1:
            return {**results[0], 'association': association}
        statuses = {item['status'] for item in results}
        if statuses & {'error', 'decode_failed', 'unsupported_wxgf'}:
            status = 'partial'
        elif 'first_frame_only' in statuses:
            status = 'first_frame_only'
        elif statuses == {'thumbnail_only'}:
            status = 'thumbnail_only'
        else:
            status = 'available_unverified_quality'
        return {'status': status, 'assets': assets, 'association': association,
                'candidate_count': len(candidates), 'variants': results}
    except (ImageExportError, OSError) as exc:
        reason = str(exc) if isinstance(exc, ImageExportError) else 'io_error'
        status = 'metadata_missing' if reason in ('resource_record_missing', 'resource_metadata_missing') else 'error'
        return {'status': status, 'reason': reason,
                'assets': [], 'association': 'not_resolved'}
