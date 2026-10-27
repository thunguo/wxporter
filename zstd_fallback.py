"""Bounded Zstandard decompression through an installed native libzstd."""
import ctypes
import ctypes.util
import os


class ZstdError(RuntimeError):
    pass


class ZstdUnavailable(ZstdError):
    pass


class ZstdLimit(ZstdError):
    pass


_library = None


def _load():
    global _library
    if _library is not None:
        return _library
    names = [os.environ.get('WX_ZSTD_LIBRARY'), '/opt/homebrew/opt/zstd/lib/libzstd.dylib',
             '/usr/local/opt/zstd/lib/libzstd.dylib', ctypes.util.find_library('zstd')]
    for name in names:
        if not name:
            continue
        try:
            lib = ctypes.CDLL(name)
            lib.ZSTD_getFrameContentSize.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
            lib.ZSTD_getFrameContentSize.restype = ctypes.c_ulonglong
            lib.ZSTD_decompress.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t]
            lib.ZSTD_decompress.restype = ctypes.c_size_t
            lib.ZSTD_isError.argtypes = [ctypes.c_size_t]
            lib.ZSTD_isError.restype = ctypes.c_uint
            lib.ZSTD_getErrorName.argtypes = [ctypes.c_size_t]
            lib.ZSTD_getErrorName.restype = ctypes.c_char_p
            _library = lib
            return lib
        except (OSError, AttributeError):
            continue
    raise ZstdUnavailable('native zstd library unavailable')


def decompress(data: bytes, max_size: int) -> bytes:
    if not data or max_size < 0:
        raise ZstdError('invalid compressed frame or limit')
    lib = _load()
    src = ctypes.create_string_buffer(data)
    size = lib.ZSTD_getFrameContentSize(src, len(data))
    error, unknown = (1 << 64) - 2, (1 << 64) - 1
    if size == error:
        raise ZstdError('invalid compressed frame')
    if size != unknown and size > max_size:
        raise ZstdLimit('decompressed size exceeds limit')
    capacity = max_size if size == unknown else int(size)
    # ctypes.create_string_buffer(0) is allowed; provide one byte for a zero-sized result.
    dst = ctypes.create_string_buffer(max(capacity, 1))
    result = lib.ZSTD_decompress(dst, capacity, src, len(data))
    if lib.ZSTD_isError(result):
        name = lib.ZSTD_getErrorName(result).decode('ascii', 'replace')
        if 'Destination buffer is too small' in name:
            raise ZstdLimit('decompressed size exceeds limit')
        raise ZstdError('zstd decompression failed')
    if result > max_size:
        raise ZstdLimit('decompressed size exceeds limit')
    return dst.raw[:result]
