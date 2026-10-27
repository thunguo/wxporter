"""Small type-preserving, read-only SQLCipher adapter for local snapshots."""
from __future__ import annotations

import ctypes
import ctypes.util
import os
from pathlib import Path
from typing import Any, Iterator, Sequence


class DatabaseError(RuntimeError):
    pass


def _load_library() -> ctypes.CDLL:
    candidates = [os.environ.get('WX_SQLCIPHER_LIBRARY'),
                  '/opt/homebrew/opt/sqlcipher/lib/libsqlcipher.dylib',
                  '/usr/local/opt/sqlcipher/lib/libsqlcipher.dylib',
                  ctypes.util.find_library('sqlcipher')]
    for name in candidates:
        if name:
            try:
                return ctypes.CDLL(name)
            except OSError:
                continue
    raise DatabaseError('SQLCipher library not found; set WX_SQLCIPHER_LIBRARY')


class Database:
    """Read rows with BLOB fidelity; key must never be logged or put in argv."""
    def __init__(self, path: Path | str, key: bytes, *, raw_key: bool = True):
        self.lib = _load_library()
        self._configure()
        self._db = ctypes.c_void_p()
        self._path = Path(path).resolve(strict=True)
        # SQLITE_OPEN_READONLY; do not use immutable=1 because it can omit WAL.
        rc = self.lib.sqlite3_open_v2(os.fsencode(self._path), ctypes.byref(self._db), 1, None)
        if rc:
            error = self._error('open', rc)
            self.close()
            raise error
        try:
            if raw_key:
                if len(key) != 32:
                    raise DatabaseError('raw database key must be 32 bytes')
                material = ("x'" + key.hex() + "'").encode('ascii')
            else:
                material = key
            key_buffer = ctypes.create_string_buffer(material)
            rc = self.lib.sqlite3_key(self._db, ctypes.cast(key_buffer, ctypes.c_void_p), len(material))
            if rc:
                raise self._error('key setup', rc)
            self.lib.sqlite3_busy_timeout(self._db, 5000)
            self.execute('PRAGMA cipher_compatibility=4')
            self.execute('PRAGMA query_only=ON')
            list(self.query('SELECT count(*) FROM sqlite_master'))
        except BaseException:
            self.close()
            raise

    def _configure(self):
        p, c = ctypes.c_void_p, ctypes.c_char_p
        functions = {
            'sqlite3_open_v2': ([c, ctypes.POINTER(p), ctypes.c_int, c], ctypes.c_int),
            'sqlite3_key': ([p, p, ctypes.c_int], ctypes.c_int),
            'sqlite3_busy_timeout': ([p, ctypes.c_int], ctypes.c_int),
            'sqlite3_prepare_v2': ([p, c, ctypes.c_int, ctypes.POINTER(p), ctypes.POINTER(c)], ctypes.c_int),
            'sqlite3_step': ([p], ctypes.c_int),
            'sqlite3_finalize': ([p], ctypes.c_int),
            'sqlite3_close': ([p], ctypes.c_int),
            'sqlite3_errmsg': ([p], c),
            'sqlite3_column_count': ([p], ctypes.c_int),
            'sqlite3_column_name': ([p, ctypes.c_int], c),
            'sqlite3_column_type': ([p, ctypes.c_int], ctypes.c_int),
            'sqlite3_column_int64': ([p, ctypes.c_int], ctypes.c_longlong),
            'sqlite3_column_double': ([p, ctypes.c_int], ctypes.c_double),
            'sqlite3_column_text': ([p, ctypes.c_int], p),
            'sqlite3_column_blob': ([p, ctypes.c_int], p),
            'sqlite3_column_bytes': ([p, ctypes.c_int], ctypes.c_int),
            'sqlite3_bind_parameter_count': ([p], ctypes.c_int),
            'sqlite3_bind_null': ([p, ctypes.c_int], ctypes.c_int),
            'sqlite3_bind_int64': ([p, ctypes.c_int, ctypes.c_longlong], ctypes.c_int),
            'sqlite3_bind_double': ([p, ctypes.c_int, ctypes.c_double], ctypes.c_int),
            'sqlite3_bind_text': ([p, ctypes.c_int, p, ctypes.c_int, p], ctypes.c_int),
            'sqlite3_bind_blob': ([p, ctypes.c_int, p, ctypes.c_int, p], ctypes.c_int),
        }
        for name, (args, result) in functions.items():
            fn = getattr(self.lib, name)
            fn.argtypes, fn.restype = args, result

    def _error(self, action: str, code: int) -> DatabaseError:
        message = self.lib.sqlite3_errmsg(self._db) if self._db else None
        # Never include SQL, bind values, database path or keys in errors.
        detail = message.decode('utf-8', 'replace') if message else 'unknown error'
        return DatabaseError(f'{action}: SQLCipher error {code}: {detail}')

    def query(self, sql: str, params: Sequence[Any] = ()) -> Iterator[dict[str, Any]]:
        if not self._db:
            raise DatabaseError('database is closed')
        stmt = ctypes.c_void_p()
        rc = self.lib.sqlite3_prepare_v2(self._db, sql.encode('utf-8'), -1, ctypes.byref(stmt), None)
        if rc:
            raise self._error('prepare', rc)
        buffers = []
        try:
            if self.lib.sqlite3_bind_parameter_count(stmt) != len(params):
                raise DatabaseError('parameter count mismatch')
            for index, value in enumerate(params, 1):
                if value is None:
                    rc = self.lib.sqlite3_bind_null(stmt, index)
                elif isinstance(value, bool) or isinstance(value, int):
                    rc = self.lib.sqlite3_bind_int64(stmt, index, value)
                elif isinstance(value, float):
                    rc = self.lib.sqlite3_bind_double(stmt, index, value)
                elif isinstance(value, (str, bytes)):
                    encoded = value.encode('utf-8') if isinstance(value, str) else value
                    buffer = ctypes.create_string_buffer(encoded)
                    buffers.append(buffer)
                    fn = self.lib.sqlite3_bind_text if isinstance(value, str) else self.lib.sqlite3_bind_blob
                    rc = fn(stmt, index, ctypes.cast(buffer, ctypes.c_void_p), len(encoded), None)
                else:
                    raise TypeError('unsupported SQL parameter type')
                if rc:
                    raise self._error('bind', rc)
            ncols = self.lib.sqlite3_column_count(stmt)
            names = [self.lib.sqlite3_column_name(stmt, i).decode('utf-8') for i in range(ncols)]
            while True:
                rc = self.lib.sqlite3_step(stmt)
                if rc == 101:
                    break
                if rc != 100:
                    raise self._error('query', rc)
                values = []
                for i in range(ncols):
                    kind = self.lib.sqlite3_column_type(stmt, i)
                    if kind == 5:
                        value = None
                    elif kind == 1:
                        value = self.lib.sqlite3_column_int64(stmt, i)
                    elif kind == 2:
                        value = self.lib.sqlite3_column_double(stmt, i)
                    elif kind in (3, 4):
                        pointer = (self.lib.sqlite3_column_text if kind == 3 else self.lib.sqlite3_column_blob)(stmt, i)
                        length = self.lib.sqlite3_column_bytes(stmt, i)
                        data = ctypes.string_at(pointer, length) if length else b''
                        value = data.decode('utf-8', 'strict') if kind == 3 else data
                    else:
                        raise DatabaseError('unknown SQLite value type')
                    values.append(value)
                yield dict(zip(names, values))
        finally:
            if stmt:
                self.lib.sqlite3_finalize(stmt)

    def execute(self, sql: str, params: Sequence[Any] = ()) -> None:
        for _ in self.query(sql, params):
            pass

    def close(self):
        if self._db:
            self.lib.sqlite3_close(self._db)
            self._db = ctypes.c_void_p()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
