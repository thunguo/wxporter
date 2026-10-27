import subprocess
import unittest

from zstd_fallback import decompress, ZstdError, ZstdLimit


class SyntheticZstdTests(unittest.TestCase):
    def test_roundtrip_and_bound(self):
        payload = ('测试内容-' * 100).encode('utf-8')
        frame = subprocess.run(['zstd', '-q', '-c'], input=payload, capture_output=True, check=True).stdout
        self.assertEqual(decompress(frame, len(payload)), payload)
        with self.assertRaises(ZstdLimit):
            decompress(frame, len(payload) - 1)

    def test_invalid_frame_rejected(self):
        with self.assertRaises(ZstdError):
            decompress(b'not a zstd frame', 1024)


if __name__ == '__main__':
    unittest.main()
