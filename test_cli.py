import unittest

from wxexport import UserError, parse_selection


class SelectionTests(unittest.TestCase):
    def test_numbers_ranges_and_all(self):
        self.assertEqual(parse_selection('1,3-5,5', 6), [0, 2, 3, 4])
        self.assertEqual(parse_selection('all', 3), [0, 1, 2])

    def test_reject_bad_range(self):
        for entry in ('', '0', '3-2', '1,', '1-10', '../../x'):
            with self.subTest(entry=entry), self.assertRaises(UserError):
                parse_selection(entry, 5)


if __name__ == '__main__':
    unittest.main()
