import unittest
from pathlib import Path

from apple_test_binary import select


def artifact(name="claude", kind="bin", test=True):
    return dict(reason="compiler-artifact", profile={"test": test},
                executable=__file__, target={"name": name, "kind": [kind]})


class AppleTestBinary(unittest.TestCase):
    def test_only_the_test_executable_is_selected(self):
        messages = [artifact(test=False), artifact(), {"reason": "build-finished"}]
        self.assertEqual(select(messages), Path(__file__).resolve())

    def test_missing_unexpected_or_multiple_tests_fail_closed(self):
        for messages in ([], [artifact(test=False)], [artifact("other")],
                         [artifact(kind="test")], [artifact(), artifact("extra", "test")]):
            with self.subTest(messages=messages), self.assertRaises(ValueError):
                select(messages)


if __name__ == "__main__":
    unittest.main()
