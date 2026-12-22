"""Milestone 1 check: the input file parses, and invalid values are rejected.

These tests cover ``rdt/config.py``: the exact format of section 10 (quotes around the
path, spaces inside ``dynamic message size``), the added keys, defaults, interactive input,
and clear errors for bad values.
"""

import tempfile
import unittest
from pathlib import Path

from rdt import config as cfg
from rdt.packet import MAX_PAYLOAD_BYTES

REPO_ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = REPO_ROOT / "examples"


class SectionTenFormatTest(unittest.TestCase):
    """The example file of the assignment must parse exactly as written."""

    def test_example_file_parses(self) -> None:
        """Load examples/section10.txt and check every value.

        How it works:
        1. The file is a verbatim copy of section 10.
        2. The path keeps no quotes and is resolved next to the config file.
        3. Keys missing from the file (loss_prob, delay_ms, seed) take their defaults.
        """
        config = cfg.load_config(EXAMPLES / "section10.txt")
        self.assertEqual(config.message, EXAMPLES / "input.txt")
        self.assertEqual(config.maximum_msg_size, 400)
        self.assertEqual(config.window_size, 4)
        self.assertEqual(config.timeout, 5.0)
        self.assertFalse(config.dynamic_message_size)
        self.assertEqual(config.cc, "cubic")
        self.assertEqual(config.loss_prob, 0.02)
        self.assertEqual(config.delay_ms, 50.0)
        cfg.validate_for_client(config)

    def test_no_loss_example_states_zero_loss(self) -> None:
        """The no-loss example must set loss_prob to 0, because the default is 0.02.

        How it works:
        1. Load the file and check loss_prob.
        """
        config = cfg.load_config(EXAMPLES / "no_loss.txt")
        self.assertEqual(config.loss_prob, 0.0)

    def test_added_keys_and_spacing(self) -> None:
        """Extra keys, odd spacing, upper case and comments are accepted.

        How it works:
        1. Parse a text with every added key, a comment line and irregular spaces.
        2. Check every parsed value.
        """
        text = """
        # comment line
        message: '/tmp/some file.txt'
        Dynamic   Message Size : true
        loss_prob:0.005
        delay_ms:20
        seed:-3
        drop_segments: 0, 5,5 ,9
        cc:COMPOUND
        timeout:0.25
        """
        config = cfg.parse_config_text(text)
        self.assertEqual(config.message, Path("/tmp/some file.txt"))
        self.assertTrue(config.dynamic_message_size)
        self.assertEqual(config.loss_prob, 0.005)
        self.assertEqual(config.delay_ms, 20.0)
        self.assertEqual(config.seed, -3)
        self.assertEqual(config.drop_segments, [0, 5, 5, 9])
        self.assertEqual(config.cc, "compound")
        self.assertEqual(config.timeout, 0.25)

    def test_windows_path_keeps_its_colon(self) -> None:
        """Only the first colon separates key and value, so C:\\ paths survive.

        How it works:
        1. Parse a message line with a drive letter and check the value.
        """
        config = cfg.parse_config_text('message:"C:\\data\\input.txt"')
        self.assertIn("C:\\data\\input.txt", str(config.message))


class InvalidValuesTest(unittest.TestCase):
    """Every invalid value must raise ConfigError with a message naming the key."""

    BAD_LINES = {
        "maximum_msg_size:0": "maximum_msg_size",
        "maximum_msg_size:abc": "maximum_msg_size",
        f"maximum_msg_size:{MAX_PAYLOAD_BYTES + 1}": "maximum_msg_size",
        "window_size:0": "window_size",
        "window_size:65": "window_size",
        "window_size:2.5": "window_size",
        "timeout:0": "timeout",
        "timeout:-1": "timeout",
        "timeout:nan": "timeout",
        "dynamic message size:maybe": "dynamic message size",
        "cc:reno": "cc",
        "loss_prob:0.5": "loss_prob",
        "loss_prob:-0.1": "loss_prob",
        "delay_ms:-5": "delay_ms",
        "seed:1.5": "seed",
        "drop_segments:1,x": "drop_segments",
        "drop_segments:-1": "drop_segments",
        'message:""': "message",
        "colour:blue": "unknown key",
        "no colon here": "key:value",
    }

    def test_each_bad_value_is_rejected(self) -> None:
        """Parse each bad line alone and check the error names the problem.

        How it works:
        1. ``subTest`` reports each line separately if it fails.
        2. ``assertRaises`` used with ``with`` captures the exception for inspection.
        """
        for line, expected_text in self.BAD_LINES.items():
            with self.subTest(line=line):
                with self.assertRaises(cfg.ConfigError) as caught:
                    cfg.parse_config_text(line, source="test.txt")
                self.assertIn(expected_text, str(caught.exception))
                self.assertIn("test.txt:1", str(caught.exception))

    def test_duplicate_key_is_rejected(self) -> None:
        """A key given twice is an error (which value was meant is unclear).

        How it works:
        1. Parse two window_size lines and expect ConfigError.
        """
        with self.assertRaises(cfg.ConfigError):
            cfg.parse_config_text("window_size:4\nwindow_size:8")

    def test_client_needs_existing_file(self) -> None:
        """validate_for_client rejects a missing message path and a missing file.

        How it works:
        1. A Config without message fails.
        2. A Config pointing to a file that does not exist fails.
        """
        with self.assertRaises(cfg.ConfigError):
            cfg.validate_for_client(cfg.Config())
        with self.assertRaises(cfg.ConfigError):
            cfg.validate_for_client(cfg.Config(message=Path("/no/such/file.txt")))

    def test_missing_config_file(self) -> None:
        """load_config gives a ConfigError, not a raw OSError, for a missing file.

        How it works:
        1. Load a path that does not exist.
        """
        with self.assertRaises(cfg.ConfigError):
            cfg.load_config("/no/such/config.txt")


class InteractiveInputTest(unittest.TestCase):
    """prompt_config asks again after an invalid answer and accepts defaults."""

    def test_server_prompts(self) -> None:
        """Answer the server prompts with one bad value, then good ones.

        How it works:
        1. ``answers`` is consumed one item per question by the fake ``ask`` function.
        2. "0" is invalid for maximum_msg_size, so the question is asked again.
        """
        answers = iter(["0", "200", "true"])
        shown: list[str] = []
        config = cfg.prompt_config("server", ask=lambda _prompt: next(answers), show=shown.append)
        self.assertEqual(config.maximum_msg_size, 200)
        self.assertTrue(config.dynamic_message_size)
        self.assertTrue(any("Invalid value" in line for line in shown))

    def test_client_prompts_with_defaults(self) -> None:
        """Give a file path, then press Enter for every other question.

        How it works:
        1. Create a temporary file to send.
        2. Empty answers keep the defaults.

        Syntax: ``lambda _prompt: next(answers)`` is a one-line function that ignores its
        argument and returns the next answer.
        """
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "f.txt"
            path.write_text("hello", encoding="utf-8")
            answers = iter([str(path)] + [""] * len(cfg.CLIENT_KEYS))
            config = cfg.prompt_config("client", ask=lambda _prompt: next(answers), show=lambda _t: None)
        self.assertEqual(config.message, path)
        self.assertEqual(config.window_size, cfg.DEFAULT_WINDOW)
        self.assertEqual(config.loss_prob, cfg.DEFAULT_LOSS_PROB)


if __name__ == "__main__":
    unittest.main()
