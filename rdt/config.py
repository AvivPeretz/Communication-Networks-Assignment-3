"""Configuration: read the input file (or ask the user) and validate every value.

Responsibility:
    Turn the text format of the assignment (section 10) into a validated ``Config``
    object, and reject invalid values with a clear message. The same per-key parsers are
    used for the file and for interactive input, so both paths accept exactly the same values.

How it fits in the system:
    ``client.py`` and ``server.py`` call ``load_config(path)`` when given ``--config``, or
    ``prompt_config(role)`` otherwise. Both programs read the same file format; each one
    uses only its own keys. The maximum message size and the dynamic flag belong to the
    server: the client never reads them, it learns the size from the server's SYN-ACK.

File format: one ``key:value`` per line, for example::

    message:"./input.txt"
    maximum_msg_size:400
    window_size:4
    timeout:5
    dynamic message size:False
    cc:cubic
    loss_prob:0.02
    delay_ms:50
    seed:7
    drop_segments:3,5,5

Blank lines and lines starting with ``#`` are ignored. Keys are case-insensitive and runs of
spaces inside a key count as one space (so ``dynamic message size`` works as written).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from rdt.packet import MAX_PAYLOAD_BYTES

# ---------------------------------------------------------------------------
# Keys as they appear in the input file.
# ---------------------------------------------------------------------------
KEY_MESSAGE = "message"
KEY_MAX_SIZE = "maximum_msg_size"
KEY_WINDOW = "window_size"
KEY_TIMEOUT = "timeout"
KEY_DYNAMIC = "dynamic message size"
KEY_CC = "cc"
KEY_LOSS = "loss_prob"
KEY_DELAY = "delay_ms"
KEY_SEED = "seed"
KEY_DROP = "drop_segments"

# Which keys each program uses. The other keys are allowed in the file and ignored,
# so one file can drive both the client and the server.
CLIENT_KEYS = (KEY_MESSAGE, KEY_WINDOW, KEY_TIMEOUT, KEY_CC, KEY_LOSS, KEY_DELAY, KEY_SEED, KEY_DROP)
SERVER_KEYS = (KEY_MAX_SIZE, KEY_DYNAMIC)

# ---------------------------------------------------------------------------
# Limits and defaults.
# ---------------------------------------------------------------------------
# The receive window (rwnd) the server advertises, in segments. The assignment asks to
# limit it to 64 packets. A window_size above it could never be used, so it is rejected.
RECEIVE_WINDOW_SEGMENTS = 64
MIN_WINDOW = 1
MAX_WINDOW = RECEIVE_WINDOW_SEGMENTS

MIN_TIMEOUT_SECONDS = 0.01  # shorter than this is below the timer's real precision
MAX_TIMEOUT_SECONDS = 60.0
MIN_LOSS_PROB = 0.0
MAX_LOSS_PROB = 0.1          # range given in section 11.1
MIN_DELAY_MS = 0.0
MAX_DELAY_MS = 10_000.0
CC_CHOICES = ("cubic", "compound")

# Defaults: the values of the example in section 10, and the table of section 11.1.
DEFAULT_MAX_SIZE = 400
DEFAULT_WINDOW = 4
DEFAULT_TIMEOUT = 5.0
DEFAULT_DYNAMIC = False
DEFAULT_CC = "cubic"
DEFAULT_LOSS_PROB = 0.02
DEFAULT_DELAY_MS = 50.0
DEFAULT_SEED = 0             # not stated in the assignment; a fixed value keeps runs repeatable

TRUE_WORDS = ("true", "yes", "1")
FALSE_WORDS = ("false", "no", "0")


class ConfigError(ValueError):
    """Raised for any invalid configuration value, with a message meant for the user."""


@dataclass
class Config:
    """All settings of one run, already validated.

    How it works:
    1. Every attribute starts at the default of its key, so a file may leave keys out.
    2. ``message`` is None until a path is given (only the client needs it).
    3. ``drop_segments`` lists segment numbers to drop on purpose (controlled loss);
       a number listed twice is dropped on its first two transmissions.

    Syntax: ``@dataclass`` generates ``__init__`` from the annotated attributes.
    ``field(default_factory=list)`` gives each Config its own new list.
    """

    message: Path | None = None
    maximum_msg_size: int = DEFAULT_MAX_SIZE
    window_size: int = DEFAULT_WINDOW
    timeout: float = DEFAULT_TIMEOUT
    dynamic_message_size: bool = DEFAULT_DYNAMIC
    cc: str = DEFAULT_CC
    loss_prob: float = DEFAULT_LOSS_PROB
    delay_ms: float = DEFAULT_DELAY_MS
    seed: int = DEFAULT_SEED
    drop_segments: list[int] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Parsers for single values. Each takes the raw text and returns the typed value,
# or raises ConfigError with a message that names the key and the allowed range.
# ---------------------------------------------------------------------------
def parse_message(text: str) -> str:
    """Return the file path of the ``message`` key, without surrounding quotes.

    How it works:
    1. Strip spaces, then one pair of matching quotes ("..." or '...') if present,
       because section 10 writes the path as ``message:"./input.txt"``.
    2. An empty path is an error.

    Syntax: ``text[0] == text[-1]`` compares the first and last characters;
    ``text[1:-1]`` is the text without them (slicing).
    """
    value = text.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        value = value[1:-1].strip()
    if not value:
        raise ConfigError(f"{KEY_MESSAGE}: the file path is empty")
    return value


def parse_int_in_range(key: str, text: str, low: int, high: int) -> int:
    """Parse an integer and check that ``low <= value <= high``.

    How it works:
    1. ``int()`` rejects text such as "4.5" or "four"; we turn its error into a ConfigError.
    2. Check the range and name the key in the message.
    """
    try:
        value = int(text.strip())
    except ValueError:
        raise ConfigError(f"{key}: expected a whole number, got {text.strip()!r}") from None
    if not low <= value <= high:
        raise ConfigError(f"{key}: must be between {low} and {high}, got {value}")
    return value


def parse_float_in_range(key: str, text: str, low: float, high: float) -> float:
    """Parse a number (int or decimal) and check that ``low <= value <= high``.

    How it works:
    1. ``float()`` accepts "5" and "0.25"; anything else becomes a ConfigError.
    2. "nan" and "inf" are rejected because they fail the range check
       (every comparison with nan is False).
    """
    try:
        value = float(text.strip())
    except ValueError:
        raise ConfigError(f"{key}: expected a number, got {text.strip()!r}") from None
    if not low <= value <= high:
        raise ConfigError(f"{key}: must be between {low:g} and {high:g}, got {text.strip()}")
    return value


def parse_timeout(text: str) -> float:
    """Parse ``timeout``: the retransmission timeout in seconds.

    How it works:
    1. Same as any number in a range, with a minimum above zero, because a zero
       timeout would retransmit without waiting for any ACK.
    """
    return parse_float_in_range(KEY_TIMEOUT, text, MIN_TIMEOUT_SECONDS, MAX_TIMEOUT_SECONDS)


def parse_bool(key: str, text: str) -> bool:
    """Parse True/False (also true/false, yes/no, 1/0; case-insensitive).

    How it works:
    1. Lower-case the text and compare it with the accepted words.
    """
    word = text.strip().lower()
    if word in TRUE_WORDS:
        return True
    if word in FALSE_WORDS:
        return False
    raise ConfigError(f"{key}: expected True or False, got {text.strip()!r}")


def parse_cc(text: str) -> str:
    """Parse ``cc``: the congestion control algorithm, "cubic" or "compound".

    How it works:
    1. Lower-case and compare with the two supported names.
    """
    name = text.strip().lower()
    if name not in CC_CHOICES:
        raise ConfigError(f"{KEY_CC}: must be one of {', '.join(CC_CHOICES)}, got {text.strip()!r}")
    return name


def parse_seed(text: str) -> int:
    """Parse ``seed``: any whole number, used to seed the emulation's random generator.

    How it works:
    1. ``int()`` accepts negative numbers too; Python's random generator takes any int.
    """
    try:
        return int(text.strip())
    except ValueError:
        raise ConfigError(f"{KEY_SEED}: expected a whole number, got {text.strip()!r}") from None


def parse_drop_segments(text: str) -> list[int]:
    """Parse ``drop_segments``: comma-separated segment numbers to drop on purpose.

    How it works:
    1. An empty value means "drop nothing".
    2. Split on commas; every item must be a whole number >= 0.
    3. Repeats are kept: "5,5" drops segment 5 on its first two transmissions.

    Syntax: ``[expr for item in iterable if cond]`` is a list comprehension: it builds a
    list from every item that passes the condition.
    """
    items = [item.strip() for item in text.split(",") if item.strip()]
    result = []
    for item in items:
        try:
            number = int(item)
        except ValueError:
            raise ConfigError(f"{KEY_DROP}: {item!r} is not a segment number") from None
        if number < 0:
            raise ConfigError(f"{KEY_DROP}: segment numbers start at 0, got {number}")
        result.append(number)
    return result


def normalize_key(raw_key: str) -> str:
    """Return the key in canonical form: lower case, single spaces, no outer spaces.

    How it works:
    1. ``split()`` with no argument splits on any run of whitespace and drops empty parts.
    2. ``" ".join(...)`` glues the words back with exactly one space.
    """
    return " ".join(raw_key.lower().split())


def apply_value(config: Config, key: str, raw_value: str, base_dir: Path) -> None:
    """Parse ``raw_value`` for ``key`` and store it in ``config``.

    How it works:
    1. Pick the parser of the key and call it (it raises ConfigError if invalid).
    2. A relative message path is resolved against ``base_dir``: the folder of the
       config file, or the current folder for interactive input.
    3. Store the typed value in the matching attribute.
    """
    if key == KEY_MESSAGE:
        path = Path(parse_message(raw_value))
        config.message = path if path.is_absolute() else (base_dir / path)
    elif key == KEY_MAX_SIZE:
        config.maximum_msg_size = parse_int_in_range(KEY_MAX_SIZE, raw_value, 1, MAX_PAYLOAD_BYTES)
    elif key == KEY_WINDOW:
        config.window_size = parse_int_in_range(KEY_WINDOW, raw_value, MIN_WINDOW, MAX_WINDOW)
    elif key == KEY_TIMEOUT:
        config.timeout = parse_timeout(raw_value)
    elif key == KEY_DYNAMIC:
        config.dynamic_message_size = parse_bool(KEY_DYNAMIC, raw_value)
    elif key == KEY_CC:
        config.cc = parse_cc(raw_value)
    elif key == KEY_LOSS:
        config.loss_prob = parse_float_in_range(KEY_LOSS, raw_value, MIN_LOSS_PROB, MAX_LOSS_PROB)
    elif key == KEY_DELAY:
        config.delay_ms = parse_float_in_range(KEY_DELAY, raw_value, MIN_DELAY_MS, MAX_DELAY_MS)
    elif key == KEY_SEED:
        config.seed = parse_seed(raw_value)
    elif key == KEY_DROP:
        config.drop_segments = parse_drop_segments(raw_value)
    else:
        allowed = ", ".join(CLIENT_KEYS + SERVER_KEYS)
        raise ConfigError(f"unknown key {key!r}; allowed keys: {allowed}")


def parse_config_text(text: str, base_dir: Path = Path("."), source: str = "<text>") -> Config:
    """Parse the whole text of an input file and return a validated Config.

    How it works:
    1. Go over the lines; skip blank lines and ``#`` comments.
    2. Split each line at the FIRST colon: the key is before it, the value after it.
       (Only the first colon counts, so a Windows path like C:\\x keeps its colon.)
    3. Reject unknown keys and keys given twice; parse the value with ``apply_value``.
    4. Prefix every error with the file name and line number.

    Syntax: ``enumerate(lines, start=1)`` yields (line_number, line) pairs counted from 1.
    ``str.partition(":")`` returns (before, ":", after) split at the first colon.
    """
    config = Config()
    seen: set[str] = set()
    for line_number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        raw_key, colon, raw_value = stripped.partition(":")
        if not colon:
            raise ConfigError(f"{source}:{line_number}: expected 'key:value', got {stripped!r}")
        key = normalize_key(raw_key)
        if key in seen:
            raise ConfigError(f"{source}:{line_number}: key {key!r} is given more than once")
        seen.add(key)
        try:
            apply_value(config, key, raw_value, base_dir)
        except ConfigError as error:
            raise ConfigError(f"{source}:{line_number}: {error}") from None
    return config


def load_config(path: str | Path) -> Config:
    """Read and parse an input file.

    How it works:
    1. Read the file as UTF-8; "utf-8-sig" also drops the invisible byte-order mark that
       some Windows editors put at the start of a file.
    2. Parse it with ``parse_config_text``; relative message paths are resolved against
       the folder that contains the config file.
    """
    config_path = Path(path)
    try:
        text = config_path.read_text(encoding="utf-8-sig")
    except OSError as error:
        raise ConfigError(f"cannot read config file {config_path}: {error.strerror}") from None
    return parse_config_text(text, base_dir=config_path.resolve().parent, source=str(config_path))


def validate_for_client(config: Config) -> None:
    """Check what only the client needs: a ``message`` path that names a readable file.

    How it works:
    1. The path must be set (the server ignores it, so it is optional in general).
    2. It must exist and be a regular file.
    """
    if config.message is None:
        raise ConfigError(f"{KEY_MESSAGE}: the client needs the path of the file to send")
    if not config.message.is_file():
        raise ConfigError(f"{KEY_MESSAGE}: file not found: {config.message}")


# ---------------------------------------------------------------------------
# Interactive input
# ---------------------------------------------------------------------------
def prompt_config(role: str, ask: Callable[[str], str] = input,
                  show: Callable[[str], None] = print) -> Config:
    """Ask the user for every key the given role needs and return a validated Config.

    How it works:
    1. Choose the keys of the role ("client" or "server").
    2. For each key, show its current default; an empty answer keeps the default.
    3. Parse the answer with the same ``apply_value`` used for files; on an error, show the
       message and ask the same question again.

    Syntax: ``Callable[[str], str]`` is the type of a function that takes a str and returns
    a str. Passing ``ask`` and ``show`` as parameters lets the tests replace the keyboard
    and the screen with fake functions.
    """
    config = Config()
    keys = CLIENT_KEYS if role == "client" else SERVER_KEYS
    show(f"Interactive {role} configuration. Press Enter to keep the value in brackets.")
    for key in keys:
        while True:
            default = _default_text(config, key)
            answer = ask(f"  {key} [{default}]: ").strip()
            if not answer:
                if key == KEY_MESSAGE:
                    show("  The client needs a file to send.")
                    continue
                break
            try:
                apply_value(config, key, answer, Path.cwd())
                if role == "client" and key == KEY_MESSAGE:
                    validate_for_client(config)
                break
            except ConfigError as error:
                show(f"  Invalid value: {error}")
    return config


def _default_text(config: Config, key: str) -> str:
    """Return the current value of ``key`` as the text shown in an interactive prompt.

    How it works:
    1. Map the key to its attribute and format it the way the file format writes it.
    """
    values = {
        KEY_MESSAGE: str(config.message) if config.message else "",
        KEY_MAX_SIZE: str(config.maximum_msg_size),
        KEY_WINDOW: str(config.window_size),
        KEY_TIMEOUT: f"{config.timeout:g}",
        KEY_DYNAMIC: str(config.dynamic_message_size),
        KEY_CC: config.cc,
        KEY_LOSS: f"{config.loss_prob:g}",
        KEY_DELAY: f"{config.delay_ms:g}",
        KEY_SEED: str(config.seed),
        KEY_DROP: ",".join(str(seq) for seq in config.drop_segments),
    }
    return values[key]


def describe(config: Config) -> dict[str, object]:
    """Return the configuration as a plain dict, for the log.

    How it works:
    1. Copy every attribute; the message Path becomes a string so JSON can hold it.
    """
    return {
        "message": str(config.message) if config.message else None,
        "maximum_msg_size": config.maximum_msg_size,
        "window_size": config.window_size,
        "timeout": config.timeout,
        "dynamic_message_size": config.dynamic_message_size,
        "cc": config.cc,
        "loss_prob": config.loss_prob,
        "delay_ms": config.delay_ms,
        "seed": config.seed,
        "drop_segments": list(config.drop_segments),
    }
