#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Generate the static Rust set from the pinned emoji-regex package on Python 3.11."""

import argparse
import hashlib
from pathlib import Path
import re
from re import _constants as tokens, _parser as parser

PATTERN_SHA256 = "557dcc678161aac912a3a1db1a464b6062f706303b4622689f2d6a1350fb049a"
LICENSE_SHA256 = "483acb265f182907d1caf6cff9c16c96f31325ed23792832cc5d8b12d5f88c8a"


def exact_bytes(path, expected):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError(f"Unexpected pinned package checksum for {path.name}")
    return data


def expand(sequence):
    words = {""}
    for kind, value in sequence:
        if kind == tokens.LITERAL:
            suffixes = {chr(value)}
        elif kind == tokens.IN:
            suffixes = set()
            for item, item_value in value:
                if item == tokens.LITERAL:
                    suffixes.add(chr(item_value))
                elif item == tokens.RANGE:
                    suffixes.update(map(chr, range(item_value[0], item_value[1] + 1)))
                else:
                    raise ValueError(f"Unsupported pinned character class {item}")
        elif kind == tokens.BRANCH:
            suffixes = set().union(*(expand(branch) for branch in value[1]))
        elif kind == tokens.SUBPATTERN:
            suffixes = expand(value[3])
        elif kind == tokens.MAX_REPEAT and value[:2] == (0, 1):
            suffixes = expand(value[2]) | {""}
        else:
            raise ValueError(f"Unsupported pinned regex token {kind}")
        words = {prefix + suffix for prefix in words for suffix in suffixes}
    return words


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("package", type=Path)
    args.add_argument("destination", type=Path)
    config = args.parse_args()
    source = exact_bytes(config.package / "index.mjs", PATTERN_SHA256).decode("ascii")
    license_text = exact_bytes(config.package / "LICENSE-MIT.txt", LICENSE_SHA256)
    pattern = re.search(r"return /(.*)/g;", source)[1]
    regex = re.compile(pattern, re.ASCII)
    words = {
        value.encode("utf-16-le", "surrogatepass").decode("utf-16-le")
        for value in expand(parser.parse(pattern, re.ASCII))
        if regex.match(value)[0] == value
    }
    # The pinned API additionally accepts an individual regional indicator.
    words.update(map(chr, range(0x1F1E6, 0x1F200)))
    lines = [
        "// Generated from emoji-regex 11.0.0. See emoji-regex-LICENSE-MIT.txt.",
        "// Regenerate with scripts/reference/build_emoji_reaction_catalog.py.",
        "&[",
    ]
    for value in sorted(words):
        escaped = "".join(r"\u{%x}" % ord(codepoint) for codepoint in value)
        lines.append(f'    "{escaped}",')
    lines.extend(("]", ""))
    (config.destination / "emoji_catalog.rs").write_text(
        "\n".join(lines), encoding="ascii", newline="\n"
    )
    (config.destination / "emoji-regex-LICENSE-MIT.txt").write_bytes(license_text)
    print(f"Generated {len(words)} Unicode emoji sequences.")


if __name__ == "__main__":
    main()
