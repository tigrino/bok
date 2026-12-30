"""Reads the part of YAML that configurations consist of, because Python's library cannot.

Mappings, lists, the flow style on one line, quoted and plain values. Everything else, such as
anchors and texts over several lines, is an error.
"""
import json
import re

NAME = re.compile(r"""("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s#"'\[\]{},&*!|>%@`-][^#"'\[\]{},]*?|-[^\s#"'\[\]{},]+)\s*:(?=\s|$)""")
QUOTED = re.compile(r""""(?:[^"\\]|\\.)*"|'(?:[^']|'')*'""")


def scalar(text):
    if text.startswith('"'):
        return json.loads(text)
    if text.startswith("'"):
        return text[1:-1].replace("''", "'")
    if text[:1] in tuple("&*!|>%@`"):
        raise ValueError(f"not supported: {text[:40]!r}")
    if text in ("", "~", "null"):
        return None
    if text in ("true", "false"):
        return text == "true"
    return int(text) if re.fullmatch(r"-?(0|[1-9]\d*)", text) else text


def _flow(text, at):
    """A value in flow style. Returns it and the position behind it."""
    def space(at):
        while at < len(text) and text[at] in " \t":
            at += 1
        return at
    at = space(at)
    if text[at:at + 1] in ("[", "{"):
        end, out = {"[": "]", "{": "}"}[text[at]], [] if text[at] == "[" else {}
        at = space(at + 1)
        while text[at] != end:
            value, at = _flow(text, at)
            at = space(at)
            if end == "}":
                if text[at] != ":":
                    raise ValueError(f"a name without a value: {text!r}")
                out[value], at = _flow(text, at + 1)
                at = space(at)
            else:
                out.append(value)
            if text[at] == ",":
                at = space(at + 1)
            elif text[at] != end:
                raise ValueError(f"unexpected {text[at]!r} in {text!r}")
        return out, at + 1
    m = QUOTED.match(text, at) or re.compile(r"(?:[^,\[\]{}:]|:(?![\s,\[\]{}]))*").match(text, at)
    return scalar(m[0].strip()), m.end()


def _value(text):
    if text[:1] in ("[", "{"):
        value, at = _flow(text, 0)
        if text[at:].strip():
            raise ValueError(f"text behind a value: {text!r}")
        return value
    return scalar(text)


def _strip(line):
    """Without a comment and spaces at the end."""
    at = 0
    while at < len(line):
        m = QUOTED.match(line, at) if line[at] in "\"'" and (at == 0 or line[at - 1] in " \t[{,") else None
        if m:
            at = m.end()
        elif line[at] == "#" and (at == 0 or line[at - 1] in " \t"):
            return line[:at].rstrip()
        else:
            at += 1
    return line.rstrip()


def load(text):
    lines = [(len(s) - len(s.lstrip(" ")), s.lstrip(" ")) for s in map(_strip, text.splitlines()) if s and s != "---"]

    def block(indent):
        first = lines[0]
        if first[1] == "-" or first[1].startswith("- "):
            out = []
            while lines and lines[0][0] == indent and (lines[0][1] == "-" or lines[0][1].startswith("- ")):
                rest = lines[0][1][1:]
                inner = indent + 1 + len(rest) - len(rest.lstrip())
                if not rest.strip():
                    lines.pop(0)
                    out.append(block(lines[0][0]) if lines and lines[0][0] > indent else None)
                elif rest.lstrip().startswith("- ") or NAME.match(rest.lstrip()):
                    lines[0] = (inner, rest.lstrip())
                    out.append(block(inner))
                else:
                    lines.pop(0)
                    out.append(_value(rest.strip()))
            return out
        if not NAME.match(first[1]):
            lines.pop(0)
            return _value(first[1])
        out = {}
        while lines and lines[0][0] == indent and (m := NAME.match(lines[0][1])):
            name, rest = scalar(m[1]), lines.pop(0)[1][m.end():].strip()
            if name in out:
                raise ValueError(f"{name!r} appears twice")
            if rest:
                out[name] = _value(rest)
            elif lines and (lines[0][0] > indent or lines[0][0] == indent and re.match(r"-( |$)", lines[0][1])):
                out[name] = block(lines[0][0])
            else:
                out[name] = None
        return out
    if not lines:
        return None
    value = block(lines[0][0])
    if lines:
        raise ValueError(f"unexpected line: {lines[0][1]!r}")
    return value
