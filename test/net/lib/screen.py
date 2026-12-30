"""A small terminal: shows what a program has drawn, and the QR codes in it.

It knows the sequences that such a program needs and collects all others in unknown.
"""
import re
import time
from dataclasses import dataclass

BLOCKS = " \u2580\u2584\u2588"
TOKEN = re.compile(r"\x1b\[([?>=]?)([\d;:]*)([@-~])|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()][0-9A-Z]|\x1b[=>78cDEM]|[^\x1b]")
# Only fixed colours, the first 16 depend on the settings of the terminal.
DARK, LIGHT = {"5;16", "2;0;0;0"}, {"5;231", "2;255;255;255"}
EMPTY = (" ", None, None)


@dataclass
class Frame:
    """What the alternate screen showed before the next drawing began."""
    cells: list
    time: float

    @property
    def lines(self):
        return ["".join(c[0] for c in row) for row in self.cells]

    def modules(self, columns, rows, top=0):
        """The half blocks at the upper left as rows of true for black, by their colours."""
        out = []
        for row in self.cells[top:top + rows]:
            halves = [[], []]
            for char, front, back in row[:columns]:
                if char not in BLOCKS or {front, back} - DARK - LIGHT:
                    raise ValueError(f"not a half block in black and white: {char!r}, {front}, {back}")
                kind = BLOCKS.index(char)
                halves[0].append((front if kind & 1 else back) in DARK)
                halves[1].append((front if kind & 2 else back) in DARK)
            out += halves
        return out


class Screen:
    def __init__(self, columns, rows):
        self.columns, self.rows = columns, rows
        self.cells, self.other = self._blank(), self._blank()
        self.alternate, self.cursor, self.rest = False, True, ""
        self.x = self.y = 0
        self.saved, self.front, self.back = (0, 0), None, None
        self.frames, self.drawn = [], False
        self.exposed = []       # for each time that a screen was cleared or left: were there blocks on it
        self.scrolled = {False: [], True: []}   # lines that left the normal and the alternate screen at the top
        self.unknown = set()

    def _blank(self):
        return [[EMPTY] * self.columns for _ in range(self.rows)]

    @property
    def lines(self):
        return ["".join(c[0] for c in row).rstrip() for row in self.cells]

    @property
    def blocks(self):
        """Whether anything of a QR code can be seen."""
        return any(c[0] in BLOCKS[1:] for row in self.cells for c in row)

    def resize(self, columns, rows):
        self.columns, self.rows = columns, rows
        for cells in (self.cells, self.other):
            cells[:] = [(row + [EMPTY] * columns)[:columns] for row in cells[:rows]]
            cells += [[EMPTY] * columns for _ in range(rows - len(cells))]
        self.x, self.y = min(self.x, columns - 1), min(self.y, rows - 1)

    def feed(self, text):
        text, at = self.rest + text, 0
        while at < len(text):
            m = TOKEN.match(text, at)
            if not m:
                if len(text) - at > 100:
                    raise ValueError(f"not a sequence of a terminal: {text[at:at + 40]!r}")
                break
            at = m.end()
            if m[3]:
                self._sequence(m[1], m[2], m[3])
            elif len(m[0]) > 1:
                self.unknown.add(m[0])
            else:
                self._char(m[0])
        self.rest = text[at:]

    def _char(self, c):
        if c == "\r":
            self.x = 0
        elif c == "\n":
            self._down()
        elif c == "\b":
            self.x = max(0, min(self.x, self.columns - 1) - 1)
        elif c == "\t":
            self.x = min(self.columns - 1, self.x // 8 * 8 + 8)
        elif c >= " " and c != "\x7f":
            if self.x >= self.columns:
                self.x = 0
                self._down()
            self.cells[self.y][self.x] = (c, self.front, self.back)
            self.x, self.drawn = self.x + 1, True

    def _down(self):
        if self.y < self.rows - 1:
            self.y += 1
        else:
            self.scrolled[self.alternate].append("".join(c[0] for c in self.cells.pop(0)).rstrip())
            self.cells.append([EMPTY] * self.columns)

    def _sequence(self, mark, numbers, kind):
        n = [int(x or 0) for x in numbers.replace(":", ";").split(";")]
        one = max(n[0], 1)
        if mark == "?" and kind in "hl":
            for x in n:
                if x == 1049 and (kind == "h") != self.alternate:
                    self._switch()
                elif x == 25:
                    self.cursor = kind == "h"
                elif x not in (1049, 2004):
                    self.unknown.add(f"?{x}{kind}")
        elif mark:
            self.unknown.add(mark + numbers + kind)
        elif kind in "Hf":
            self.y, self.x = min(one, self.rows) - 1, min(max((n + [1])[1], 1), self.columns) - 1
            if (self.y, self.x) == (0, 0):
                self._snapshot()
        elif kind in "ABCD":
            self.y = min(max(self.y + {"A": -one, "B": one}.get(kind, 0), 0), self.rows - 1)
            self.x = min(max(self.x + {"D": -one, "C": one}.get(kind, 0), 0), self.columns - 1)
        elif kind == "G":
            self.x = min(one, self.columns) - 1
        elif kind == "d":
            self.y = min(one, self.rows) - 1
        elif kind in "JK":
            self._clear(kind, n[0])
        elif kind == "m":
            self._colours(n)
        else:
            self.unknown.add(numbers + kind)

    def _snapshot(self):
        if self.alternate and self.drawn and self.blocks:
            self.frames.append(Frame([list(row) for row in self.cells], time.monotonic()))
        self.drawn = False

    def _switch(self):
        self._snapshot()
        if self.alternate:
            self.exposed.append(self.blocks)
        self.cells, self.other, self.alternate = self.other, self.cells, not self.alternate
        if self.alternate:
            self.saved, self.cells[:] = (self.x, self.y), self._blank()
        else:
            self.x, self.y = self.saved

    def _clear(self, kind, how):
        if kind == "J":
            self._snapshot()
            self.exposed.append(self.blocks)
        x = min(self.x, self.columns - 1)
        for y, row in enumerate(self.cells):
            if kind == "J" and (how >= 2 or (y > self.y if how == 0 else y < self.y)):
                row[:] = [EMPTY] * self.columns
            elif y == self.y:
                start, end = {0: (x, self.columns), 1: (0, x + 1), 2: (0, self.columns)}.get(how, (0, 0))
                row[start:end] = [EMPTY] * (end - start)

    def _colours(self, n):
        while n:
            code, n = n[0], n[1:]
            if code in (38, 48):
                size = 4 if n and n[0] == 2 else 2
                colour, n = ";".join(map(str, n[:size])), n[size:]
            elif code == 0:
                self.front = self.back = None
                continue
            elif 30 <= code <= 49 or 90 <= code <= 107:
                colour = None if code in (39, 49) else f"theme {code % 10}"
            elif code == 7:
                self.front, self.back = self.back, self.front
                continue
            else:
                continue
            if code < 40 or 90 <= code < 98:
                self.front = colour
            else:
                self.back = colour
