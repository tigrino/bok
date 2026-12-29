"""Reads the content of a QR code from its modules, for drawings without damage.

It does not use the error correction, so a single wrong module makes the result wrong. This is
what a test wants. From ISO/IEC 18004, for the levels L and M.
"""
ALPHANUMERIC = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
# Per level, for the versions 1 to 40: words for error correction in each block, and blocks.
WORDS = {
    "L": (7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28,
          28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30),
    "M": (10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26,
          26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28)}
BLOCKS = {
    "L": (1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8,
          8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25),
    "M": (1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16,
          17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49)}
MASKS = (lambda y, x: (y + x) % 2, lambda y, x: y % 2, lambda y, x: x % 3, lambda y, x: (y + x) % 3,
         lambda y, x: (y // 2 + x // 3) % 2, lambda y, x: y * x % 2 + y * x % 3,
         lambda y, x: (y * x % 2 + y * x % 3) % 2, lambda y, x: ((y + x) % 2 + y * x % 3) % 2)


def alignment(version):
    if version == 1:
        return []
    count, size = version // 7 + 2, version * 4 + 17
    step = 26 if version == 32 else (version * 4 + count * 2 + 1) // (count * 2 - 2) * 2
    return [6] + [size - 7 - i * step for i in reversed(range(count - 1))]


def _reserved(version):
    """The modules that contain no data."""
    size, out = version * 4 + 17, set()
    for y in range(size):
        out |= {(y, 6), (6, y)}
    for top, left in ((0, 0), (0, size - 8), (size - 8, 0)):
        out |= {(y, x) for y in range(top, top + 8) for x in range(left, left + 8)}
    for i in range(9):
        out |= {(8, i), (i, 8)}
    for i in range(8):
        out |= {(8, size - 1 - i), (size - 1 - i, 8)}
    places = alignment(version)
    for y in places:
        for x in places:
            if (y, x) not in ((6, 6), (6, size - 7), (size - 7, 6)):
                out |= {(y + i, x + j) for i in range(-2, 3) for j in range(-2, 3)}
    if version >= 7:
        out |= {p for i in range(6) for j in range(3) for p in ((i, size - 11 + j), (size - 11 + j, i))}
    return out


def decode(grid):
    """grid contains rows of true for black, without the margin. Returns level and content."""
    size = len(grid)
    version = (size - 17) // 4
    if (size - 17) % 4 or not 1 <= version <= 40 or any(len(r) != size for r in grid):
        raise ValueError(f"no QR code has {size} modules")
    info = 0
    for y, x in [(8, i) for i in (0, 1, 2, 3, 4, 5, 7, 8)] + [(i, 8) for i in (7, 5, 4, 3, 2, 1, 0)]:
        info = info << 1 | bool(grid[y][x])
    info ^= 0b101010000010010
    level, mask = {1: "L", 0: "M"}.get(info >> 13), MASKS[info >> 10 & 7]
    if not level:
        raise ValueError("neither level L nor M")
    reserved, bits = _reserved(version), []
    x, up = size - 1, True
    while x > 0:
        if x == 6:
            x -= 1
        for y in range(size - 1, -1, -1) if up else range(size):
            for c in (x, x - 1):
                if (y, c) not in reserved:
                    bits.append(bool(grid[y][c]) ^ (not mask(y, c)))
        x, up = x - 2, not up
    words = [int("".join("01"[b] for b in bits[i:i + 8]), 2) for i in range(0, len(bits) - 7, 8)]
    blocks, check = BLOCKS[level][version - 1], WORDS[level][version - 1]
    short, long = len(words) // blocks - check, len(words) % blocks
    data, at = [[] for _ in range(blocks)], 0
    for i in range(short + 1):
        for b in range(blocks):
            if i < short or b >= blocks - long:
                data[b].append(words[at])
                at += 1
    stream = "".join(f"{w:08b}" for b in data for w in b)
    out, at, group = b"", 0, (version >= 10) + (version >= 27)

    def take(n):
        nonlocal at
        at += n
        return int(stream[at - n:at] or "0", 2)
    while at + 4 <= len(stream) and (mode := take(4)):
        if mode == 4:
            n = take(8 if group == 0 else 16)
            out += bytes(take(8) for _ in range(n))
        elif mode == 1:
            n = take((10, 12, 14)[group])
            for left in range(n, 0, -3):
                digits = min(left, 3)
                out += f"{take((4, 7, 10)[digits - 1]):0{digits}}".encode()
        elif mode == 2:
            n = take((9, 11, 13)[group])
            for left in range(n, 0, -2):
                v = take(11 if left > 1 else 6)
                out += ((ALPHANUMERIC[v // 45] if left > 1 else "") + ALPHANUMERIC[v % 45]).encode()
        else:
            raise ValueError(f"mode {mode}")
    return level, out.decode()


def from_half_blocks(lines):
    """Modules from lines of half blocks, whatever colour stands for black, without the margin."""
    rows = [[c in half for c in line] for line in lines for half in ("\u2580\u2588", "\u2584\u2588")]
    margin = rows[0][0]
    rows = [[c != margin for c in row] for row in rows]
    used = [y for y, row in enumerate(rows) if any(row)]
    columns = [x for x in range(len(rows[0])) if any(row[x] for row in rows)]
    return [row[columns[0]:columns[-1] + 1] for row in rows[used[0]:used[-1] + 1]]
