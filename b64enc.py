#!/usr/bin/env python3
"""b64enc.py - Base64 encoder for any binary file (RFC 4648, no libraries).

Usage: python3 b64enc.py input.bin output.txt [--urlsafe] [--wrap N]
Reads raw bytes, writes Base64 text (wrapped at 76 columns by default; --wrap 0 = one line).
"""
import sys

STD = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
URL = STD[:62] + "-_"


def encode(data, urlsafe=False, wrap=76):
    alpha = URL if urlsafe else STD
    out = []
    for i in range(0, len(data), 3):
        chunk = data[i:i + 3]
        n = int.from_bytes(chunk.ljust(3, b"\0"), "big")
        chars = [alpha[(n >> s) & 63] for s in (18, 12, 6, 0)]
        keep = len(chunk) + 1
        out.append("".join(chars[:keep]) + "=" * (4 - keep))
    s = "".join(out)
    if wrap:
        s = "\n".join(s[i:i + wrap] for i in range(0, len(s), wrap))
    return s + "\n"


def main(argv):
    wrap = 76
    a = list(argv[1:])
    if "--wrap" in a:
        i = a.index("--wrap")
        wrap = int(a[i + 1])
        del a[i:i + 2]
    args = [x for x in a if not x.startswith("--")]
    if len(args) != 2:
        print(__doc__)
        return 1
    with open(args[0], "rb") as f:
        text = encode(f.read(), "--urlsafe" in a, wrap)
    with open(args[1], "w") as f:
        f.write(text)
    print("wrote %d characters" % len(text.replace("\n", "")))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
