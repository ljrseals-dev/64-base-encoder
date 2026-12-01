# b64dec

A small, dependency-free Base64 decoder for recovering binary files from text. Written from the public spec (RFC 4648) for research and education.

## Usage

```
python3 b64dec.py input.txt output.bin [--urlsafe] [--strict]
```

| Option | Effect |
|---|---|
| `--urlsafe` | Use the URL-safe alphabet (`-` and `_` instead of `+` and `/`) |
| `--strict` | Reject invalid characters, bad padding, impossible lengths and non-zero trailing bits |

Without `--strict`, unknown characters are skipped. Whitespace and line breaks are always ignored, so line-wrapped (MIME-style) input works.

## How it works

1. Each character maps to a 6-bit value via the alphabet (`A-Z a-z 0-9 + /`).
2. Values are shifted into a bit accumulator.
3. Every time 8 or more bits are collected, one output byte is emitted.
4. `=` is padding only and carries no data.

## Testing

Checked against the seven RFC 4648 test vectors and 300 random binary blobs (standard, URL-safe and line-wrapped), compared with Python's built-in encoder.

## Notes

Clean-room: implemented from the RFC alone, with no reference to any third-party source code.

## RSA tool (`rsa_tool.py`)

RSA key generation, encryption and decryption from RFC 8017 (RSAES-OAEP, SHA-256), with Base64 text output. Standard library only.

```
python3 rsa_tool.py keygen  [--bits 2048] pub.json priv.json
python3 rsa_tool.py encrypt pub.json  input  output [--raw]
python3 rsa_tool.py decrypt priv.json input  output [--raw]
```

Input can be any binary file (executables, images, archives). Encrypt writes Base64 text, or raw binary ciphertext with `--raw`. Decrypt auto-detects Base64 text vs raw binary ciphertext.

## Base64 encoder (`b64enc.py`)

```
python3 b64enc.py input.bin output.txt [--urlsafe] [--wrap N]
```

Reads any binary file and writes Base64 text (76-column lines by default, `--wrap 0` for one line).

Files longer than one OAEP block (190 bytes at 2048 bits) are split into blocks. Educational and unaudited: for real secrets use a vetted library, and for large files encrypt a random symmetric key with RSA instead.
