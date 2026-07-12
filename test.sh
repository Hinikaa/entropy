#!/bin/sh
# Smallest thing that fails if the math breaks: a uniform 256-byte file
# (every byte value once) has exactly 8 bits/byte of entropy, and a
# constant-byte file has exactly 0.
set -e

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

python3 -c "import sys; sys.stdout.buffer.write(bytes(range(256)))" > "$tmp/uniform.bin"
python3 -c "import sys; sys.stdout.buffer.write(b'\\x00' * 1000)" > "$tmp/zeros.bin"

uniform=$(./entropy "$tmp/uniform.bin")
zeros=$(./entropy "$tmp/zeros.bin")

python3 -c "
uniform = $uniform
zeros = $zeros
assert abs(uniform - 8.0) < 1e-9, f'expected 8.0, got {uniform}'
assert zeros == 0.0, f'expected 0.0, got {zeros}'
print('ok')
"
