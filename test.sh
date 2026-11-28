#!/bin/sh
# End-to-end CLI tests for entropy.
set -e

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

python3 -c "import sys; sys.stdout.buffer.write(bytes(range(256)))" > "$tmp/uniform.bin"
python3 -c "import sys; sys.stdout.buffer.write(b'\\x00' * 1000)" > "$tmp/zeros.bin"
python3 -c "import sys; sys.stdout.buffer.write(b'\\x00' * 512 + bytes(range(256)) * 2 + b'A' * 512)" > "$tmp/mixed.bin"
printf "Hello Shannon entropy world!\nThis is plain ASCII text for testing.\n" > "$tmp/plain.txt"

# 1. Backward-compatible single-file output
uniform=$(./entropy "$tmp/uniform.bin")
zeros=$(./entropy "$tmp/zeros.bin")

python3 -c "
uniform = $uniform
zeros = $zeros
assert abs(uniform - 8.0) < 1e-9, f'expected 8.0, got {uniform}'
assert zeros == 0.0, f'expected 0.0, got {zeros}'
"

# 2. Backward-compatible positional block mode: <file> <block-size>
legacy_blocks=$(./entropy "$tmp/mixed.bin" 512)
python3 -c "
lines = '''$legacy_blocks'''.strip().splitlines()
assert len(lines) == 3, f'expected 3 lines, got {len(lines)}'
off0, val0 = lines[0].split('\t')
off1, val1 = lines[1].split('\t')
off2, val2 = lines[2].split('\t')
assert off0 == '0' and float(val0) == 0.0
assert off1 == '512' and abs(float(val1) - 8.0) < 1e-9
assert off2 == '1024' and float(val2) == 0.0
"

# 3. Block mode (-b) with hex offsets and K suffix
blocks_out=$(./entropy --no-color -b 512 "$tmp/mixed.bin")
python3 -c "
out = '''$blocks_out'''
assert '0x00000000' in out
assert '0x00000200' in out
assert 'compressed / encrypted' in out
assert 'plaintext' in out
assert '\x1b[' not in out
"

k_out=$(./entropy --no-color -b 1K "$tmp/mixed.bin")
python3 -c "
out = '''$k_out'''
assert '0x00000000' in out
assert '0x00000400' in out
"

# 4. Sliding-window mode (-b + -s)
win_out=$(./entropy --no-color -b 512 -s 256 "$tmp/mixed.bin")
python3 -c "
out = '''$win_out'''
assert 'window 512B, step 256B' in out
assert '0x00000100' in out
"

# 5. Histogram mode (--histogram)
hist_out=$(./entropy --no-color --histogram "$tmp/plain.txt")
python3 -c "
out = '''$hist_out'''
assert 'sparkline [00..ff]:' in out
assert '0x60..0x7f' in out
assert 'plaintext' in out
"

# 6. Multi-file input + stdin (-) + classify (-c)
multi_out=$(./entropy --no-color "$tmp/plain.txt" "$tmp/uniform.bin")
python3 -c "
out = '''$multi_out'''.strip().splitlines()
assert len(out) == 2, out
assert 'plaintext' in out[0]
assert 'compressed / encrypted' in out[1]
"

stdin_val=$(cat "$tmp/uniform.bin" | ./entropy -)
python3 -c "assert abs(float('$stdin_val') - 8.0) < 1e-9"

stdin_cls=$(cat "$tmp/plain.txt" | ./entropy --no-color -c -)
python3 -c "
out = '''$stdin_cls'''
assert '<stdin>' in out and 'plaintext' in out
"

# 7. JSON mode (--json) single & multi-file & block mode
json_single=$(./entropy --json --histogram -b 512 "$tmp/mixed.bin")
python3 -c "
import json
d = json.loads('''$json_single''')
assert d['bytes'] == 1536
assert d['block_size'] == 512
assert len(d['blocks']) == 3
assert d['blocks'][1]['hex_offset'] == '0x00000200'
assert d['blocks'][1]['classification'] == 'compressed / encrypted'
assert len(d['histogram']) == 8
assert len(d['sparkline']) == 64
"

json_multi=$(./entropy --json "$tmp/zeros.bin" "$tmp/uniform.bin")
python3 -c "
import json
arr = json.loads('''$json_multi''')
assert isinstance(arr, list) and len(arr) == 2
assert arr[0]['classification'] == 'plaintext'
assert arr[1]['classification'] == 'compressed / encrypted'
"

# 8. NO_COLOR, --help, --version, and error handling
nc_out=$(NO_COLOR=1 ./entropy --color --no-color -b 512 "$tmp/uniform.bin")
python3 -c "assert '\x1b[' not in '''$nc_out'''"
nc_env=$(NO_COLOR=1 ./entropy -b 512 "$tmp/uniform.bin")
python3 -c "assert '\x1b[' not in '''$nc_env'''"

./entropy --help | grep -q -- '--block-size'
./entropy --version | grep -q 'entropy '

if ./entropy --unknown-flag "$tmp/zeros.bin" >/dev/null 2>&1; then
    echo "expected failure on unknown flag" >&2
    exit 1
fi
if ./entropy "$tmp/does-not-exist.bin" >/dev/null 2>&1; then
    echo "expected failure on missing file" >&2
    exit 1
fi
if ./entropy -b 0 "$tmp/zeros.bin" >/dev/null 2>&1; then
    echo "expected failure on zero block size" >&2
    exit 1
fi

echo "cli tests: all passed"
