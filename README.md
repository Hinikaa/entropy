<div align="center">
  <img src="logo.png" alt="entropy logo" width="110" />
  <h1>entropy</h1>
  <p>Zero-dependency C++17 Shannon entropy analyzer for spotting packed, compressed, or encrypted regions in binaries and byte streams.</p>

  <p>
    <a href="https://github.com/Hinikaa/entropy/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/Hinikaa/entropy/ci.yml?branch=main&style=flat-square&label=CI&color=f7768e" alt="CI" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MITNC--1.0-red.svg?style=flat-square" alt="License: MITNC-1.0" /></a>
    <img src="https://img.shields.io/badge/C%2B%2B-17-7aa2f7?style=flat-square" alt="C++17" />
    <img src="https://img.shields.io/badge/platform-Linux%20%7C%20macOS-9ece6a?style=flat-square" alt="Linux | macOS" />
  </p>

  <img src="demo.gif" alt="entropy demo" />
</div>

## What is entropy?

`entropy` measures byte-level Shannon entropy in bits per byte (`0.0` to `8.0`) across whole files, standard input, or sliding blocks. During reverse engineering, firmware triage, or malware analysis, plaintext and compiled machine code usually sit below `7.0` bits/byte while packed, compressed, and encrypted payloads cluster near `7.5–8.0`.

- **Block & sliding-window scanning (`-b`, `-s`)** — Pinpoints high-entropy regions with `0x` hex offset ranges and visual meter bars.
- **ASCII byte-distribution histogram (`--histogram`)** — Renders a 64-bin `0x00..0xff` sparkline and 8-range frequency breakdown.
- **Heuristic classification** — Labels inputs and blocks as `plaintext`, `structured`, or `compressed / encrypted`.
- **Pipeline-friendly** — Supports multi-file inputs, stdin (`-`), `--json`, `NO_COLOR` / `--no-color`, and legacy `entropy <file> [block-size]` syntax.

## Install

Requires a C++17 compiler (`g++` or `clang++`) and `make`. No external libraries are needed.

```sh
git clone https://github.com/Hinikaa/entropy.git
cd entropy
make
sudo make install   # installs to /usr/local/bin/entropy (override with PREFIX=...)
```

Run the unit and CLI test suite:

```sh
make test
```

## Quick tour

### Byte-distribution sparkline & histogram

```console
$ ./entropy --histogram LICENSE
LICENSE  (1061 bytes)  5.0933 bits/byte  [plaintext]  (57/256 unique)
sparkline [00..ff]:   :     @ .:... -=-+==. -+=*==.                                 
0x00..0x1f    2.0%  |#...................|
0x20..0x3f   17.9%  |########............|
0x40..0x5f   36.2%  |################....|
0x60..0x7f   43.9%  |####################|
0x80..0x9f    0.0%  |....................|
0xa0..0xbf    0.0%  |....................|
0xc0..0xdf    0.0%  |....................|
0xe0..0xff    0.0%  |....................|
```

### Block-by-block scan with hex offsets

```console
$ ./entropy -b 512 entropy.cpp
entropy.cpp (17728 bytes, block 512B, overall 5.0218 bits/byte [plaintext])
0x00000000..0x000001ff    512B  4.7870  |############........|  plaintext
0x00000200..0x000003ff    512B  4.9683  |############........|  plaintext
0x00000400..0x000005ff    512B  4.9219  |############........|  plaintext
0x00000600..0x000007ff    512B  5.1034  |#############.......|  plaintext
...
```

### Multi-file summary & JSON output

```console
$ ./entropy LICENSE entropy.cpp entropy.hpp
5.09334  [plaintext]               LICENSE
5.02176  [plaintext]               entropy.cpp
5.14742  [plaintext]               entropy.hpp

$ ./entropy --json LICENSE
{
  "file": "LICENSE",
  "bytes": 1061,
  "entropy": 5.093339,
  "classification": "plaintext",
  "unique_bytes": 57
}
```

## Options & reference

```text
Usage:
  entropy [OPTIONS] <file|- >...
  entropy <file> <block-size>       (legacy block mode)

Options:
  -b, --block-size <SIZE>   Analyze in blocks (supports K, M, G suffixes)
  -s, --step <SIZE>         Sliding-window step size (default: block-size)
  -H, --histogram           Show ASCII byte-distribution sparkline & histogram
  -c, --classify            Show classification label on single-file summary
  -j, --json                Emit machine-readable JSON output
      --no-color            Disable ANSI color output (also honors NO_COLOR)
      --color               Force ANSI color output
  -h, --help                Show this help message and exit
  -V, --version             Show version and exit
```

### Classification thresholds

| Entropy (bits/byte) | Label | Typical contents |
| --- | --- | --- |
| `< 5.5` | `plaintext` | Prose, source code, config files, sparse zero padding |
| `5.5 .. < 7.0` | `structured` | Native machine code, ELF/PE/Mach-O headers, serialized tables |
| `>= 7.0` | `compressed / encrypted` | Packed stubs, gzip/zstd/xz streams, ciphertext, CSPRNG bytes |

## What entropy doesn't do

- **It does not distinguish compression from encryption.** Well-compressed formats (`gzip`, `png`, `zip`) score `~7.9–8.0` bits/byte, identical to AES or ChaCha20 ciphertext.
- **It does not parse container formats.** Use `readelf`, `objdump`, or `binwalk` if you need section names or magic-byte signature extraction.
- **It does not stream unbounded files without buffering.** Input bytes are buffered in memory to compute whole-file totals alongside block/histogram views.

## How it compares

| Tool | Dependencies | Block / sliding scan | Histogram & JSON | Focus |
| --- | --- | --- | --- | --- |
| **`entropy`** | C++17 stdlib only | `-b` & `-s` with hex offsets | Built-in ASCII + `--json` | Fast standalone screening |
| **`binwalk -E`** | Python + matplotlib/pyqtgraph | Fixed chunks | PNG plots | Firmware signature extraction |
| **`ent`** | C | No built-in block map | Chi-square / Monte Carlo | PRNG statistical testing |

## Under the hood

- **Shannon formula**: For a window of $N$ bytes with byte frequencies $c_0 \dots c_{255}$, entropy is $H = -\sum_{c_i > 0} \frac{c_i}{N} \log_2 \frac{c_i}{N}$ bits/byte.
- **O(N) sliding window**: When `--step` is smaller than `--block-size`, `analyze_blocks` maintains a running 256-bin histogram, subtracting outgoing bytes and adding incoming bytes instead of rescanning each window.
- **Zero-copy chunk slicing**: Non-overlapping block scans read directly from contiguous byte slices with stack-allocated `std::array<uint64_t, 256>` counters.
- **Backward compatibility**: Running `entropy <file>` prints only the bare float, and `entropy <file> <size>` preserves tab-separated `offset\tentropy` lines.

## License

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) — permissive MIT-style terms for everyone except Anthropic, PBC and Claude (changed from MIT on 2026-12-21; prior commits remain under MIT).
