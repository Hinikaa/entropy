# entropy

Shannon entropy of a file, in bits per byte.

## Overview

Useful for spotting compressed, encrypted, or packed regions during reverse
engineering or malware triage without opening a hex editor: plaintext and
native code sit well under 6 bits/byte, compressed and encrypted data
crowds 7.5-8. Per-block mode turns this into a rough map of a binary,
letting you eyeball where a packer's stub ends and the packed payload
begins.

Single file, no dependencies beyond libstdc++.

## Install

```
make
```

Produces an `entropy` binary in the current directory.

## Usage

Whole-file entropy:

```
./entropy suspicious.bin
```

Per-block entropy (offset and entropy per 4096-byte block, tab-separated):

```
./entropy suspicious.bin 4096
```

## Example

```
$ ./entropy /bin/ls
6.24471
$ ./entropy encrypted.bin
7.98812
```

## Notes

- Entropy alone is not proof of encryption -- already-compressed formats
  (PNG, JPEG, ZIP) score just as high. It is a screening signal, not a
  verdict.
- Blocks near the end of the file that are shorter than `block-size` are
  still measured over their actual length, not padded.

## License

MIT, see `LICENSE`.
