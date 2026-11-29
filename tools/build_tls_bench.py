"""Build TLSBENCH.GO1 (bench/tls_bench.c): BearSSL timings on the phone, with
the same BearSSL build flags as BROWSER.GO1 (tools/build_browser.py)."""
import argparse
from pathlib import Path

from .build_browser import BEARSSL, FLAGS
from .native_app import compile_native
from .paths import ROOT, BUILD

SOURCE = ROOT/'bench/tls_bench.c'


def build():
    libraries = sorted(str(p) for p in (BEARSSL/'src').rglob('*.c')) + [str(ROOT/'src/p384.c')]
    includes = [ROOT/'src/libc', BEARSSL/'inc', BEARSSL/'src']
    return compile_native(SOURCE, includes=includes, libraries=libraries, library_flags=FLAGS)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=BUILD/'TLSBENCH.GO1')
    BUILD.mkdir(parents=True, exist_ok=True)
    args = parser.parse_args()
    program = build()
    args.out.write_bytes(program)
    print(f'{args.out}: {len(program)} bytes')


if __name__ == '__main__':
    main()
