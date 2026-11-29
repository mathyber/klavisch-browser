"""Where things are: the repository, downloaded inputs (deps/, not in git) and build output (build/)."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEPS = ROOT/'deps'
BUILD = ROOT/'build'

ZIG_VERSION = '0.13.0'
ZIG = DEPS/f'zig-windows-x86_64-{ZIG_VERSION}'/'zig.exe'
BEARSSL = DEPS/'bearssl-0.6'
CERTIFICATES = DEPS/'cacert.pem'                      # Mozilla roots as published by curl
INTERMEDIATES = DEPS/'ccadb-intermediates.csv'       # Mozilla intermediates with PEM (CCADB)
COLLECTED = ROOT/'data/collected-intermediates.pem'  # chains popular sites send (tools.build_sig_seed --collect)
FONTS = DEPS/'fonts'                                  # NokiaStandardMultiscript(-Bold).ttf from the phone's firmware


def zig_environment():
    import os
    environment = os.environ.copy()
    environment['ZIG_GLOBAL_CACHE_DIR'] = str(DEPS/'zig-cache')
    environment['ZIG_LOCAL_CACHE_DIR'] = str(DEPS/'zig-local-cache')
    return environment
