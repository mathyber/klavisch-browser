"""Download the build inputs into deps/ (not in git).

    python -m tools.fetch_inputs

- Zig 0.13.0 for Windows (pinned by SHA-256): C compiler and linker for ARM and the PC.
- BearSSL 0.6 (pinned by SHA-256): TLS.
- cacert.pem: Mozilla's root certificates as published by curl.
- ccadb-intermediates.csv: Mozilla's intermediate certificates with PEM, for the
  pre-verified signature list (tools/build_sig_seed.py).

The Nokia Standard Multiscript fonts are not redistributed here: put
NokiaStandardMultiscript.ttf and NokiaStandardMultiscript-Bold.ttf into deps/fonts/.
"""
import hashlib
import tarfile
import urllib.request
import zipfile

from .paths import DEPS, ZIG, ZIG_VERSION, BEARSSL, CERTIFICATES, INTERMEDIATES, FONTS

ZIG_URL = f'https://ziglang.org/download/{ZIG_VERSION}/zig-windows-x86_64-{ZIG_VERSION}.zip'
ZIG_SHA256 = 'd859994725ef9402381e557c60bb57497215682e355204d754ee3df75ee3c158'
BEARSSL_URL = 'https://www.bearssl.org/bearssl-0.6.tar.gz'
BEARSSL_SHA256 = '6705bba1714961b41a728dfc5debbe348d2966c117649392f8c8139efc83ff14'
CACERT_URL = 'https://curl.se/ca/cacert.pem'
CCADB_URL = 'https://ccadb.my.salesforce-sites.com/mozilla/PublicAllIntermediateCertsWithPEMCSV'


def download(url, target, sha256=None):
    print(f'{url} -> {target}', flush=True)
    temporary = target.with_suffix(target.suffix+'.download')
    request = urllib.request.Request(url, headers={'User-Agent': 'klavisch-browser build'})
    with urllib.request.urlopen(request, timeout=120) as response, temporary.open('wb') as stream:
        while data := response.read(1 << 20):
            stream.write(data)
    if sha256 and hashlib.sha256(temporary.read_bytes()).hexdigest() != sha256:
        temporary.unlink()
        raise ValueError(f'Checksum mismatch for {url}')
    temporary.replace(target)


def inside(base, name):
    target = (base/name).resolve()
    if not target.is_relative_to(base.resolve()):
        raise ValueError(f'Archive entry escapes its directory: {name}')


def main():
    DEPS.mkdir(parents=True, exist_ok=True)
    FONTS.mkdir(parents=True, exist_ok=True)
    if not ZIG.exists():
        archive = DEPS/f'zig-{ZIG_VERSION}.zip'
        if not archive.exists():
            download(ZIG_URL, archive, ZIG_SHA256)
        with zipfile.ZipFile(archive) as package:
            for entry in package.infolist():
                inside(DEPS, entry.filename)
            package.extractall(DEPS)
    if not (BEARSSL/'inc/bearssl.h').exists():
        archive = DEPS/'bearssl-0.6.tar.gz'
        if not archive.exists():
            download(BEARSSL_URL, archive, BEARSSL_SHA256)
        with tarfile.open(archive) as package:
            for member in package.getmembers():
                inside(DEPS, member.name)
            package.extractall(DEPS, filter="data")
    if not CERTIFICATES.exists():
        download(CACERT_URL, CERTIFICATES)
    if not INTERMEDIATES.exists():
        download(CCADB_URL, INTERMEDIATES)
    missing = [name for name in ('NokiaStandardMultiscript.ttf', 'NokiaStandardMultiscript-Bold.ttf')
               if not (FONTS/name).exists()]
    if missing:
        print(f'Put {", ".join(missing)} into {FONTS}')
    print('inputs ready' if not missing else 'inputs ready except the fonts')


if __name__ == '__main__':
    main()
