"""Pre-verified certificate signatures for BROWSER.GO1 (src/browser.c, cached_ecdsa).

On the phone an ECDSA P-384 verify takes about 12 s and a server gives up after
10-15 s. The signature of an intermediate certificate by its issuer is the same
for every site of that CA, so it is checked here, once, and only its 16-byte
key goes into the program: SHA-256("GO1 ECDSA verified", curve, hash length,
signature length, issuer point, hash of the signed part, signature), as in
sig_key() in browser.c.

Inputs: deps/ccadb-intermediates.csv (python -m tools.fetch_inputs), Mozilla's
intermediate certificates with PEM from
https://ccadb.my.salesforce-sites.com/mozilla/PublicAllIntermediateCertsWithPEMCSV
plus the roots in deps/cacert.pem, plus data/collected-intermediates.pem: the chains
popular sites send now (new CAs reach the CSV late: Let's Encrypt's issuers
under Root YE were missing). Without either file the list is empty.

    python -m tools.build_sig_seed             # how many signatures were verified
    python -m tools.build_sig_seed --collect   # add the chains of SITES (and any
                                               # host names given) to the PEM file
"""
import base64
import csv
import datetime
import hashlib
import re

from .paths import INTERMEDIATES, CERTIFICATES as ROOTS, COLLECTED

SITES = ['letsencrypt.org', 'www.wikipedia.org', 'news.ycombinator.com', 'www.cloudflare.com', 'www.google.com',
         'github.com', 'example.org', 'ya.ru', 'habr.com', 'lenta.ru', 'www.bbc.com', 'mail.ru', 'vk.com',
         'duckduckgo.com', 'www.reddit.com', 'stackoverflow.com', 'www.youtube.com', 'www.amazon.com',
         'www.microsoft.com', 'www.apple.com', 'www.mozilla.org', 'archive.org', 'www.gnu.org', 'www.kernel.org',
         'www.python.org', 'rutracker.org', 'www.kinopoisk.ru', 'www.ozon.ru', 'www.avito.ru', 'dzen.ru',
         'www.gismeteo.ru', 'ria.ru', 'www.rbc.ru', 'pikabu.ru', 'www.drom.ru', 'www.4pda.to', 'xkcd.com',
         'www.openstreetmap.org', 'www.whatsapp.com', 'telegram.org', 'www.twitch.tv', 'www.instagram.com',
         'twitter.com', 'x.com', 'www.facebook.com', 'www.netflix.com', 'www.spotify.com', 'www.wordpress.com',
         'medium.com', 'www.tumblr.com', 'www.imdb.com', 'www.nytimes.com', 'www.theguardian.com',
         'www.cnn.com', 'www.bing.com', 'www.yahoo.com', 'www.ebay.com', 'www.aliexpress.com', 'www.baidu.com']
CURVES = {'secp256r1': 23, 'secp384r1': 24, 'secp521r1': 25}  # BearSSL curve ids
HASHES = {'sha256': 32, 'sha384': 48, 'sha512': 64}


def certificates_in(text):
    import warnings
    warnings.simplefilter("ignore")  # a few CA certificates have a non-positive serial number
    from cryptography import x509
    for block in re.findall(r'-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----', text, re.S):
        try:
            yield x509.load_der_x509_certificate(base64.b64decode(''.join(block.split())))
        except ValueError:
            continue


def key_for(issuer_point, curve, hash_name, tbs, signature):
    digest = hashlib.new(hash_name, tbs).digest()
    head = bytes([curve, len(digest), len(signature) >> 8 & 255, len(signature) & 255])
    return hashlib.sha256(b'GO1 ECDSA verified' + head + issuer_point + digest + signature).digest()[:16]


def seeds(now=None):
    """Sorted 16-byte keys of every ECDSA signature on a current Mozilla
    intermediate that verifies with the key of a certificate named as its issuer."""
    if not INTERMEDIATES.exists() and not COLLECTED.exists():
        return []
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    now = now or datetime.datetime.now(datetime.timezone.utc)
    csv.field_size_limit(1 << 30)
    rows = []
    if INTERMEDIATES.exists():
        with open(INTERMEDIATES, encoding='utf-8', newline='') as handle:
            rows = list(csv.DictReader(handle))
    intermediates = [c for row in rows for c in certificates_in(row.get('PEM Info', ''))]
    if COLLECTED.exists():
        intermediates += list(certificates_in(COLLECTED.read_text(encoding='ascii')))
    pool = intermediates + (list(certificates_in(ROOTS.read_text(encoding='utf-8'))) if ROOTS.exists() else [])
    by_subject = {}
    for certificate in pool:
        by_subject.setdefault(certificate.subject.public_bytes(), []).append(certificate)
    keys = set()
    for certificate in intermediates:
        if certificate.not_valid_after_utc < now:
            continue
        hash_algorithm = certificate.signature_hash_algorithm
        if hash_algorithm is None or hash_algorithm.name not in HASHES:
            continue
        if not certificate.signature_algorithm_oid.dotted_string.startswith('1.2.840.10045.4.'):
            continue  # not ECDSA
        for issuer in by_subject.get(certificate.issuer.public_bytes(), []):
            public = issuer.public_key()
            if not isinstance(public, ec.EllipticCurvePublicKey) or public.curve.name not in CURVES:
                continue
            try:
                public.verify(certificate.signature, certificate.tbs_certificate_bytes, ec.ECDSA(hash_algorithm))
            except InvalidSignature:
                continue
            point = public.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
            keys.add(key_for(point, CURVES[public.curve.name], hash_algorithm.name,
                             certificate.tbs_certificate_bytes, certificate.signature))
    return sorted(keys)


def c_source(keys):
    """browser_seed_sigs: sorted keys for a binary search in browser.c."""
    rows = [', '.join(f'0x{b:02x}' for b in key) for key in keys] or ['0']
    return ('const unsigned char browser_seed_sigs[][16] = {\n    {' + '},\n    {'.join(rows) + '}\n};\n'
            f'const unsigned browser_seed_count = {len(keys)};\n')


def collect(hosts):
    """Appends the certificates after the first (the site's own) of each
    host's chain to COLLECTED; returns how many were new."""
    import socket
    import ssl
    known = set(re.findall(r'-----BEGIN CERTIFICATE-----(.+?)-----END', COLLECTED.read_text(encoding='ascii'), re.S)
                ) if COLLECTED.exists() else set()
    known = {''.join(k.split()) for k in known}
    context = ssl.create_default_context()
    context.check_hostname = False  # only the chain the server sends is wanted, not its verdict
    context.verify_mode = ssl.CERT_NONE
    added = []
    for host in hosts:
        try:
            with socket.create_connection((host, 443), timeout=10) as raw:
                with context.wrap_socket(raw, server_hostname=host) as tls:
                    chain = tls.get_unverified_chain()
        except (OSError, ssl.SSLError) as exc:
            print(f'{host}: {exc}')
            continue
        for der in chain[1:]:
            text = base64.b64encode(der).decode()
            if text not in known:
                known.add(text)
                added.append(text)
    if added:
        with open(COLLECTED, 'a', encoding='ascii') as out:
            for text in added:
                lines = '\n'.join(text[i:i+64] for i in range(0, len(text), 64))
                out.write(f'-----BEGIN CERTIFICATE-----\n{lines}\n-----END CERTIFICATE-----\n')
    return len(added)


if __name__ == '__main__':
    import sys
    if '--collect' in sys.argv:
        extra = [a for a in sys.argv[1:] if a != '--collect']
        print(f'{collect(SITES + extra)} new intermediate certificates in {COLLECTED}')
    found = seeds()
    print(f'{len(found)} pre-verified intermediate signatures ({len(found)*16} bytes)')
