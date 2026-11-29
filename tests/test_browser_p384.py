"""src/p384.c (the browser's P-384 muladd) against BearSSL on the PC."""
import subprocess
import unittest

from tools.paths import ROOT, BUILD, BEARSSL, ZIG, zig_environment


@unittest.skipUnless(ZIG.exists() and (BEARSSL/'inc/bearssl.h').exists(), 'zig and BearSSL needed')
class BrowserP384Tests(unittest.TestCase):
    def test_muladd_matches_bearssl_and_ecdsa_verifies(self):
        out = BUILD/'p384_check.exe'
        out.parent.mkdir(parents=True, exist_ok=True)
        environment = zig_environment()
        libraries = sorted(str(p) for p in (BEARSSL/'src').rglob('*.c'))
        command = [str(ZIG), 'cc', '-target', 'x86-windows-gnu', '-O1', '-w', f'-I{BEARSSL/"inc"}', f'-I{BEARSSL/"src"}',
                   str(ROOT/'src/p384_check.c'), str(ROOT/'src/p384.c'), *libraries, '-o', str(out)]
        build = subprocess.run(command, cwd=ROOT, env=environment, capture_output=True, text=True)
        self.assertEqual(build.returncode, 0, build.stderr[-3000:])
        result = subprocess.run([str(out)], capture_output=True, text=True, timeout=300)
        self.assertEqual(result.returncode, 0, result.stdout[-3000:])
        self.assertTrue(result.stdout.strip().startswith('ok '), result.stdout)


if __name__ == '__main__':
    unittest.main()
