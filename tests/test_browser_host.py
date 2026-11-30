"""BROWSER.GO1 on the PC (src/host_test.c) against a local HTTP server:
compressed pages, cookies, forms sent by GET and POST."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import gzip
import io
import subprocess
import sys
import threading
import unittest
import zlib

from tools.paths import BEARSSL as BEARSSL_DIR, CERTIFICATES, ZIG

BEARSSL = BEARSSL_DIR/'inc/bearssl.h'

FORM = '''<html><head><title>Form</title></head><body>
<form action="/echo" method="get">
<input type="text" name="q" value="old">
<input type="hidden" name="token" value="t&amp;1">
<input type="checkbox" name="safe" checked> safe
<input type="checkbox" name="extra" value="yes"> extra
<input type="radio" name="size" value="s" checked> small
<input type="radio" name="size" value="l"> large
<select name="lang"><option value="ru">Русский<option value="en" selected>English</select>
<textarea name="note">first line</textarea>
<input type="submit" name="go" value="Find">
</form>
<form action="/echo" method="post"><input name="login" value="me"><input type="password" name="pw"><button>Sign in</button></form>
<form action="/echo"><input name="alone"></form>
</body></html>'''

LONG = ''.join(f'<p>Line {i}: ' + 'word ' * (i % 17) + '</p>' for i in range(600))

HIDING = '''<html><head><base href="/sub/"><style>
.ad{display:none} #cookie{ display : none !important } aside.x{display:none}
@media (min-width:768px){.mobile{display:none}}
@media (max-width:600px){.desktop{display:none}}
@media print{.printed{display:none}}
.shown{display:none} .shown{display:block}
/* .commented{display:none} */
.a .nested{display:none}
@font-face{font-family:x;src:url(x)}
body{display:none}
</style><style media="print">.screen{display:none}</style></head><body>
<p>visible one</p>
<div hidden>hidden attr <p>inner <a href="/x">bad link</a></div>
<div class="b ad">ad text</div>
<div id="cookie">cookie text</div>
<div class="mobile">mobile ok</div>
<div class="desktop">desktop text</div>
<div class="printed">printed ok</div>
<div class="screen">screen ok</div>
<div class="shown">shown ok</div>
<div class="commented">commented ok</div>
<span aria-hidden="true">icon</span>
<p style="display: none">inline hidden</p>
<ul><li>item one<li hidden>item hidden<li>item three</ul>
<div class="nested">nested ok</div>
<section><div style="display:none"><p>unclosed para</section>
<p>after unclosed</p>
<a href="page">relative</a>
<a href="javascript:location.href='/js-target'">js link</a>
<a href="#" onclick="window.location.href = '/onclick-target'; return false;">onclick link</a>
<button type="button" onclick="location.href='/button-target'">button link</button>
<a href="javascript:void(0)">dead link</a>
<form action="/echo"><div style="display:none"><input name="trap" value="t"></div><input name="q" value="v"><input type=submit value=Go></form>
<nav>nav text</nav><article><header>article head</header>body text</article><footer>page foot</footer>
</body></html>'''

PICTURES = '''<html><body><p>before</p>
<img src="/pic.jpg" alt="Photo">
<p>middle text</p>
<img src="/pic.png">
<img src="/pic.webp" alt="webp">
<img src="/counter.gif" width="1" height="1">
<img src="/decoration.png" alt="">
<img src="/logo.svg" alt="Logo">
<img src="data:image/gif;base64,R0lGOD" data-src="/lazy.gif">
<img src="/big.jpg" srcset="/s100.jpg 100w, /s200.jpg 200w, /s800.jpg 800w">
<img src="/moved.jpg" alt="moved">
<a href="/elsewhere"><img src="/in-link.jpg" alt="Linked"></a>
<p>after</p></body></html>'''


def image_bytes(kind, width=300, height=200):
    from PIL import Image
    picture = Image.new('RGB', (width, height), (30, 120, 200))
    stream = io.BytesIO()
    picture.save(stream, kind)
    return stream.getvalue()


JS_REDIRECT ='<html><head><script>window.location.replace("/echo/js");</script></head><body>Redirecting...</body></html>'
JS_NO_REDIRECT = ('<html><body><p>' + 'A page with plenty of its own text. '*10 + '</p>'
                  '<script>if (old) location.href = "/echo/no";</script></body></html>')
GZ_REFRESH = b'<meta http-equiv="refresh" content="0; url=/echo/gz">'


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'  # keep-alive, as most servers

    def reply(self, body, headers=(), code=200):
        self.send_response(code)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        for name, value in headers:
            self.send_header(name, value)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path
        accept = self.headers.get('Accept-Encoding', '')
        if path == '/gzip':
            self.reply(gzip.compress(LONG.encode()), [('Content-Encoding', 'gzip')] if 'gzip' in accept else [])
        elif path == '/deflate':
            self.reply(zlib.compress(b'<p>zlib deflate ok</p>'), [('Content-Encoding', 'deflate')])
        elif path == '/raw-deflate':
            c = zlib.compressobj(9, zlib.DEFLATED, -15)
            self.reply(c.compress(b'<p>raw deflate ok</p>')+c.flush(), [('Content-Encoding', 'deflate')])
        elif path == '/set':
            self.reply(b'<p>set</p>', [('Set-Cookie', 'a=1; Path=/'), ('Set-Cookie', 'b=two; Max-Age=3600; HttpOnly'),
                                      ('Set-Cookie', 'c=3; Path=/other'), ('Set-Cookie', 'd=4; Domain=evil.example')])
        elif path == '/drop':
            self.reply(b'<p>drop</p>', [('Set-Cookie', 'a=; Max-Age=0'), ('Set-Cookie', 'b=x; Expires=Thu, 01 Jan 1970 00:00:00 GMT')])
        elif path == '/show':
            self.reply(f'<p>cookie [{self.headers.get("Cookie", "")}]</p>'.encode())
        elif path == '/form':
            self.reply(FORM.encode())
        elif path == '/consent':  # like Google's: links on top, long text, then the buttons
            text = '<p>' + ' '.join(['Мы используем файлы cookie и данные.']*80) + '</p>'
            self.reply(('<a href="/a">one</a> <a href="/b">two</a>' + text +
                        '<form action="/echo"><input type=hidden name=set value=no>'
                        '<input type=submit value="Отклонить все"></form>').encode())
        elif path == '/cyr':
            self.reply('<form action="/echo"><input name="q" value="ВК"><input type="submit" value="Найти"></form>'
                       '<img alt="Картинка"> <a href="/путь?а=б">ссылка</a>'.encode())
        elif path == '/close':  # says so: not kept
            self.reply(b'<p>closing</p>', [('Connection', 'close')])
            self.close_connection = True
        elif path == '/stale':  # keep-alive promised, then closed: as a server's idle timeout
            self.reply(b'<p>stale</p>')
            self.close_connection = True
        elif path == '/chunked':
            self.send_response(200)
            self.send_header('Content-Type', 'text/html')
            self.send_header('Transfer-Encoding', 'chunked')
            self.end_headers()
            for part in (b'<p>chunk one ', b'chunk two</p>'):
                self.wfile.write(b'%x\r\n%s\r\n' % (len(part), part))
            self.wfile.write(b'0\r\n\r\n')
        elif path == '/pictures':
            self.reply(PICTURES.encode())
        elif path in ('/pic.jpg', '/in-link.jpg', '/s200.jpg', '/s100.jpg', '/s800.jpg', '/big.jpg'):
            self.reply(image_bytes('JPEG', 800 if path == '/s800.jpg' else 300), [('Content-Type', 'image/jpeg')])
        elif path == '/pic.png':
            self.reply(image_bytes('PNG', 120, 60), [('Content-Type', 'image/png')])
        elif path == '/lazy.gif':
            self.reply(image_bytes('GIF', 100, 50), [('Content-Type', 'image/gif')])
        elif path == '/pic.webp':
            self.reply(image_bytes('WEBP'), [('Content-Type', 'image/webp')])
        elif path == '/moved.jpg':
            self.reply(b'', [('Location', '/pic.jpg')], code=302)
        elif path == '/hiding':
            self.reply(HIDING.encode())
        elif path == '/js-redirect':
            self.reply(JS_REDIRECT.encode())
        elif path == '/js-no-redirect':
            self.reply(JS_NO_REDIRECT.encode())
        elif path == '/gz-refresh':
            self.reply(gzip.compress(GZ_REFRESH), [('Content-Encoding', 'gzip')])
        elif path == '/huge-headers':  # like Wikipedia: two Content-Security-Policy lines of 6 KB and more
            self.reply(b'<p>after huge headers</p>', [('Content-Security-Policy', 'x'*7000),
                                                      ('Content-Security-Policy-Report-Only', 'y'*7000),
                                                      ('Set-Cookie', 'late=1; Path=/')])
        elif path == '/early':  # 103 Early Hints before the response
            self.send_response_only(103)
            self.send_header('Link', '</style.css>; rel=preload')
            self.end_headers()
            self.reply(b'<p>after early hints</p>')
        elif path == '/redirect':
            self.reply(b'moved', [('Location', '/echo/after')], code=302)
        elif path.startswith('/echo'):
            self.reply(f'<p>GET {path}</p>'.encode())
        else:
            self.reply(b'<p>?</p>', code=404)

    def do_POST(self):
        length = int(self.headers.get('Content-Length', '0'))
        data = self.rfile.read(length).decode()
        form = self.headers.get('Content-Type') == 'application/x-www-form-urlencoded'
        self.reply(f'<p>POST {"form" if form else "?"} [{data}]</p>'.encode())

    def log_message(self, *args):
        pass


class Server(ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        # The browser exits with its kept-alive connection open: not an error.
        if not isinstance(sys.exc_info()[1], ConnectionResetError):
            super().handle_error(request, client_address)


@unittest.skipUnless(BEARSSL.exists() and CERTIFICATES.exists(), 'BearSSL and cacert.pem required')
class BrowserHostTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from tools.build_browser import build_host
        cls.exe = build_host()
        cls.server = Server(('127.0.0.1', 0), Handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f'http://127.0.0.1:{cls.server.server_address[1]}'

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def run_browser(self, *commands):
        result = subprocess.run([str(self.exe), *commands], capture_output=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.decode('utf-8').replace('\r\n', '\n').split('--\n')

    def test_gzip_page_is_inflated_whole(self):
        out = self.run_browser('load', self.base+'/gzip', 'page', 'request')
        self.assertIn('Accept-Encoding: gzip, deflate', out[2])
        text = ' '.join(out[1].split())  # lines wrap at the screen width
        self.assertIn('Line 0:', text)
        self.assertTrue(text.endswith('Line 599: word word word word'), text[-80:])  # 599 % 17 words

    def test_deflate_zlib_and_raw(self):
        out = self.run_browser('load', self.base+'/deflate', 'page', 'load', self.base+'/raw-deflate', 'page')
        self.assertIn('zlib deflate ok', out[1])
        self.assertIn('raw deflate ok', out[3])

    def test_cookies_follow_path_domain_and_removal(self):
        out = self.run_browser('load', self.base+'/set', 'cookies', 'load', self.base+'/show', 'page',
                               'load', self.base+'/other/x', 'request', 'load', self.base+'/drop', 'cookies')
        jar = out[1]
        self.assertIn('a=1 domain=127.0.0.1 path=/ host', jar)
        self.assertIn('b=two domain=127.0.0.1 path=/ host', jar)
        self.assertIn('c=3 domain=127.0.0.1 path=/other host', jar)
        self.assertNotIn('d=4', jar)  # another site's domain
        self.assertIn('cookie [a=1; b=two]', out[3])
        self.assertIn('Cookie: a=1; b=two; c=3', out[5])
        self.assertNotIn('a=1', out[7])
        self.assertNotIn('b=', out[7])
        self.assertIn('c=3', out[7])

    def test_form_fields_and_get_submission(self):
        out = self.run_browser('load', self.base+'/form', 'page')
        page = out[1]
        self.assertIn('{1:old}', page)
        self.assertIn('{2:x} safe', page)
        self.assertIn('{3: } extra', page)
        self.assertRegex(page, r'\{4:x\}\s+small')  # may wrap: depends on the font's widths
        self.assertIn('{6:English}', page)
        self.assertIn('{7:first line}', page)
        self.assertIn('[8][Find]', page)
        # edit the text, tick extra, choose large, next option (wraps to Русский), send
        out = self.run_browser('load', self.base+'/form', 'set', '1', 'new value+1', 'ok', '3', 'ok', '5', 'ok', '6',
                               'ok', '8', 'page')
        self.assertIn('GET/echo?q=new+value%2B1&token=t%261&safe=on&extra=yes&size=l&lang=ru&note=first+line&go=Find',
                      ''.join(out[6].split()))  # the long line wraps

    def test_post_form_and_form_without_button(self):
        out = self.run_browser('load', self.base+'/form', 'set', '9', 'me@x', 'set', '10', 'p w', 'ok', '11', 'page', 'request')
        self.assertIn('POST form [login=me%40x&pw=p+w]', ' '.join(out[4].split()))
        self.assertIn('POST /echo HTTP/1.1', out[5])
        out = self.run_browser('load', self.base+'/form', 'page')
        self.assertIn('{12:}', out[1])
        self.assertIn('[13][Отправить]', out[1])
        out = self.run_browser('load', self.base+'/form', 'set', '12', 'solo', 'ok', '13', 'page')
        self.assertIn('GET /echo?alone=solo', out[3])


    def test_down_reaches_buttons_far_below_the_first_links(self):
        # The selection used to try only the next link number: once scrolled
        # past links 1-2 it stayed off and the button below was never chosen.
        out = self.run_browser('load', self.base+'/consent', 'keys', 'v'*80+'O', 'request')
        self.assertIn('GET /echo?set=no HTTP/1.1', out[2])

    def test_russian_multitap_in_a_field_and_a_search(self):
        # field 1: OK opens the editor, up clears, ## to Russian; привет: 5555 6 4 222 33 666 (> ends a letter)
        out = self.run_browser('load', self.base+'/form', 'ok', '1', 'keys', '^##5555>6>4>222>33>666', 'edit',
                               'keys', 'L', 'ok', '8', 'page')
        self.assertEqual(out[3].strip(), 'привет')
        self.assertIn('q=%D0%BF%D1%80%D0%B8%D0%B2%D0%B5%D1%82', ''.join(out[6].split()))
        # # cycles abc -> ABC -> абв -> АБВ -> 123: mixed text; Ё is the capital of ё (3: д е ё)
        out = self.run_browser('load', self.base+'/form', 'ok', '1', 'keys', '^2#2#2#2#2#2###333', 'edit')
        self.assertEqual(out[3].strip(), 'aAаА2aЁ')


    def test_attributes_keep_russian_letters(self):
        out = self.run_browser('load', self.base+'/cyr', 'page', 'ok', '2', 'page', 'load', self.base+'/cyr', 'ok', '3',
                               'request')
        self.assertIn('{1:ВК}', out[1])
        self.assertIn('[2][Найти]', out[1])
        self.assertIn('[Картинка]', out[1])
        self.assertIn('GET/echo?q=%D0%92%D0%9A', ''.join(out[3].split()))
        self.assertIn('GET /%D0%BF%D1%83%D1%82%D1%8C?%D0%B0=%D0%B1 HTTP/1.1', out[6])

    def test_keep_alive_reuses_the_connection(self):
        out = self.run_browser('load', self.base+'/form', 'load', self.base+'/chunked', 'page', 'load', self.base+'/redirect',
                               'page', 'load', self.base+'/echo/x', 'request', 'net')
        self.assertIn('chunk one chunk two', ' '.join(out[2].split()))
        self.assertIn('GET /echo/after', out[4])
        self.assertNotIn('Connection: close', out[6])
        self.assertIn('connections 1 reused 4 retries 0', out[7])

    def test_connection_close_is_not_reused(self):
        out = self.run_browser('load', self.base+'/close', 'load', self.base+'/echo/y', 'page', 'net')
        self.assertIn('GET /echo/y', out[2])
        self.assertIn('connections 2 reused 0 retries 0', out[3])

    def test_connection_closed_while_idle_is_retried(self):
        out = self.run_browser('load', self.base+'/stale', 'load', self.base+'/echo/z', 'page', 'net')
        self.assertIn('GET /echo/z', out[2])
        self.assertIn('connections 2 reused 1 retries 1', out[3])

    def test_headers_longer_than_the_buffer_and_early_hints(self):
        out = self.run_browser('load', self.base+'/huge-headers', 'page', 'status', 'cookies',
                               'load', self.base+'/early', 'page', 'net')
        self.assertIn('after huge headers', out[1])
        self.assertEqual(out[2].strip(), '')
        self.assertIn('late=1', out[3])  # a header after the long ones still counts
        self.assertIn('after early hints', out[5])
        self.assertIn('connections 1 reused 1', out[6])

    def images(self, text):
        """{src: (state, width, height, y)} from the "images" command."""
        found = {}
        for line in text.splitlines():
            words = line.split()
            if words and words[0] == 'image':
                width, height = map(int, words[5].split('x'))
                found[words[-1]] = (int(words[3]), width, height, int(words[7]))
        return found

    def test_pictures_load_on_request_and_move_the_text_below(self):
        out = self.run_browser('load', self.base+'/pictures', 'page', 'images', 'ok', '1', 'images', 'request')
        page = ' '.join(out[1].split())
        self.assertIn('[1][Photo]', page)
        self.assertIn('[2][картинка]', page)  # no alt
        self.assertIn('[webp]', page)
        self.assertIn('[Logo]', page)  # SVG: only its alt, not loadable
        self.assertIn('[7][Linked]', page)  # inside a link: the link stays a link
        before = self.images(out[2])
        self.assertEqual(sorted(before), ['/in-link.jpg', '/lazy.gif', '/moved.jpg', '/pic.jpg', '/pic.png', '/pic.webp',
                                          '/s200.jpg'])  # no counter pixel, no decoration, data-src, srcset
        self.assertTrue(all(state == 0 for state, *_ in before.values()))  # nothing fetched by itself
        after = self.images(out[4])
        self.assertEqual(after['/pic.jpg'][:3], (2, 170, 113))  # 300x200 to the screen width
        height_before = int(out[2].split()[2])
        self.assertEqual(int(out[4].split()[2]), height_before+113+4)
        self.assertIn('GET /pic.jpg HTTP/1.1', out[5])
        self.assertIn('Accept: image/jpeg,image/png,image/gif', out[5])
        self.assertIn('Accept-Encoding: identity', out[5])
        self.assertIn(f'Referer: {self.base}/', out[5])

    def test_key_nine_loads_all_pictures(self):
        out = self.run_browser('load', self.base+'/pictures', 'keys', '9', 'images', 'status', 'net')
        found = self.images(out[2])
        self.assertEqual(found['/pic.png'][:3], (2, 120, 60))
        self.assertEqual(found['/lazy.gif'][:3], (2, 100, 50))
        self.assertEqual(found['/moved.jpg'][0], 2)  # after a redirect
        self.assertEqual(found['/pic.webp'][0], 3)  # WebP: not decoded
        self.assertIn('Не показано картинок: 1', out[3])
        self.assertIn('connections 1 reused 8', out[4])  # all on the page's connection
        ys = sorted(y for state, w, h, y in found.values() if state == 2)
        heights = {y: h for state, w, h, y in found.values() if state == 2}
        for a, b in zip(ys, ys[1:]):
            self.assertGreaterEqual(b, a+heights[a])  # stacked, not overlapping
        out = self.run_browser('load', self.base+'/pictures', 'keys', '9', 'load', self.base+'/form', 'images')
        self.assertNotIn('image ', out[3])  # a new page starts without pictures

    def test_hidden_elements_and_style_rules(self):
        page = ' '.join(self.run_browser('load', self.base+'/hiding', 'page')[1].split())
        for shown in ('visible one', 'mobile ok', 'printed ok', 'screen ok', 'shown ok', 'commented ok', 'item one',
                      'item three', 'nested ok', 'after unclosed', 'nav text', 'article head', 'page foot'):
            self.assertIn(shown, page)
        for hidden in ('hidden attr', 'inner', 'bad link', 'ad text', 'cookie text', 'desktop text', 'icon',
                       'inline hidden', 'item hidden', 'unclosed para', 'dead link]'):
            self.assertNotIn(hidden, page)
        squeezed = ''.join(page.split())
        self.assertIn('[1]relative[2]jslink[3]onclicklink[4]buttonlinkdeadlink{5:v}[6][Go]', squeezed)

    def test_base_script_links_and_hidden_form_fields(self):
        out = self.run_browser('load', self.base+'/hiding', 'ok', '1', 'request', 'load', self.base+'/hiding', 'ok', '2',
                               'request', 'load', self.base+'/hiding', 'ok', '3', 'request', 'load', self.base+'/hiding',
                               'ok', '4', 'request', 'load', self.base+'/hiding', 'ok', '6', 'request')
        self.assertIn('GET /sub/page HTTP/1.1', out[2])  # <base href="/sub/">
        self.assertIn('GET /js-target HTTP/1.1', out[5])
        self.assertIn('GET /onclick-target HTTP/1.1', out[8])
        self.assertIn('GET /button-target HTTP/1.1', out[11])
        self.assertIn('GET /echo?trap=t&q=v HTTP/1.1', out[14])  # a field in a hidden block is still sent

    def test_reader_mode_skips_navigation(self):
        out = self.run_browser('load', self.base+'/hiding', 'keys', '7', 'page', 'keys', '7', 'page')
        page = ' '.join(out[2].split())
        self.assertIn('article head', page)  # the header of an article stays
        self.assertIn('body text', page)
        self.assertNotIn('nav text', page)
        self.assertNotIn('page foot', page)
        self.assertIn('nav text', ' '.join(out[4].split()))  # off again

    def test_script_redirect_only_on_an_empty_page_and_gzip_refresh(self):
        out = self.run_browser('load', self.base+'/js-redirect', 'request', 'load', self.base+'/js-no-redirect', 'request',
                               'load', self.base+'/gz-refresh', 'request')
        self.assertIn('GET /echo/js HTTP/1.1', out[1])
        self.assertIn('GET /js-no-redirect HTTP/1.1', out[3])
        self.assertIn('GET /echo/gz HTTP/1.1', out[5])  # <meta refresh> in a compressed page


if __name__ == '__main__':
    unittest.main()
