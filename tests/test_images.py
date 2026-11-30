"""src/image.c on the PC (browser_host.exe decode): JPEG, PNG and GIF of many
kinds, made by Pillow, decoded and scaled, then compared with Pillow's own
decoding scaled the same way (box filter)."""
from pathlib import Path
import io
import subprocess
import tempfile
import unittest

from PIL import Image, ImageDraw

from tools.paths import BEARSSL as BEARSSL_DIR, CERTIFICATES

MAX_W, MAX_H = 170, 300


def picture(width, height, mode='RGB'):
    """A test picture with gradients, edges and text-like detail."""
    image = Image.new('RGB', (width, height))
    pixels = image.load()
    for y in range(height):
        for x in range(width):
            # smooth: an integer box filter and Pillow's fractional one agree on it (not on noise)
            pixels[x, y] = (x*255//max(width-1, 1), y*255//max(height-1, 1), (x+y)*255//(width+height))
    draw = ImageDraw.Draw(image)
    draw.rectangle([width//4, height//4, width//2, height//2], fill=(250, 250, 30))
    draw.ellipse([width//2, height//3, width-5, height-5], outline=(0, 0, 0), width=3)
    return image.convert(mode)


def box(image, width, height):
    """image.c's box filter: input column x to output floor(x*width/in_width), the same for rows."""
    image = image.convert('RGB')
    source = image.load()
    sums = [[[0, 0, 0, 0] for _ in range(width)] for _ in range(height)]
    for y in range(image.height):
        row = sums[y*height//image.height]
        for x in range(image.width):
            cell, pixel = row[x*width//image.width], source[x, y]
            cell[0] += pixel[0]; cell[1] += pixel[1]; cell[2] += pixel[2]; cell[3] += 1
    out = Image.new('RGB', (width, height))
    out.putdata([tuple(round(v/max(cell[3], 1)) for v in cell[:3]) for row in sums for cell in row])
    return out


def palette(image):
    return image.convert('P', palette=Image.Palette.ADAPTIVE, dither=Image.Dither.NONE)


class ImageDecodeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not (BEARSSL_DIR/'inc/bearssl.h').exists() or not CERTIFICATES.exists():
            raise unittest.SkipTest('BearSSL and cacert.pem required')
        from tools.build_browser import build_host
        cls.exe = build_host()
        cls.folder = tempfile.TemporaryDirectory()

    @classmethod
    def tearDownClass(cls):
        cls.folder.cleanup()

    def decode(self, data, name):
        source = Path(self.folder.name)/name
        target = source.with_suffix('.ppm')
        source.write_bytes(data)
        out = subprocess.run([str(self.exe), 'decode', str(source), str(MAX_W), str(MAX_H), str(target)],
                             capture_output=True, timeout=60).stdout.decode()
        words = out.split()
        result, size = int(words[1]), words[3]
        return result, (Image.open(target).convert('RGB') if result == 0 else None), size

    def expect(self, reference, data, name, tolerance, scale=8):
        result, decoded, _ = self.decode(data, name)
        self.assertEqual(result, 0, name)
        if scale != 8:  # a JPEG decoded at scale/8: each 8x8 block to scale x scale pixels
            reference = reference.resize(((reference.width*scale+7)//8, (reference.height*scale+7)//8), Image.BOX)
        width = min(reference.width, MAX_W)
        height = max(1, reference.height*width//reference.width)
        if height > MAX_H:
            height = MAX_H
            width = max(1, reference.width*height//reference.height)
        self.assertLessEqual(abs(decoded.width-width), 1, name)
        self.assertLessEqual(abs(decoded.height-height), 1, name)
        expected = box(reference, *decoded.size)
        a, b = expected.tobytes(), decoded.tobytes()
        error = sum(abs(x-y) for x, y in zip(a, b))/len(a)
        self.assertLess(error, tolerance, f'{name}: mean error {error:.1f}')
        return decoded

    def jpeg(self, image, **options):
        stream = io.BytesIO()
        image.save(stream, 'JPEG', quality=90, **options)
        return stream.getvalue()

    def test_jpeg_full_scale(self):
        image = picture(300, 200)
        for subsampling in (0, 1, 2):  # 4:4:4, 4:2:2, 4:2:0
            data = self.jpeg(image, subsampling=subsampling)
            self.expect(Image.open(io.BytesIO(data)), data, f'small{subsampling}.jpg', 4)
        gray = picture(200, 150, 'L')
        data = self.jpeg(gray)
        self.expect(Image.open(io.BytesIO(data)), data, 'gray.jpg', 4)

    def test_jpeg_eighth_scale_and_progressive(self):
        image = picture(1200, 800)
        for name, options in (('large.jpg', {}), ('progressive.jpg', {'progressive': True}),
                              ('restart.jpg', {'restart_marker_blocks': 3})):
            data = self.jpeg(image, **options)
            decoded = self.expect(Image.open(io.BytesIO(data)), data, name, 4, scale=1)
            self.assertEqual(decoded.width, 150)  # 1200/8: one pixel per block, not 170

    def test_jpeg_half_and_quarter_scale(self):
        for width, scale in ((780, 2), (600, 4), (400, 4)):  # the smallest scale at least 170 wide
            for name, options in ((f'base{width}.jpg', {}), (f'restart{width}.jpg', {'restart_marker_blocks': 2})):
                image = picture(width, width*2//3)
                data = self.jpeg(image, **options)
                self.expect(Image.open(io.BytesIO(data)), data, name, 4, scale=scale)

    def test_progressive_jpeg_all_scans(self):
        # the scale each gets within the 256 KB coefficient budget: 4:4:4 (0) keeps three times
        # the blocks of 4:2:0 (2), so 600 at 4:4:4 falls back to the first scan alone (1/8)
        for width, scales in ((600, {0: 1, 2: 2, 'gray': 4}), (280, {0: 4, 2: 8, 'gray': 8}), (120, {0: 8, 2: 8, 'gray': 8})):
            image = picture(width, width*2//3)
            for subsampling in (0, 2):
                scale = scales[subsampling]
                for restart in (0, 3):
                    options = {'progressive': True, 'subsampling': subsampling}
                    if restart:
                        options['restart_marker_blocks'] = restart
                    data = self.jpeg(image, **options)
                    name = f'progressive{width}-{subsampling}-{restart}.jpg'
                    self.expect(Image.open(io.BytesIO(data)), data, name, 4, scale=scale)
            gray = image.convert('L')
            data = self.jpeg(gray, progressive=True)
            self.expect(Image.open(io.BytesIO(data)), data, f'progressive-gray{width}.jpg', 4, scale=scales['gray'])

    def test_progressive_jpeg_cut_short_is_coarser_not_broken(self):
        data = self.jpeg(picture(400, 300), progressive=True)
        result, decoded, _ = self.decode(data[:len(data)*2//3], 'cut-progressive.jpg')
        self.assertEqual(result, 0)
        self.assertEqual(decoded.height, 127)  # all rows (300*170/400): the later scans only add detail

    def test_jpeg_cut_short_shows_the_top(self):
        data = self.jpeg(picture(400, 400))
        result, decoded, _ = self.decode(data[:len(data)//2], 'half.jpg')
        self.assertEqual(result, 0)
        self.assertGreater(decoded.height, 20)
        self.assertLess(decoded.height, 150)

    def test_png_kinds(self):
        image = picture(240, 160)
        kinds = {'rgb': image, 'gray': image.convert('L'), 'palette': palette(image),
                 'one-bit': image.convert('1'), 'rgba': image.convert('RGBA')}
        for name, kind in kinds.items():
            stream = io.BytesIO()
            kind.save(stream, 'PNG')
            self.expect(kind, stream.getvalue(), f'{name}.png', 3)
        rgba = image.convert('RGBA')
        rgba.putalpha(Image.linear_gradient('L').resize(rgba.size))
        stream = io.BytesIO()
        rgba.save(stream, 'PNG')
        white = Image.new('RGB', rgba.size, (255, 255, 255))
        white.paste(rgba, mask=rgba.split()[3])  # transparency over white
        self.expect(white, stream.getvalue(), 'alpha.png', 4)  # x/255 by a shift
        sixteen = io.BytesIO()
        Image.open(io.BytesIO(stream.getvalue())).convert('I;16').save(sixteen, 'PNG')
        result, _, _ = self.decode(sixteen.getvalue(), 'sixteen.png')
        self.assertEqual(result, 0)

    def test_gif_plain_and_interlaced(self):
        image = palette(picture(200, 120))
        for name, options in (('plain.gif', {}), ('interlaced.gif', {'interlace': True})):
            stream = io.BytesIO()
            image.save(stream, 'GIF', **options)
            self.expect(image, stream.getvalue(), name, 3)

    def test_unsupported_and_broken(self):
        stream = io.BytesIO()
        picture(64, 64).save(stream, 'WEBP')
        self.assertEqual(self.decode(stream.getvalue(), 'x.webp')[0], 1)  # IMAGE_FORMAT
        self.assertEqual(self.decode(b'\xff\xd8\xff\xe0garbage', 'bad.jpg')[0], 2)  # IMAGE_BROKEN
        stream = io.BytesIO()
        picture(64, 64).save(stream, 'PNG')
        self.assertNotEqual(self.decode(stream.getvalue()[:40], 'cut.png')[0], 0)
        for kind in ('PNG', 'GIF'):  # over 640x480 pixels: too slow for the phone (IMAGE_LARGE)
            stream = io.BytesIO()
            Image.new('RGB', (800, 700), (10, 20, 30)).save(stream, kind)
            self.assertEqual(self.decode(stream.getvalue(), 'large.'+kind.lower())[0], 4)


if __name__ == '__main__':
    unittest.main()
