"""Antialiased bitmap fonts for the browser from Nokia Standard Multiscript.

The format ("AF" v1) is the one of the explay-b220 firmware's EDITOR.GO1
(tools/build_editor.py there): a glyph table, then packed 4-bit alpha masks.
"""
import math
import struct

from .paths import FONTS

FONT = FONTS/'NokiaStandardMultiscript.ttf'
BOLD = FONTS/'NokiaStandardMultiscript-Bold.ttf'
# Latin, Latin-1, Cyrillic and common punctuation.
CHARACTERS = ([*range(0x20, 0x7f), *range(0xa0, 0x100), *range(0x401, 0x460), 0x2013, 0x2014, 0x2018, 0x2019,
               0x201c, 0x201d, 0x2022, 0x2026, 0x2116, 0x20ac])


def rasterise(pixels, path=FONT):
    """AF v1: BF-style glyph table, followed by packed 4-bit alpha masks.

    Crop excessive TTF line metrics to the actual character bounds. Each glyph
    starts on a byte boundary; its alpha pixels run across rows, high nibble first.
    Supersampling and stem gain follow the firmware's antialiased font approach.
    """
    from PIL import Image, ImageDraw, ImageFont
    if not path.exists():
        raise ValueError(f'Nokia font is missing: {path} (see tools/fetch_inputs.py)')
    scale = 4
    font = ImageFont.truetype(str(path), pixels*scale)
    bounds = {c: font.getbbox(chr(c), anchor='ls') for c in CHARACTERS}
    top = math.floor(min(b[1] for b in bounds.values())/scale)
    bottom = math.ceil(max(b[3] for b in bounds.values())/scale)
    height = bottom-top
    entries, masks = [], bytearray()
    for c in CHARACTERS:
        left = min(0, math.floor(bounds[c][0]/scale))
        advance = max(1, round(font.getlength(chr(c))/scale))
        width = max(advance, math.ceil(bounds[c][2]/scale))-left
        image = Image.new('L', (width*scale, height*scale))
        ImageDraw.Draw(image).text((-left*scale, -top*scale), chr(c), font=font,
                                   fill=255, anchor='ls')
        image = image.resize((width, height), Image.Resampling.BOX)
        data = bytearray((width*height+1)//2)
        for i, value in enumerate(image.getdata()):
            alpha = (min(255, round(value*1.35))*15+127)//255
            data[i//2] |= alpha << 4 if i % 2 == 0 else alpha
        entries.append((c, advance, width, len(masks)))
        masks += data
    header = b'AF'+bytes([1, height, -top, 0])+struct.pack('>H', len(entries))
    return header+b''.join(struct.pack('>HBBI', *e) for e in entries)+masks
