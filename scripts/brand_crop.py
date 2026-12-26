#!/usr/bin/env python3
"""MFC의 고양이 그림(트레이스)을 docs/brand/trace-card.webp(홈페이지의 트레이스 카드 그림)에서 만든다.

    python scripts/brand_crop.py        Pillow가 필요하다(그림을 다시 만들 때만. 실행과 빌드에는 필요 없다)

  assets/trace.png                          README의 머리 그림: docs/brand/banner-base.png에 둥근 카드와 이름을 얹은 것
  src/hacknyang/static/trace-mark.png       얼굴을 가까이 잡은 그림(48px 이하: 옆 메뉴, 보고서 머리, 탭 아이콘)
  installer/windows/mfc.ico                 16~48px는 얼굴, 64px부터는 카드
테두리의 굵기와 색은 홈페이지(css/site.css의 .ring)와 같다. 출처는 docs/brand/PROVENANCE.md.
"""
import io
import struct
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
RING, INK = "#19d3e0", "#3b2519"        # 홈페이지 .c-trace의 --c와 --ink
FACE = (47, 0, 261, 214)                # 귀까지 머리 전체가 원 안 가운데 오는 네모. 300px 원본 안
BIG = 1408                              # 작업 크기: 아래 그림은 모두 이것을 줄인 것
SMALL = 48                              # 이 크기까지는 얼굴, 그보다 크면 카드
BADGE = (318, 176, 260)                 # 머리 그림에서 둥근 카드의 가운데(x, y)와 지름
NAME = ((656, 131), "Trace", " (트레이스)")


def disc(margin):
    m = Image.new("L", (BIG, BIG), 0)
    ImageDraw.Draw(m).ellipse((margin, margin, BIG - 1 - margin, BIG - 1 - margin), fill=255)
    return m


def card(picture, ink=2.5 / 124, ring=.045):
    """테두리를 두른 둥근 그림. ink와 ring은 전체에 대한 굵기의 비율."""
    ink, edge = BIG * ink, BIG * (ink + ring)
    side = round(BIG - 2 * edge)
    at = round(edge)
    c = Image.new("RGBA", (BIG, BIG), RING)
    c.paste(picture.resize((side, side), Image.LANCZOS), (at, at), disc(edge).crop((at, at, at + side, at + side)))
    out = Image.new("RGBA", (BIG, BIG), INK)
    out.paste(c, (0, 0), disc(ink))
    out.putalpha(disc(0))
    return out


def ico(path, frames):
    """크기마다 PNG 하나를 담은 .ico."""
    head = struct.pack("<HHH", 0, 1, len(frames))
    at = len(head) + 16 * len(frames)
    table, data = b"", b""
    for size, image in frames:
        b = io.BytesIO()
        image.save(b, "PNG", optimize=True)
        blob = b.getvalue()
        table += struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(blob), at + len(data))
        data += blob
    path.write_bytes(head + table + data)


def font(size, weight):
    f = ImageFont.truetype(str(ROOT / "src/hacknyang/static/fonts/PretendardVariable.woff2"), size)
    f.set_variation_by_axes([weight])
    return f


def banner(whole):
    out = Image.open(ROOT / "docs/brand/banner-base.png").convert("RGB")
    x, y, d = BADGE
    badge = whole.resize((d, d), Image.LANCZOS)
    out.paste(badge, (x - d // 2, y - d // 2), badge)
    draw = ImageDraw.Draw(out)
    (left, top), english, korean = NAME
    big, small = font(80, 750), font(60, 600)
    base = top + big.getmetrics()[0]
    draw.text((left, base), english, font=big, fill="white", anchor="ls")
    draw.text((left + draw.textlength(english, font=big), base), korean, font=small, fill="white", anchor="ls")
    return out


def main() -> None:
    picture = Image.open(ROOT / "docs/brand/trace-card.webp").convert("RGB")
    assert picture.size == (300, 300) and min(FACE) >= 0 and max(FACE) <= 300, "얼굴 네모는 원본 안에 있어야 한다"
    whole, face = card(picture), card(picture.crop(FACE), ink=0, ring=.06)

    def at(size, source=None):
        return (source or (face if size <= SMALL else whole)).resize((size, size), Image.LANCZOS)

    banner(whole).save(ROOT / "assets/trace.png", optimize=True)
    at(192, face).save(ROOT / "src/hacknyang/static/trace-mark.png", optimize=True)
    ico(ROOT / "installer/windows/mfc.ico", [(n, at(n)) for n in (16, 20, 24, 32, 40, 48, 64, 128, 256)])
    print("assets/trace.png, src/hacknyang/static/trace-mark.png, installer/windows/mfc.ico")


if __name__ == "__main__":
    main()
