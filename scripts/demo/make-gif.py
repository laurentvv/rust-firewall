"""Assembles the frames recorded in Windows Sandbox into docs/demo.gif.

Usage: python make-gif.py <demo-out dir> <output.gif>
Draws a mouse pointer on each frame (screen capture does not include it), drops
frames identical to the previous one and keeps real timings.
"""
import csv
import sys
from pathlib import Path

from PIL import Image, ImageChops, ImageDraw

SPEED = 1.5  # playback speed-up; the live demo is slower than a README GIF should be
WIDTH = 960  # output width in pixels; keeps the GIF light enough for a README


def draw_pointer(image: Image.Image, x: int, y: int) -> None:
    draw = ImageDraw.Draw(image)
    arrow = [(x, y), (x, y + 17), (x + 4, y + 13), (x + 8, y + 21), (x + 11, y + 20), (x + 7, y + 12), (x + 13, y + 12)]
    draw.polygon(arrow, fill="white", outline="black")


def main() -> None:
    out_dir, target = Path(sys.argv[1]), Path(sys.argv[2])
    rows = list(csv.DictReader((out_dir / "frames.csv").open(encoding="utf-8")))
    frames: list[Image.Image] = []
    durations: list[int] = []
    previous = None
    for row, following in zip(rows, rows[1:] + [None]):
        image = Image.open(out_dir / "frames" / row["frame"]).convert("RGB")
        cx, cy = int(row["cx"]) - int(row["l"]), int(row["cy"]) - int(row["t"])
        if 0 <= cx < image.width and 0 <= cy < image.height:
            draw_pointer(image, cx, cy)
        height = round(image.height * WIDTH / image.width)
        image = image.resize((WIDTH, height), Image.LANCZOS)
        duration = (int(following["ms"]) - int(row["ms"])) if following else 2500
        # Idle stretches are shortened: the GIF is a quick tour, not a screen recording.
        duration = max(40, round(min(duration, 700) / SPEED))
        if previous is not None and ImageChops.difference(image, previous).getbbox() is None:
            durations[-1] += duration
            continue
        frames.append(image)
        durations.append(duration)
        previous = image
    palette = [f.quantize(colors=128, method=Image.Quantize.MEDIANCUT, dither=Image.Dither.NONE) for f in frames]
    target.parent.mkdir(parents=True, exist_ok=True)
    palette[0].save(target, save_all=True, append_images=palette[1:], duration=durations, loop=0, optimize=True, disposal=1)
    print(f"{target}: {len(frames)} frames, {target.stat().st_size / 1024:.0f} KiB")


if __name__ == "__main__":
    main()
