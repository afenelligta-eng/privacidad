"""Exporta lock.svg y unlock.svg a PNG (16, 32, 48, 128).
Uso:  pip install cairosvg  &&  python export_png.py
"""
import os
import cairosvg

HERE = os.path.dirname(os.path.abspath(__file__))
for name in ("lock", "unlock"):
    for size in (16, 32, 48, 128):
        cairosvg.svg2png(
            url=os.path.join(HERE, f"{name}.svg"),
            write_to=os.path.join(HERE, f"{name}-{size}.png"),
            output_width=size, output_height=size,
        )
print("PNG generados")
