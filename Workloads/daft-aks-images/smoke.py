"""Local correctness check for Daft's JPEG-to-Parquet path. No cloud access."""

from contextlib import chdir
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory

import daft
import daft.functions as F
from PIL import Image


def seed() -> dict[str, int | None]:
    expected = {}
    for index in range(1, 13):
        name = f"frame-{index:03}.jpg"
        shade = index * 16
        expected[name] = shade
        mode = "RGB" if index % 2 else "L"
        color = (shade,) * 3 if mode == "RGB" else shade
        Image.new(mode, (320 + index, 240), color).save(name)

    invalid = "broken.jpg"
    Path(invalid).write_bytes(b"not a JPEG")
    return {**expected, invalid: None}


def process(names: list[str], destination: str) -> None:
    frames = daft.from_pydict({"name": names})
    decoded = F.decode_image(F.download(frames["name"]), on_error="null", mode="RGB")
    thumbnail = F.encode_image(F.resize(decoded, 224, 224), "PNG")
    output = frames.select("name", thumbnail.alias("thumbnail"))
    output.write_parquet(destination)


def verify(destination: str, expected: dict[str, int | None]) -> None:
    rows = daft.read_parquet(destination).to_pylist()
    if sorted(row["name"] for row in rows) != sorted(expected):
        raise ValueError("Output IDs differ from the manifest or contain duplicates")
    for row in rows:
        name, data = row["name"], row["thumbnail"]
        if expected[name] is None:
            if data is not None:
                raise ValueError("Corrupt JPEG produced a thumbnail")
            continue
        with Image.open(BytesIO(data)) as image:
            if image.size != (224, 224) or image.mode != "RGB":
                raise ValueError(f"Unexpected thumbnail shape for {name}")
            if image.getextrema() != ((expected[name], expected[name]),) * 3:
                raise ValueError(f"Wrong pixels for {name}")


if __name__ == "__main__":
    # Relative paths avoid Daft 0.6.2 interpreting Windows file URIs as /C:/...
    with TemporaryDirectory() as directory, chdir(directory):
        expected = seed()
        process(list(expected), "results")
        verify("results", expected)
        print(f"Daft {daft.__version__}: {len(expected) - 1} RGB thumbnails verified, 1 corrupt input flagged")
