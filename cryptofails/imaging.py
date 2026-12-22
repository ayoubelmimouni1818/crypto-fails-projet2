import math
from collections import Counter
from pathlib import Path
from PIL import Image, ImageDraw

from cryptofails.common import ASSETS_DIR

BLOCK_SIZE = 16
TEST_IMAGE_PATH = ASSETS_DIR / "test_image.png"


def generate_test_image(path: Path = TEST_IMAGE_PATH, size: tuple[int, int] = (256, 256)) -> Path:
    """Crée une image simple avec de grands aplats de couleur (multiple de 16)."""
    if size[0] % BLOCK_SIZE != 0 or size[1] % BLOCK_SIZE != 0:
        raise ValueError("Les dimensions doivent être des multiples de 16.")

    img = Image.new("RGB", size, "white")
    draw = ImageDraw.Draw(img)
    w, h = size
    draw.rectangle([w // 8, h // 8, w * 7 // 8, h * 7 // 8], fill="black")
    draw.ellipse([w // 4, h // 4, w * 3 // 4, h * 3 // 4], fill="white")
    draw.rectangle([w * 3 // 8, h * 3 // 8, w * 5 // 8, h * 5 // 8], fill="#1f6feb")

    path.parent.mkdir(parents=True, exist_ok=True)
    img.save(path)
    return path


def load_rgb_image(path: Path) -> Image.Image:
    return Image.open(path).convert("RGB")


def to_raw(img: Image.Image) -> bytes:
    """Convertit une image RGB en octets bruts (pixels non compressés)."""
    return img.convert("RGB").tobytes()


def from_raw(data: bytes, size: tuple[int, int]) -> Image.Image:
    """Reconstruit une image RGB à partir d'octets bruts (taille exacte requise)."""
    expected = size[0] * size[1] * 3
    if len(data) != expected:
        raise ValueError(f"Taille invalide : {len(data)} octets reçus, {expected} attendus.")
    return Image.frombytes("RGB", size, data)


def count_duplicate_blocks(data: bytes, block_size: int = BLOCK_SIZE) -> int:
    """Compte combien de blocs de 16 octets apparaissent plus d'une fois."""
    total_blocks = len(data) // block_size
    if total_blocks == 0:
        return 0
    blocks = [data[i * block_size : (i + 1) * block_size] for i in range(total_blocks)]
    unique_blocks = len(set(blocks))
    return total_blocks - unique_blocks


def shannon_entropy(data: bytes) -> float:
    """Calcule l'entropie de Shannon en bits par octet (0 = uniforme, 8 = aléatoire)."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def save_side_by_side(left: Image.Image, right: Image.Image, out_path: Path, gap: int = 16) -> Path:
    """Assemble deux images côte à côte pour faciliter les captures du rapport."""
    w = left.width + right.width + gap
    h = max(left.height, right.height)
    canvas = Image.new("RGB", (w, h), "#1e1e1e")
    canvas.paste(left, (0, 0))
    canvas.paste(right, (left.width + gap, 0))
    out_path.parent.mkdir(parents=True, exist_ok=True)
    canvas.save(out_path)
    return out_path
