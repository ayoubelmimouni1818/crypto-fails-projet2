import base64
import hmac
import json
import os
import re
import time
from pathlib import Path
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

BASE_DIR = Path(__file__).resolve().parent.parent
ASSETS_DIR = BASE_DIR / "assets"
DATA_DIR = BASE_DIR / "data"
OUTPUTS_DIR = BASE_DIR / "outputs"

TOKEN_TTL_SECONDS = 15 * 60  # Expiration des tokens : 15 minutes
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_-]{3,32}$")


class Clock:
    """Horloge injectable : réelle par défaut, ou figée pour des tests reproductibles."""

    def __init__(self, fixed_time: float | None = None):
        self._fixed_time = fixed_time

    def now(self) -> float:
        return self._fixed_time if self._fixed_time is not None else time.time()

    def advance(self, seconds: float) -> None:
        if self._fixed_time is None:
            raise RuntimeError("Impossible d'avancer une horloge réelle.")
        self._fixed_time += seconds


def validate_username(username: str) -> str:
    if not isinstance(username, str) or not USERNAME_RE.match(username):
        raise ValueError("Identifiant invalide (3 à 32 caractères : lettres, chiffres, _ ou -).")
    return username


def validate_password(password: str) -> str:
    if not isinstance(password, str) or len(password) < 8:
        raise ValueError("Mot de passe trop court (8 caractères minimum).")
    return password


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    kdf = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1)
    digest = kdf.derive(password.encode("utf-8"))
    return f"scrypt${base64.b64encode(salt).decode('ascii')}${base64.b64encode(digest).decode('ascii')}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        algo, salt_b64, digest_b64 = stored_hash.split("$", 2)
        if algo != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)
        kdf = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1)
        actual = kdf.derive(password.encode("utf-8"))
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def load_json(path: Path, default):
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


def save_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    tmp_path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp_path, path)


def validate_export_name(name: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", name):
        raise ValueError("Nom d'export invalide (utilisez uniquement lettres, chiffres, _ ou -).")
    return name
