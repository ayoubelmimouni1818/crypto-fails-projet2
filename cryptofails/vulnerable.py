import base64
import json
import random
import string
from pathlib import Path
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from cryptofails.common import (
    DATA_DIR,
    TOKEN_TTL_SECONDS,
    Clock,
    hash_password,
    load_json,
    save_json,
    validate_password,
    validate_username,
    verify_password,
    validate_export_name,
)
from cryptofails.imaging import from_raw, to_raw

# [VULN C3] Clé AES-256 codée en dur dans le source, partagée par tous les utilisateurs
HARDCODED_KEY = bytes.fromhex(
    "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
)

# [VULN C4] Nonce fixe réutilisé à chaque export AES-CTR (sans MAC)
FIXED_CTR_NONCE = b"\x00" * 16


class VulnerableApp:
    """Application de démonstration contenant uniquement les 4 erreurs C1..C4."""

    def __init__(self, data_dir: Path | None = None, clock: Clock | None = None):
        self.data_dir = data_dir or (DATA_DIR / "vuln")
        self.exports_dir = self.data_dir / "exports"
        self.users_path = self.data_dir / "users.json"
        self.notes_path = self.data_dir / "notes.json"
        self.resets_path = self.data_dir / "resets.json"
        self.clock = clock or Clock()

    def _users(self) -> dict:
        return load_json(self.users_path, {})

    def _notes(self) -> list:
        return load_json(self.notes_path, [])

    def _resets(self) -> list:
        return load_json(self.resets_path, [])

    def register(self, username: str, password: str) -> None:
        username = validate_username(username)
        password = validate_password(password)
        users = self._users()
        if username in users:
            raise ValueError(f"Utilisateur '{username}' déjà existant.")
        users[username] = {
            "password_hash": hash_password(password),
            "created_at": int(self.clock.now()),
        }
        save_json(self.users_path, users)

    def login(self, username: str, password: str) -> bool:
        users = self._users()
        user = users.get(username)
        if not user:
            return False
        return verify_password(password, user["password_hash"])

    def _derive_user_key(self, username: str) -> bytes:
        # [VULN C3] Ignore username : renvoie toujours la même clé codée en dur
        return HARDCODED_KEY

    def _encrypt_bytes(self, plaintext: bytes, key: bytes) -> str:
        # [VULN C1] Chiffrement AES-ECB (pas de nonce/IV, blocs identiques -> même chiffré)
        padder = padding.PKCS7(128).padder()
        padded = padder.update(plaintext) + padder.finalize()
        cipher = Cipher(algorithms.AES(key), modes.ECB())
        encryptor = cipher.encryptor()
        ct = encryptor.update(padded) + encryptor.finalize()
        return base64.b64encode(ct).decode("ascii")

    def _decrypt_bytes(self, payload_b64: str, key: bytes) -> bytes:
        # [VULN C1] Déchiffrement AES-ECB correspondant
        ct = base64.b64decode(payload_b64)
        cipher = Cipher(algorithms.AES(key), modes.ECB())
        decryptor = cipher.decryptor()
        padded = decryptor.update(ct) + decryptor.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        return unpadder.update(padded) + unpadder.finalize()

    def add_note(self, username: str, title: str, content: str) -> dict:
        if username not in self._users():
            raise ValueError(f"Utilisateur inconnu : {username}")
        notes = self._notes()
        key = self._derive_user_key(username)
        note = {
            "id": len(notes) + 1,
            "username": username,
            "title": title,
            "ciphertext": self._encrypt_bytes(content.encode("utf-8"), key),
            "created_at": int(self.clock.now()),
        }
        notes.append(note)
        save_json(self.notes_path, notes)
        return note

    def read_note(self, username: str, note_id: int) -> str:
        notes = self._notes()
        for note in notes:
            if note["id"] == note_id and note["username"] == username:
                key = self._derive_user_key(username)
                return self._decrypt_bytes(note["ciphertext"], key).decode("utf-8")
        raise KeyError(f"Note {note_id} introuvable pour '{username}'.")

    def request_reset(self, username: str) -> str:
        if username not in self._users():
            raise ValueError(f"Utilisateur inconnu : {username}")
        # [VULN C2] Token généré avec random initialisé sur la seconde courante
        random.seed(int(self.clock.now()))
        alphabet = string.ascii_letters + string.digits
        token = "".join(random.choices(alphabet, k=32))
        resets = self._resets()
        resets.append(
            {
                "username": username,
                "token": token,
                "expires_at": int(self.clock.now()) + TOKEN_TTL_SECONDS,
                "used": False,
            }
        )
        save_json(self.resets_path, resets)
        return token

    def confirm_reset(self, username: str, token: str, new_password: str) -> bool:
        new_password = validate_password(new_password)
        now = int(self.clock.now())
        resets = self._resets()
        for rec in resets:
            if (
                rec["username"] == username
                and rec["token"] == token
                and not rec["used"]
                and now <= rec["expires_at"]
            ):
                rec["used"] = True
                save_json(self.resets_path, resets)
                users = self._users()
                users[username]["password_hash"] = hash_password(new_password)
                save_json(self.users_path, users)
                return True
        return False

    def issue_temp_password(self, username: str) -> str:
        users = self._users()
        if username not in users:
            raise ValueError(f"Utilisateur inconnu : {username}")
        # [VULN C2] Mot de passe temporaire généré avec random (graine = seconde courante)
        random.seed(int(self.clock.now()))
        alphabet = string.ascii_letters + string.digits + "!@#$%"
        temp_pwd = "".join(random.choices(alphabet, k=12))
        users[username]["password_hash"] = hash_password(temp_pwd)
        save_json(self.users_path, users)
        return temp_pwd

    def export_backup(self, username: str, export_name: str, extra_text: str = "") -> Path:
        export_name = validate_export_name(export_name)
        user_notes = [n for n in self._notes() if n["username"] == username]
        payload = json.dumps(
            {"user": username, "notes_count": len(user_notes), "extra": extra_text},
            ensure_ascii=False,
        ).encode("utf-8")
        key = self._derive_user_key(username)
        # [VULN C4] AES-CTR avec nonce constant FIXED_CTR_NONCE et sans MAC
        cipher = Cipher(algorithms.AES(key), modes.CTR(FIXED_CTR_NONCE))
        encryptor = cipher.encryptor()
        ct = encryptor.update(payload) + encryptor.finalize()
        self.exports_dir.mkdir(parents=True, exist_ok=True)
        out_path = self.exports_dir / f"{export_name}.json"
        save_json(
            out_path,
            {
                "mode": "AES-CTR",
                "nonce": base64.b64encode(FIXED_CTR_NONCE).decode("ascii"),
                "ciphertext": base64.b64encode(ct).decode("ascii"),
            },
        )
        return out_path

    def import_backup(self, username: str, backup_path: Path) -> dict:
        data = load_json(backup_path, None)
        if not data:
            raise FileNotFoundError(f"Sauvegarde introuvable : {backup_path}")
        nonce = base64.b64decode(data["nonce"])
        ct = base64.b64decode(data["ciphertext"])
        key = self._derive_user_key(username)
        # [VULN C4] Aucune vérification d'intégrité (pas de MAC) avant déchiffrement
        cipher = Cipher(algorithms.AES(key), modes.CTR(nonce))
        decryptor = cipher.decryptor()
        plaintext = decryptor.update(ct) + decryptor.finalize()
        return json.loads(plaintext.decode("utf-8"))

    def encrypt_image(self, image_path: Path, out_path: Path) -> dict:
        from cryptofails.imaging import count_duplicate_blocks, load_rgb_image, shannon_entropy

        img = load_rgb_image(image_path)
        raw = to_raw(img)
        key = self._derive_user_key("image")
        # [VULN C1] Chiffrement AES-ECB directement sur les pixels bruts RGB
        cipher = Cipher(algorithms.AES(key), modes.ECB())
        encryptor = cipher.encryptor()
        ct = encryptor.update(raw) + encryptor.finalize()
        out_img = from_raw(ct, img.size)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_img.save(out_path)
        return {
            "duplicate_blocks": count_duplicate_blocks(ct),
            "entropy": round(shannon_entropy(ct), 4),
            "out_path": str(out_path),
        }
