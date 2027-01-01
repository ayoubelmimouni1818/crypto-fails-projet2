import base64
import hashlib
import hmac
import json
import os
import secrets
import string
from pathlib import Path
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from cryptofails.common import (
    DATA_DIR,
    TOKEN_TTL_SECONDS,
    Clock,
    hash_password,
    load_json,
    save_json,
    validate_export_name,
    validate_password,
    validate_username,
    verify_password,
)
from cryptofails.imaging import from_raw, to_raw


# [FIX C3] Clé maître lue depuis l'environnement (refus de démarrer si absente)
def _load_master_key() -> bytes:
    raw = os.environ.get("MASTER_KEY")
    if not raw:
        raise RuntimeError(
            "Variable d'environnement MASTER_KEY absente. "
            "Définis-la en hexadécimal (64 caractères) ou base64."
        )
    try:
        key = bytes.fromhex(raw)
    except ValueError:
        key = base64.b64decode(raw)
    if len(key) != 32:
        raise RuntimeError("MASTER_KEY doit faire exactement 32 octets (AES-256).")
    return key


class SecureApp:
    """Application corrigée : mêmes fonctionnalités, uniquement les 4 blocs [FIX C1..C4]."""

    def __init__(self, data_dir: Path | None = None, clock: Clock | None = None):
        self.master_key = _load_master_key()
        self.data_dir = data_dir or (DATA_DIR / "secure")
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

    def _derive_user_key(self, username: str, length: int = 32, purpose: str = "notes") -> bytes:
        # [FIX C3] Dérivation d'une clé unique par utilisateur via HKDF-SHA256
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=length,
            salt=None,
            info=f"{purpose}:{username}".encode("utf-8"),
        )
        return hkdf.derive(self.master_key)

    def _encrypt_bytes(self, plaintext: bytes, key: bytes) -> str:
        # [FIX C1] Chiffrement authentifié AES-GCM avec nonce aléatoire unique (12 octets)
        nonce = os.urandom(12)
        aesgcm = AESGCM(key)
        ct_with_tag = aesgcm.encrypt(nonce, plaintext, None)
        return base64.b64encode(nonce + ct_with_tag).decode("ascii")

    def _decrypt_bytes(self, payload_b64: str, key: bytes) -> bytes:
        # [FIX C1] Déchiffrement AES-GCM (lève InvalidTag si clé fausse ou donnée modifiée)
        blob = base64.b64decode(payload_b64)
        nonce, ct_with_tag = blob[:12], blob[12:]
        aesgcm = AESGCM(key)
        return aesgcm.decrypt(nonce, ct_with_tag, None)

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
        # [FIX C2] Générateur cryptographiquement sûr (secrets)
        token = secrets.token_urlsafe(32)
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
            # Durcissement bonus (non compté comme erreur) : compare_digest sur octets UTF-8
            if (
                rec["username"] == username
                and hmac.compare_digest(rec["token"].encode("utf-8"), token.encode("utf-8"))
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
        # [FIX C2] Mot de passe temporaire généré avec secrets.choice
        alphabet = string.ascii_letters + string.digits + "!@#$%"
        temp_pwd = "".join(secrets.choice(alphabet) for _ in range(12))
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
        # [FIX C4] Clés distinctes (chiffrement + MAC) issues de HKDF + nonce aléatoire unique
        derived = self._derive_user_key(username, length=64, purpose="export")
        enc_key, mac_key = derived[:32], derived[32:]
        nonce = os.urandom(16)
        cipher = Cipher(algorithms.AES(enc_key), modes.CTR(nonce))
        encryptor = cipher.encryptor()
        ct = encryptor.update(payload) + encryptor.finalize()
        tag = hmac.new(mac_key, nonce + ct, hashlib.sha256).digest()
        self.exports_dir.mkdir(parents=True, exist_ok=True)
        out_path = self.exports_dir / f"{export_name}.json"
        save_json(
            out_path,
            {
                "mode": "AES-CTR+HMAC-SHA256",
                "nonce": base64.b64encode(nonce).decode("ascii"),
                "ciphertext": base64.b64encode(ct).decode("ascii"),
                "hmac": base64.b64encode(tag).decode("ascii"),
            },
        )
        return out_path

    def import_backup(self, username: str, backup_path: Path) -> dict:
        data = load_json(backup_path, None)
        if not data:
            raise FileNotFoundError(f"Sauvegarde introuvable : {backup_path}")
        nonce = base64.b64decode(data["nonce"])
        ct = base64.b64decode(data["ciphertext"])
        provided_tag = base64.b64decode(data["hmac"])
        derived = self._derive_user_key(username, length=64, purpose="export")
        enc_key, mac_key = derived[:32], derived[32:]
        # [FIX C4] Vérification HMAC-SHA256 en temps constant (bonus : compare_digest)
        expected_tag = hmac.new(mac_key, nonce + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(expected_tag, provided_tag):
            raise ValueError("Intégrité invalide : export modifié ou clé incorrecte.")
        cipher = Cipher(algorithms.AES(enc_key), modes.CTR(nonce))
        decryptor = cipher.decryptor()
        plaintext = decryptor.update(ct) + decryptor.finalize()
        return json.loads(plaintext.decode("utf-8"))

    def encrypt_image(self, image_path: Path, out_path: Path) -> dict:
        from cryptofails.imaging import count_duplicate_blocks, load_rgb_image, shannon_entropy

        img = load_rgb_image(image_path)
        raw = to_raw(img)
        key = self._derive_user_key("image")
        # [FIX C1] AES-GCM sur les pixels bruts ; tag tronqué uniquement pour l'aperçu PNG
        nonce = os.urandom(12)
        aesgcm = AESGCM(key)
        ct_with_tag = aesgcm.encrypt(nonce, raw, None)
        preview_bytes = ct_with_tag[: len(raw)]
        out_img = from_raw(preview_bytes, img.size)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_img.save(out_path)
        return {
            "duplicate_blocks": count_duplicate_blocks(preview_bytes),
            "entropy": round(shannon_entropy(preview_bytes), 4),
            "out_path": str(out_path),
        }
