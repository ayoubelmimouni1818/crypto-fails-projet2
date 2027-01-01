import base64
import json
import os
import random
import re
import shutil
import string
from pathlib import Path

from cryptography.exceptions import InvalidTag

from cryptofails.common import DATA_DIR, OUTPUTS_DIR, TOKEN_TTL_SECONDS, Clock, load_json
from cryptofails.imaging import (
    TEST_IMAGE_PATH,
    count_duplicate_blocks,
    generate_test_image,
    load_rgb_image,
    save_side_by_side,
    shannon_entropy,
)
from cryptofails.secure import SecureApp

FIXED_TS = 1700000000
WEEK2_DIR = OUTPUTS_DIR / "week2"


def _status(label: str, ok: bool, detail: str = "") -> bool:
    tag = "PASS" if ok else "FAIL"
    extra = f" ({detail})" if detail else ""
    print(f"[{tag}] {label}{extra}")
    return ok


def _reset_secure_env(clock: Clock) -> SecureApp:
    sec_dir = DATA_DIR / "secure_demo"
    if sec_dir.exists():
        shutil.rmtree(sec_dir)
    WEEK2_DIR.mkdir(parents=True, exist_ok=True)
    app = SecureApp(data_dir=sec_dir, clock=clock)
    app.register("alice", "AlicePass123!")
    app.register("bob", "BobPass123!")
    return app


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def main() -> None:
    if not os.environ.get("MASTER_KEY"):
        os.environ["MASTER_KEY"] = os.urandom(32).hex()

    clock = Clock(FIXED_TS)
    app = _reset_secure_env(clock)
    all_ok = True

    print("\n=== VERIFICATION C1 : AES-GCM ===")
    if not TEST_IMAGE_PATH.exists():
        generate_test_image()
    gcm_out = WEEK2_DIR / "c1_gcm.png"
    res = app.encrypt_image(TEST_IMAGE_PATH, gcm_out)
    orig_img = load_rgb_image(TEST_IMAGE_PATH)
    gcm_img = load_rgb_image(gcm_out)
    compare_path = WEEK2_DIR / "c1_compare_gcm.png"
    save_side_by_side(orig_img, gcm_img, compare_path)

    all_ok &= _status(
        "Image GCM : 0 bloc duplique",
        res["duplicate_blocks"] == 0,
        f"blocs={res['duplicate_blocks']}",
    )
    all_ok &= _status(
        "Image GCM : entropie proche de 8",
        res["entropy"] > 7.9,
        f"entropie={res['entropy']}",
    )
    n1 = app.add_note("alice", "Copie 1", "BLOC_DE_16_OCTETBLOC_DE_16_OCTET")
    n2 = app.add_note("alice", "Copie 2", "BLOC_DE_16_OCTETBLOC_DE_16_OCTET")
    all_ok &= _status(
        "Deux notes identiques -> deux chiffres differents",
        n1["ciphertext"] != n2["ciphertext"],
    )
    print(f"Preuve visuelle : {compare_path}")

    print("\n=== VERIFICATION C2 : secrets ===")
    tok1 = app.request_reset("alice")
    tok2 = app.request_reset("alice")
    all_ok &= _status("Deux tokens dans la meme seconde differents", tok1 != tok2)

    alphabet_tok = string.ascii_letters + string.digits + "-_"
    found = False
    for guess_ts in range(FIXED_TS - 30, FIXED_TS + 31):
        random.seed(guess_ts)
        if "".join(random.choices(alphabet_tok, k=len(tok1))) == tok1:
            found = True
            break
    all_ok &= _status("Fenetre random +-30s ne retrouve aucun token", not found)

    # Test usage unique : tok2 est valide une fois, puis refuse au second essai
    used_once_ok = app.confirm_reset("alice", tok2, "NewValidPass123!")
    reused_blocked = not app.confirm_reset("alice", tok2, "AnotherPass123!")
    all_ok &= _status("Token a usage unique", used_once_ok and reused_blocked)

    # Test mots de passe temporaires
    tmp1 = app.issue_temp_password("bob")
    tmp2 = app.issue_temp_password("bob")
    all_ok &= _status("Deux mots de passe temporaires differents", tmp1 != tmp2)

    # Test expiration
    tok_exp = app.request_reset("alice")
    clock.advance(TOKEN_TTL_SECONDS + 1)
    expired_ok = not app.confirm_reset("alice", tok_exp, "NewValidPass123!")
    all_ok &= _status("Token expire refuse", expired_ok)

    print("\n=== VERIFICATION C3 : MASTER_KEY + HKDF ===")
    bob_note = app.add_note("bob", "Secret Bob", "IBAN prive de Bob : FR761234567890")
    alice_key = app._derive_user_key("alice")
    cross_decrypt_blocked = False
    try:
        app._decrypt_bytes(bob_note["ciphertext"], alice_key)
    except InvalidTag:
        cross_decrypt_blocked = True
    all_ok &= _status("Cle d'Alice refusee sur la note de Bob (InvalidTag)", cross_decrypt_blocked)

    saved_key = os.environ.pop("MASTER_KEY")
    startup_blocked = False
    try:
        SecureApp(data_dir=DATA_DIR / "tmp_no_key")
    except RuntimeError:
        startup_blocked = True
    finally:
        os.environ["MASTER_KEY"] = saved_key
    all_ok &= _status("Demarrage refuse sans MASTER_KEY", startup_blocked)

    secure_src = Path("cryptofails/secure.py").read_text(encoding="utf-8")
    has_hex_key = bool(re.search(r"[0-9a-fA-F]{64}", secure_src))
    all_ok &= _status("Aucune cle hexadecimale litterale dans secure.py", not has_hex_key)

    print("\n=== VERIFICATION C4 : Nonce unique + HMAC-SHA256 ===")
    p1_obj = {"user": "alice", "notes_count": 2, "extra": "EXPORT_CONNU_ANCIEN_BACKUP_0001"}
    p2_obj = {"user": "bob", "notes_count": 1, "extra": "SECRET_CLIENT_CONFIDENTIEL_9999"}
    exp1_path = app.export_backup("alice", "export_alice", p1_obj["extra"])
    exp2_path = app.export_backup("bob", "export_bob", p2_obj["extra"])

    exp1 = load_json(exp1_path, {})
    exp2 = load_json(exp2_path, {})
    all_ok &= _status("Nonces differents a chaque export", exp1["nonce"] != exp2["nonce"])

    c1 = base64.b64decode(exp1["ciphertext"])
    c2 = base64.b64decode(exp2["ciphertext"])
    p1 = json.dumps(p1_obj, ensure_ascii=False).encode("utf-8")
    p2 = json.dumps(p2_obj, ensure_ascii=False).encode("utf-8")
    mlen = min(len(c1), len(c2), len(p1), len(p2))
    all_ok &= _status(
        "C1 XOR C2 != P1 XOR P2",
        _xor_bytes(c1[:mlen], c2[:mlen]) != _xor_bytes(p1[:mlen], p2[:mlen]),
    )

    tampered_path = WEEK2_DIR / "tampered_export.json"
    tampered = dict(exp2)
    raw_ct = bytearray(base64.b64decode(tampered["ciphertext"]))
    raw_ct[0] ^= 0x01
    tampered["ciphertext"] = base64.b64encode(bytes(raw_ct)).decode("ascii")
    tampered_path.write_text(json.dumps(tampered, indent=2), encoding="utf-8")
    tamper_rejected = False
    try:
        app.import_backup("bob", tampered_path)
    except ValueError:
        tamper_rejected = True
    all_ok &= _status("Export modifie rejete par HMAC-SHA256", tamper_rejected)

    print(f"\nRESULTAT GLOBAL : {'TOUT EST PASS' if all_ok else 'ECHEC DETECTE'}")


if __name__ == "__main__":
    main()
