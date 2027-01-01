import argparse
from pathlib import Path

from cryptofails.common import OUTPUTS_DIR
from cryptofails.imaging import TEST_IMAGE_PATH, generate_test_image
from cryptofails.vulnerable import VulnerableApp


def build_app(mode: str):
    if mode == "vuln":
        return VulnerableApp()
    if mode == "secure":
        from cryptofails.secure import SecureApp

        try:
            return SecureApp()
        except RuntimeError as exc:
            print(f"[ERREUR] {exc}")
            print('Exemple : export MASTER_KEY=$(python -c "import os; print(os.urandom(32).hex())")')
            raise SystemExit(1)
    raise ValueError(f"Mode inconnu : {mode}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Crypto Fails — CLI de démonstration")
    parser.add_argument("--mode", choices=["vuln", "secure"], required=True, help="Version de l'application")
    args = parser.parse_args()

    app = build_app(args.mode)
    print(f"\n=== Crypto Fails (mode: {args.mode}) ===")

    while True:
        print("\n1. Inscrire un utilisateur")
        print("2. Se connecter")
        print("3. Ajouter une note")
        print("4. Lire une note")
        print("5. Demander un token de reset")
        print("6. Confirmer un reset")
        print("7. Générer un mot de passe temporaire")
        print("8. Exporter une sauvegarde")
        print("9. Chiffrer l'image de test")
        print("0. Quitter")

        choice = input("\nChoix : ").strip()

        try:
            if choice == "1":
                u = input("Utilisateur : ").strip()
                p = input("Mot de passe : ")
                app.register(u, p)
                print(f"OK - Utilisateur '{u}' inscrit.")
            elif choice == "2":
                u = input("Utilisateur : ").strip()
                p = input("Mot de passe : ")
                print("Connexion :", "RÉUSSIE" if app.login(u, p) else "REFUSÉE")
            elif choice == "3":
                u = input("Utilisateur : ").strip()
                t = input("Titre : ").strip()
                c = input("Contenu : ")
                note = app.add_note(u, t, c)
                print(f"OK - Note #{note['id']} ajoutée.")
            elif choice == "4":
                u = input("Utilisateur : ").strip()
                nid = int(input("ID de la note : ").strip())
                print("Contenu :", app.read_note(u, nid))
            elif choice == "5":
                u = input("Utilisateur : ").strip()
                tok = app.request_reset(u)
                print("Token de reset :", tok)
            elif choice == "6":
                u = input("Utilisateur : ").strip()
                tok = input("Token : ").strip()
                np = input("Nouveau mot de passe : ")
                print("Reset :", "RÉUSSI" if app.confirm_reset(u, tok, np) else "REFUSÉ")
            elif choice == "7":
                u = input("Utilisateur : ").strip()
                print("Mot de passe temporaire :", app.issue_temp_password(u))
            elif choice == "8":
                u = input("Utilisateur : ").strip()
                name = input("Nom du fichier d'export (sans .json) : ").strip()
                extra = input("Texte supplémentaire (optionnel) : ")
                out = app.export_backup(u, name, extra)
                print("Export sauvegardé :", out)
            elif choice == "9":
                if not TEST_IMAGE_PATH.exists():
                    generate_test_image()
                out_dir = OUTPUTS_DIR / ("week1" if args.mode == "vuln" else "week2")
                out_img = out_dir / f"cli_{args.mode}_image.png"
                res = app.encrypt_image(TEST_IMAGE_PATH, out_img)
                print("Résultat :", res)
            elif choice == "0":
                print("Au revoir.")
                break
            else:
                print("Choix invalide.")
        except Exception as exc:
            print(f"Erreur : {exc}")


if __name__ == "__main__":
    main()
