# Projet 2 — Crypto Fails

Mini-application Python de stockage de notes chiffrées, réinitialisation de mot de passe et export de sauvegarde, en deux versions exposant la même interface :
- cryptofails/vulnerable.py : contient volontairement les 4 erreurs (C1 à C4).
- cryptofails/secure.py : mêmes fonctionnalités, uniquement les 4 blocs corrigés.

## Installation

**Prérequis :** Python 3.10+

    python3 -m venv .venv
    source .venv/bin/activate
    python -m pip install -r requirements.txt
    

## Démonstrations

### Semaine 1 — Exploiter la version vulnérable

    python -m demo.exploit_demo all | tee outputs/week1/exploits.log

Preuves générées dans outputs/week1/ : c1_original.png, c1_ecb.png, c1_compare_ecb.png, exploits.log.

### Semaine 2 — Vérifier la version sécurisée et générer le diff

    export MASTER_KEY=$(python -c "import os; print(os.urandom(32).hex())")
    python -m demo.verify_secure | tee outputs/week2/verify.log
    diff -u cryptofails/vulnerable.py cryptofails/secure.py > outputs/week2/diff.txt

Preuves générées dans outputs/week2/ : c1_gcm.png, c1_compare_gcm.png, verify.log, tampered_export.json, diff.txt.

### Menu interactif (démo orale)

    python cli.py --mode vuln
    python cli.py --mode secure

## Correspondance erreurs / preuves / corrections

| Erreur | Version vulnérable | Preuve (week1/) | Correction | Vérification (week2/) |
| :--- | :--- | :--- | :--- | :--- |
| C1 | AES-ECB (notes + image) | c1_compare_ecb.png, 12252 blocs dupliqués | AES-GCM (nonce aléatoire 12 octets) | c1_compare_gcm.png, 0 bloc dupliqué, entropie 7.9991 |
| C2 | random seedé sur l'heure | Token retrouvé en 31 essais, mdp temp retrouvé | secrets (token_urlsafe, choice) | Fenêtre ±30 s échoue, tokens distincts |
| C3 | HARDCODED_KEY partagée | Notes d'Alice et Bob déchiffrées | MASTER_KEY (env) + HKDF par utilisateur | InvalidTag croisé, refus sans clé |
| C4 | AES-CTR nonce fixe sans MAC | C1 XOR C2 révèle P2 sans la clé | Nonce aléatoire + HMAC-SHA256 (compare_digest) | Nonces distincts, export altéré rejeté |
