#!/usr/bin/env python3
"""
reset.py - Remet la demonstration a ZERO (comme si l'application n'avait jamais ete lancee).

    python reset.py            supprime tous les profils et tous les SMS
    python reset.py bob        supprime seulement le profil "bob" (et garde les autres)

IMPORTANT : ferme d'abord les fenetres des telephones (sinon Windows peut refuser de supprimer).
"""
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main():
    only = sys.argv[1] if len(sys.argv) > 1 else None
    if only:
        targets = [HERE / "profiles" / only]
    else:
        targets = [HERE / "profiles", HERE / "sms_bus"]
    for t in targets:
        if t.exists():
            try:
                shutil.rmtree(t)
                print(f"supprime : {t}")
            except OSError as e:
                sys.exit(f"Impossible de supprimer {t} : {e}\nFerme d'abord les fenetres des telephones.")
        else:
            print(f"deja vide : {t}")
    print("Reinitialisation terminee.")


if __name__ == "__main__":
    main()
