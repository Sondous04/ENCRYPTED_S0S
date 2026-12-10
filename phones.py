#!/usr/bin/env python3
"""
phones.py - Ouvre plusieurs "telephones" d'un coup, alignes sur l'ecran.

    python phones.py alice bob carol
    python phones.py alice bob carol dave --height 640

Chaque nom = un profil = un telephone (un numero de telephone a lui, choisi a la creation).
"""
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main():
    args = sys.argv[1:]
    height = "640"
    if "--height" in args:
        i = args.index("--height")
        height = args[i + 1]
        del args[i:i + 2]
    names = args or ["alice", "bob"]
    for k, name in enumerate(names):
        subprocess.Popen([sys.executable, str(HERE / "main.py"), "--profile", name,
                          "--x", str(20 + k * 380), "--y", "30", "--height", height])
    print(f"{len(names)} telephone(s) ouverts : {', '.join(names)}")


if __name__ == "__main__":
    main()
