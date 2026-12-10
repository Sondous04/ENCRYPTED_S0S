#!/usr/bin/env python3
"""
attacker.py - L'outil du PIRATE (pour la demonstration)

Le pirate ecoute le reseau SMS simule (le dossier sms_bus) : il voit passer TOUS les SMS.
Il ne connait aucune cle. Voici ce qu'il peut essayer :

  python attacker.py sniff               ecouter : que voit le pirate ?        (confidentialite)
  python attacker.py tamper              modifier 1 caractere d'une alerte      (integrite : CMAC)
  python attacker.py replay              renvoyer une alerte deja recue         (anti-rejeu : nonce)
  python attacker.py forge --to +336..   fabriquer une fausse alerte            (mauvaise cle)
  python attacker.py flood --to +336.. --count 5   inonder la victime           (detecteur d'attaque 1/0)

Options : --bus DOSSIER (le meme que les telephones)   --to NUMERO   --count N

Dans l'application de la victime, regarde la banniere orange/rouge et le voyant
"Attaque : 0/1" en haut de l'ecran.
"""
import argparse
import json
import secrets
import sys
import time
from pathlib import Path

import alert_core as ac

HERE = Path(__file__).resolve().parent


def captured(bus: Path):
    """Tous les SMS qui ont circule (lus ou non) : le pirate ecoute le reseau."""
    items = []
    for f in list(bus.glob("*.sms")) + list(bus.glob("*.read")):
        try:
            items.append((f.stem, f, json.loads(f.read_text("utf-8"))))
        except Exception:
            continue
    items.sort(key=lambda t: t[0])
    return [(f, d) for _, f, d in items]


def attacker_send(bus: Path, from_phone: str, to_phone: str, text: str) -> None:
    """Envoie un SMS depuis le pirate (le fichier porte '_atk' pour que l'outil
    sache ensuite quels SMS sont authentiques et lesquels sont ses propres copies)."""
    name = f"{time.time_ns()}_{secrets.token_hex(3)}_atk.sms"
    tmp = bus / (name + ".tmp")
    tmp.write_text(json.dumps({"from": from_phone, "to": to_phone, "text": text}), "utf-8")
    tmp.rename(bus / name)


def last_alert(bus: Path):
    """La derniere alerte AUTHENTIQUE captee (pas une copie fabriquee par le pirate)."""
    alerts = [(f, d) for f, d in captured(bus)
              if d.get("text", "").startswith(ac.PREFIX) and "_atk" not in f.stem]
    if not alerts:
        sys.exit("Aucune alerte captee pour l'instant : envoie d'abord une alerte depuis un telephone.")
    return alerts[-1][1]


def cmd_sniff(bus: Path, args):
    items = captured(bus)
    if not items:
        return print("Rien capte pour l'instant.")
    print(f"Le pirate a capte {len(items)} SMS :\n")
    for _, d in items:
        text = d["text"]
        shown = text if len(text) <= 56 else text[:56] + "..."
        print(f"  de {d['from']} -> a {d['to']}   ({len(text)} caracteres)")
        print(f"     contenu : {shown}")
    print("\nPeut-il lire la position ou le message ?  NON : tout est chiffre (AES-CTR), "
          "il lui faudrait la cle de 16 octets.")


def cmd_tamper(bus: Path, args):
    d = last_alert(bus)
    text = d["text"]
    i = len(text) // 2
    flipped = text[:i] + ("A" if text[i] != "A" else "B") + text[i + 1:]
    attacker_send(bus, d["from"], d["to"], flipped)
    print(f"Alerte modifiee d'UN seul caractere (position {i}) et renvoyee a {d['to']}.")
    print("Attendu chez la victime : 'SMS suspect rejete : Alerte MODIFIEE ou FALSIFIEE' (tag CMAC faux).")


def cmd_replay(bus: Path, args):
    d = last_alert(bus)
    attacker_send(bus, d["from"], d["to"], d["text"])
    print(f"Alerte identique renvoyee a {d['to']} (copie exacte, donc le CMAC est valide).")
    print("Attendu : 'Alerte deja recue : copie rejetee (rejeu)' (nonce deja vu).")


def cmd_forge(bus: Path, args, count=1):
    if not args.to:
        sys.exit("Indique la victime : --to +33...")
    for _ in range(count):
        fake = ac.make_alert_sms(secrets.token_bytes(16), 48.8584, 2.2945, "FAUSSE ALERTE")
        attacker_send(bus, args.sender, ac.normalize_phone(args.to), fake)
    print(f"{count} fausse(s) alerte(s) fabriquee(s) avec une cle ALEATOIRE et envoyee(s) a {args.to}.")
    print("Attendu : 'SMS suspect rejete : expediteur inconnu (aucune cle correspondante)'.")


def main():
    ap = argparse.ArgumentParser(description="Outil du pirate (demonstration)")
    ap.add_argument("command", choices=["sniff", "tamper", "replay", "forge", "flood"])
    ap.add_argument("--bus", default=str(HERE / "sms_bus"))
    ap.add_argument("--to", default=None, help="numero de la victime (forge / flood)")
    ap.add_argument("--sender", default="+33000000000", help="faux numero d'expediteur")
    ap.add_argument("--count", type=int, default=5, help="nombre de faux SMS pour flood")
    args = ap.parse_args()
    bus = Path(args.bus)
    bus.mkdir(parents=True, exist_ok=True)
    if args.command == "sniff":
        cmd_sniff(bus, args)
    elif args.command == "tamper":
        cmd_tamper(bus, args)
    elif args.command == "replay":
        cmd_replay(bus, args)
    elif args.command == "forge":
        cmd_forge(bus, args, 1)
    elif args.command == "flood":
        cmd_forge(bus, args, args.count)
        print("Si 3 faux SMS ou plus arrivent en moins de 60 s, le voyant passe a : Attaque : 1")


if __name__ == "__main__":
    main()
