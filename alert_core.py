#!/usr/bin/env python3
"""
alert_core.py - coeur de l'application "Alerte d'urgence chiffree"

Reutilise ton chiffrement fait main (textencry.py) :
  * AES-128 en mode CTR      -> cacher la position et le message
  * AES-CMAC (tag 8 octets)  -> detecter un SMS modifie ou faux
  * scrypt + AES + CMAC      -> proteger les cles des contacts sur le telephone (code PIN)
  * detecteur d'attaque 1/0  -> trop de PIN faux ou de SMS falsifies en peu de temps

Format d'un SMS d'alerte (tient dans 1 SMS : ~130 caracteres max) :
    "SOS1:" + base64url( version(1) | id_cle(3) | nonce(8) | AES-CTR(donnees) | tag(8) )
    donnees = latitude(4) | longitude(4) | heure(4) | message (60 octets max)

Les cles sont partagees a l'avance avec chaque contact (code d'invitation / QR code).
"""
import base64
import hashlib
import json
import re
import secrets
import struct
import time
from pathlib import Path

import textencry as tx

PREFIX = "SOS1:"
VERSION = 1
MSG_MAX = 60            # octets de message libre
TAG_LEN = 8
ATTACK_MAX = 3          # evenements suspects tolerés ...
ATTACK_WINDOW = 60      # ... dans cette fenetre (secondes)
LOCKOUT_SECONDS = 60    # blocage apres trop de PIN faux
OLD_ALERT_SECONDS = 24 * 3600


class AlertError(Exception):
    """SMS d'alerte invalide (message pour l'utilisateur dans str(e))."""


class WrongPin(Exception):
    pass


class LockedOut(Exception):
    def __init__(self, seconds):
        super().__init__(f"Trop d'essais. Reessaie dans {seconds} s.")
        self.seconds = seconds


# ================================================================ outils
def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def key_id(key: bytes) -> bytes:
    return hashlib.sha256(b"kid" + key).digest()[:3]


def normalize_phone(phone: str) -> str:
    phone = phone.strip()
    digits = "".join(c for c in phone if c.isdigit())
    return ("+" if phone.startswith("+") else "") + digits


def truncate_utf8(text: str, max_bytes: int) -> str:
    data = text.encode("utf-8")[:max_bytes]
    return data.decode("utf-8", errors="ignore")


def check_position(lat: float, lon: float) -> None:
    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
        raise ValueError("Position invalide (latitude -90..90, longitude -180..180).")


def parse_coordinate(text: str, kind: str = "lat") -> float:
    """
    Lit une coordonnee ecrite de plusieurs facons :
        35.541367   35,541367   -5.361159   35°32'28.9"N   5°21'40.2"W   5 21 40.2 O
    kind = "lat" (N/S) ou "lon" (E/W/O). Retourne des degres decimaux (S et W/O = negatif).
    """
    t = text.strip().upper()
    for bad, good in (("\u2033", '"'), ("\u2032", "'"), ("\u2019", "'"), ("\u201d", '"'),
                      ("\u201c", '"'), ("\u00ba", "\u00b0"), ("''", '"')):
        t = t.replace(bad, good)
    letters = re.findall(r"[NSEWO]", t)
    if len(letters) > 1:
        raise ValueError(f"Coordonnee invalide : {text!r}")
    hemi = letters[0] if letters else None
    allowed = "NS" if kind == "lat" else "EWO"
    if hemi and hemi not in allowed:
        raise ValueError(("Latitude : utilise N ou S." if kind == "lat" else "Longitude : utilise E ou W (O).")
                         + f" Recu : {text!r}")
    t = t.replace(hemi, " ") if hemi else t
    neg = t.strip().startswith("-")
    nums = re.findall(r"\d+(?:[.,]\d+)?", t)
    leftover = re.sub(r"\d+(?:[.,]\d+)?|[\u00b0'\" \t+-]", "", t)
    if not nums or len(nums) > 3 or leftover:
        raise ValueError(f"Coordonnee invalide : {text!r}")
    vals = [float(n.replace(",", ".")) for n in nums]
    if len(vals) > 1 and (vals[1] >= 60 or (len(vals) > 2 and vals[2] >= 60)):
        raise ValueError(f"Minutes ou secondes invalides : {text!r}")
    deg = vals[0] + (vals[1] / 60 if len(vals) > 1 else 0) + (vals[2] / 3600 if len(vals) > 2 else 0)
    return -deg if (neg or hemi in ("S", "W", "O")) else deg


def split_pair(text: str):
    """Si 'text' contient latitude ET longitude (ex. '35.541367, -5.361159' ou
    '35°32'28.9"N 5°21'40.2"W'), retourne (lat_texte, lon_texte), sinon None."""
    m = re.match(r"^\s*(.+?[NSns])[\s,;]*(.+?[EWOewo])\s*$", text)
    if m:
        return m.group(1), m.group(2)
    m = re.match(r"^\s*([+-]?\d+(?:[.,]\d+)?)\s*(?:;|,\s+|\s+)\s*([+-]?\d+(?:[.,]\d+)?)\s*$", text)
    return (m.group(1), m.group(2)) if m else None


def to_dms(lat: float, lon: float) -> str:
    """35.541367, -5.361159  ->  35°32'28.9"N 5°21'40.2"W"""
    def one(v, pos, neg):
        hemi = pos if v >= 0 else neg
        v = abs(v)
        d = int(v)
        m = int((v - d) * 60)
        s = round(((v - d) * 60 - m) * 60, 1)
        if s >= 60:
            s, m = 0.0, m + 1
        if m >= 60:
            m, d = 0, d + 1
        return f"{d}\u00b0{m}'{s:.1f}\"{hemi}"
    return f"{one(lat, 'N', 'S')} {one(lon, 'E', 'W')}"


_URL_PATTERNS = [
    r"!3d(-?\d+\.\d+)!4d(-?\d+\.\d+)",
    r"@(-?\d+\.\d+),(-?\d+\.\d+)",
    r"[?&](?:q|ll|query|center|destination|daddr)=(-?\d+\.\d+)(?:,|%2C)\s*(-?\d+\.\d+)",
    r"/place/(-?\d+\.\d+),(-?\d+\.\d+)",
    r"mlat=(-?\d+\.\d+)&mlon=(-?\d+\.\d+)",
]


def coords_from_url(url: str):
    """Extrait (lat, lon) d'un lien de carte COMPLET (google.com/maps/...@lat,lon, ?q=lat,lon,
    openstreetmap ?mlat=...). Retourne None si le lien ne contient pas de coordonnees."""
    for pat in _URL_PATTERNS:
        m = re.search(pat, url)
        if m:
            lat, lon = float(m.group(1)), float(m.group(2))
            if -90 <= lat <= 90 and -180 <= lon <= 180:
                return lat, lon
    return None


def coords_from_link(text: str):
    """Lien Google Maps / OSM colle par l'utilisateur -> (lat, lon).
    Un lien COURT (maps.app.goo.gl/...) ne contient pas les coordonnees : il faut le suivre
    sur Internet (une redirection) pour decouvrir le lien complet."""
    link = text.strip().split()[0] if text.strip() else ""
    if not link.lower().startswith(("http://", "https://")):
        return None
    found = coords_from_url(link)
    if found:
        return found
    try:
        import urllib.request
        req = urllib.request.Request(link, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=6) as r:
            final = r.geturl()
            body = r.read(200000).decode("utf-8", "ignore")
    except Exception:
        raise ValueError("Lien court : connexion Internet necessaire pour le lire. "
                         "Ouvre-le, puis copie le lien complet ou les coordonnees.")
    found = coords_from_url(final) or coords_from_url(body.replace("\\u003d", "=").replace("\\u0026", "&"))
    if not found:
        raise ValueError("Aucune coordonnee trouvee dans ce lien.")
    return found


def map_url(lat: float, lon: float) -> str:
    return (f"https://www.openstreetmap.org/?mlat={lat:.6f}&mlon={lon:.6f}"
            f"#map=16/{lat:.6f}/{lon:.6f}")


# ================================================================ SMS d'alerte
def make_alert_sms(key: bytes, lat: float, lon: float, message: str, now=None) -> str:
    """Construit le texte du SMS chiffre."""
    check_position(lat, lon)
    msg = truncate_utf8(message, MSG_MAX).encode("utf-8")
    now = int(time.time() if now is None else now)
    payload = struct.pack(">iiI", round(lat * 1e6), round(lon * 1e6), now) + msg
    nonce = secrets.token_bytes(8)                      # jamais reutilise avec la meme cle
    ct = tx.aes_ctr(key, nonce + bytes(4), payload)
    head = bytes([VERSION]) + key_id(key) + nonce
    tag = tx.aes_cmac(tx.mac_key_from(key), head + ct)[:TAG_LEN]
    return PREFIX + b64e(head + ct + tag)


def read_alert_sms(sms: str, contacts: list):
    """
    Dechiffre un SMS d'alerte avec la bonne cle parmi 'contacts'.
    Retourne None si ce n'est pas un SMS d'alerte, sinon un dict.
    Leve AlertError si la cle est inconnue ou si le SMS est modifie.
    """
    sms = sms.strip()
    if not sms.startswith(PREFIX):
        return None
    try:
        raw = b64d(sms[len(PREFIX):])
    except Exception:
        raise AlertError("SMS d'alerte illisible (format invalide).")
    if len(raw) < 1 + 3 + 8 + 12 + TAG_LEN or raw[0] != VERSION:
        raise AlertError("SMS d'alerte illisible (format invalide).")
    head, ct, tag = raw[:12], raw[12:-TAG_LEN], raw[-TAG_LEN:]
    kid, nonce = head[1:4], head[4:12]
    candidates = [c for c in contacts if key_id(bytes.fromhex(c["key"])) == kid]
    if not candidates:
        raise AlertError("Alerte recue d'un expediteur inconnu (aucune cle correspondante).")
    contact = candidates[0]
    key = bytes.fromhex(contact["key"])
    expected = tx.aes_cmac(tx.mac_key_from(key), head + ct)[:TAG_LEN]
    if not secrets.compare_digest(tag, expected):
        raise AlertError("Alerte MODIFIEE ou FALSIFIEE : verification d'integrite echouee.")
    payload = tx.aes_ctr(key, nonce + bytes(4), ct)
    lat_i, lon_i, ts = struct.unpack(">iiI", payload[:12])
    lat, lon = lat_i / 1e6, lon_i / 1e6
    check_position(lat, lon)
    return {"sender": contact["name"], "phone": contact["phone"], "lat": lat, "lon": lon,
            "time": ts, "message": payload[12:].decode("utf-8", errors="replace"),
            "nonce": nonce.hex()}


# ================================================================ invitations (partage de cle)
def make_invitation(my_name: str, my_phone: str, key: bytes) -> str:
    data = json.dumps({"n": my_name, "p": my_phone, "k": b64e(key)}, separators=(",", ":"))
    return "SOSKEY1:" + b64e(data.encode())


def parse_invitation(code: str):
    code = code.strip()
    if not code.startswith("SOSKEY1:"):
        raise ValueError("Ce n'est pas un code d'invitation valide.")
    try:
        d = json.loads(b64d(code[len("SOSKEY1:"):]))
        key = b64d(d["k"])
        if len(key) != 16:
            raise ValueError
        return str(d["n"])[:40], normalize_phone(str(d["p"])), key
    except Exception:
        raise ValueError("Code d'invitation abime ou incomplet.")


def make_qr_image(text: str):
    """Retourne une image PIL du QR code, ou None si les bibliotheques manquent."""
    try:
        import qrcode
        return qrcode.make(text)
    except Exception:
        return None


# ================================================================ boite SMS simulee
class SmsBus:
    """Simule le reseau SMS avec un dossier partage : un fichier par SMS."""

    def __init__(self, folder):
        self.folder = Path(folder)
        self.folder.mkdir(parents=True, exist_ok=True)

    def send(self, from_phone: str, to_phone: str, text: str) -> None:
        name = f"{time.time_ns()}_{secrets.token_hex(3)}.sms"
        tmp = self.folder / (name + ".tmp")
        tmp.write_text(json.dumps({"from": from_phone, "to": to_phone, "text": text}), "utf-8")
        tmp.rename(self.folder / name)

    def receive(self, my_phone: str) -> list:
        """Lit (et marque comme lus) les SMS destines a my_phone."""
        out = []
        for f in sorted(self.folder.glob("*.sms")):
            try:
                d = json.loads(f.read_text("utf-8"))
            except Exception:
                continue
            if normalize_phone(d.get("to", "")) == my_phone:
                f.rename(f.with_suffix(".read"))
                out.append(d)
        return out


# ================================================================ stockage protege par PIN
class Store:
    """
    Donnees de l'utilisateur (identite, contacts, boite de reception) chiffrees sur disque
    avec ton AES-CTR + CMAC, la cle venant du PIN (scrypt).
    """

    def __init__(self, folder):
        self.folder = Path(folder)
        self.folder.mkdir(parents=True, exist_ok=True)
        self.file = self.folder / "profile.bin.json"
        self.attempts_file = self.folder / "attempts.json"
        self.data = None
        self._pin = None

    # ---- etat
    def exists(self) -> bool:
        return self.file.exists()

    def _save(self) -> None:
        blob = tx._lock(self._pin, json.dumps(self.data).encode())
        self.file.write_text(json.dumps(blob))

    # ---- detecteur d'attaque sur le PIN
    def _fails(self) -> list:
        try:
            return json.loads(self.attempts_file.read_text())["fails"]
        except Exception:
            return []

    def _set_fails(self, fails: list) -> None:
        self.attempts_file.write_text(json.dumps({"fails": fails}))

    def lockout_remaining(self) -> int:
        now = time.time()
        recent = [t for t in self._fails() if now - t <= ATTACK_WINDOW]
        if len(recent) >= ATTACK_MAX:
            return max(1, int(LOCKOUT_SECONDS - (now - max(recent))) + 1)
        return 0

    def pin_attack_flag(self) -> int:
        return 1 if self.lockout_remaining() > 0 else 0

    # ---- creation / ouverture
    def create(self, pin: str, name: str, phone: str) -> None:
        self._pin = pin.encode()
        self.data = {"me": {"name": name.strip()[:40], "phone": normalize_phone(phone)},
                     "recipients": [], "senders": [], "inbox": [], "seen": [], "bad": []}
        self._save()

    def unlock(self, pin: str) -> None:
        wait = self.lockout_remaining()
        if wait:
            raise LockedOut(wait)
        try:
            blob = json.loads(self.file.read_text())
            self.data = json.loads(tx._unlock(pin.encode(), blob))
        except ValueError:
            self._set_fails(self._fails()[-10:] + [time.time()])
            wait = self.lockout_remaining()
            if wait:
                raise LockedOut(wait)
            raise WrongPin("PIN incorrect.")
        self._pin = pin.encode()
        self._set_fails([])

    # ---- contacts
    @property
    def me(self) -> dict:
        return self.data["me"]

    def add_recipient(self, name: str, phone: str):
        """Cree un contact a alerter et sa cle. Retourne (contact, code d'invitation)."""
        phone = normalize_phone(phone)
        if not name.strip() or not phone:
            raise ValueError("Nom et numero obligatoires.")
        key = secrets.token_bytes(16)
        contact = {"name": name.strip()[:40], "phone": phone, "key": key.hex()}
        self.data["recipients"] = [c for c in self.data["recipients"] if c["phone"] != phone]
        self.data["recipients"].append(contact)
        self._save()
        return contact, make_invitation(self.me["name"], self.me["phone"], key)

    def invitation_for(self, phone: str) -> str:
        for c in self.data["recipients"]:
            if c["phone"] == phone:
                return make_invitation(self.me["name"], self.me["phone"], bytes.fromhex(c["key"]))
        raise ValueError("Contact introuvable.")

    def add_sender(self, code: str) -> dict:
        """Accepte une invitation : cette personne pourra m'envoyer des alertes."""
        name, phone, key = parse_invitation(code)
        contact = {"name": name, "phone": phone, "key": key.hex()}
        self.data["senders"] = [c for c in self.data["senders"] if c["phone"] != phone]
        self.data["senders"].append(contact)
        self._save()
        return contact

    def remove(self, kind: str, phone: str) -> None:
        self.data[kind] = [c for c in self.data[kind] if c["phone"] != phone]
        self._save()

    # ---- envoi
    def send_alert(self, bus: SmsBus, lat: float, lon: float, message: str) -> list:
        """Envoie l'alerte chiffree a tous les contacts. Retourne [(nom, sms_envoye), ...]."""
        if not self.data["recipients"]:
            raise ValueError("Aucun contact de confiance : ajoute au moins une personne.")
        sent = []
        for c in self.data["recipients"]:
            sms = make_alert_sms(bytes.fromhex(c["key"]), lat, lon, message)
            bus.send(self.me["phone"], c["phone"], sms)
            sent.append((c["name"], sms))
        return sent

    # ---- reception
    def sms_attack_flag(self, now=None) -> int:
        now = time.time() if now is None else now
        recent = [t for t in self.data["bad"] if now - t <= ATTACK_WINDOW]
        return 1 if len(recent) >= ATTACK_MAX else 0

    def process_sms(self, sms: str, now=None):
        """
        Traite un SMS recu. Retourne (statut, contenu) :
          ("ignored", None)  pas un SMS d'alerte
          ("ok", alerte)     alerte valide, ajoutee a la boite de reception
          ("replay", alerte) alerte deja recue (rejeu)
          ("bad", texte)     SMS inconnu/falsifie (compte pour le detecteur d'attaque)
        """
        now = time.time() if now is None else now
        try:
            alert = read_alert_sms(sms, self.data["senders"])
        except AlertError as e:
            self.data["bad"] = [t for t in self.data["bad"] if now - t <= ATTACK_WINDOW] + [now]
            self._save()
            return "bad", str(e)
        if alert is None:
            return "ignored", None
        if alert["nonce"] in self.data["seen"]:
            return "replay", alert
        alert["received"] = int(now)
        alert["old"] = (now - alert["time"]) > OLD_ALERT_SECONDS
        self.data["seen"] = (self.data["seen"] + [alert["nonce"]])[-500:]
        self.data["inbox"].insert(0, alert)
        self.data["inbox"] = self.data["inbox"][:200]
        self._save()
        return "ok", alert

    def poll(self, bus: SmsBus) -> list:
        """Lit la boite SMS simulee et traite chaque SMS. Retourne [(statut, contenu), ...]."""
        return [self.process_sms(d["text"]) for d in bus.receive(self.me["phone"])]