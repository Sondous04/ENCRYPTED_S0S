#!/usr/bin/env python3
"""
main.py - Simulateur de telephone : application "Alerte SOS chiffree" (Kivy)

Une fenetre en forme de telephone s'ouvre sur ton PC. Tu programmes l'application
en Python, comme tu veux. Le chiffrement vient de ton code : alert_core.py + textencry.py
(AES-CTR, CMAC, detecteur d'attaque, PIN).

Lancer (installer d'abord : pip install kivy qrcode pillow) :
    python main.py --profile alice
    python main.py --profile bob --x 420        (2e "telephone" a cote du 1er)

Options : --bus DOSSIER (reseau SMS simule)  --width 360 --height 720  --x 0 --y 30

Les SMS passent par le dossier "sms_bus" : c'est le reseau SMS simule du PC.
Les profils sont les memes que ceux du prototype Tkinter (dossier profiles/).

Plus tard, sur un vrai telephone Android, il suffira de remplacer deux choses :
  - la position saisie a la main  -> le GPS (plyer)
  - SmsBus.send(...)              -> l'envoi d'un vrai SMS (plyer / SmsManager)
"""
import argparse
import os
import sys
import time
import webbrowser
from io import BytesIO
from pathlib import Path

os.environ.setdefault("KIVY_NO_ARGS", "1")     # Kivy ne doit pas lire --profile, --x, etc.

from kivy.config import Config

HERE = Path(__file__).resolve().parent


def _parse_args():
    ap = argparse.ArgumentParser(description="Alerte SOS chiffree (simulateur de telephone)")
    ap.add_argument("--profile", default="moi", help="nom du profil (un par telephone)")
    ap.add_argument("--bus", default=str(HERE / "sms_bus"), help="dossier qui simule le reseau SMS")
    ap.add_argument("--width", type=int, default=360)
    ap.add_argument("--height", type=int, default=720)
    ap.add_argument("--x", type=int, default=None, help="position de la fenetre (gauche)")
    ap.add_argument("--y", type=int, default=None, help="position de la fenetre (haut)")
    return ap.parse_known_args()[0]


ARGS = _parse_args()
Config.set("graphics", "width", str(ARGS.width))
Config.set("graphics", "height", str(ARGS.height))
Config.set("graphics", "resizable", "0")
if ARGS.x is not None or ARGS.y is not None:
    Config.set("graphics", "position", "custom")
    Config.set("graphics", "left", str(ARGS.x or 0))
    Config.set("graphics", "top", str(ARGS.y or 30))
Config.set("input", "mouse", "mouse,disable_multitouch")   # pas de point rouge au clic droit

from kivy.app import App                                      # noqa: E402
from kivy.clock import Clock                                  # noqa: E402
from kivy.core.clipboard import Clipboard                     # noqa: E402
from kivy.core.image import Image as CoreImage                # noqa: E402
from kivy.core.window import Window                           # noqa: E402
from kivy.lang import Builder                                 # noqa: E402
from kivy.metrics import dp                                   # noqa: E402
from kivy.properties import ColorProperty, StringProperty     # noqa: E402
from kivy.uix.behaviors import ButtonBehavior                 # noqa: E402
from kivy.uix.boxlayout import BoxLayout                      # noqa: E402
from kivy.uix.button import Button                            # noqa: E402
from kivy.uix.floatlayout import FloatLayout                  # noqa: E402
from kivy.uix.image import Image                              # noqa: E402
from kivy.uix.label import Label                              # noqa: E402
from kivy.uix.modalview import ModalView                      # noqa: E402
from kivy.uix.screenmanager import NoTransition, Screen, ScreenManager  # noqa: E402
from kivy.uix.scrollview import ScrollView                    # noqa: E402
from kivy.uix.textinput import TextInput                      # noqa: E402

import alert_core as ac                                       # noqa: E402

# ------------------------------------------------------------------ couleurs
TEXT = (0.09, 0.09, 0.10, 1)
MUTED = (0.40, 0.42, 0.45, 1)
RED = (0.78, 0.16, 0.16, 1)
GREEN = (0.18, 0.49, 0.20, 1)
ORANGE = (0.90, 0.32, 0.0, 1)
BLUE = (0.10, 0.34, 0.86, 1)
CARD = (0.95, 0.96, 0.97, 1)
DEFAULT_LAT, DEFAULT_LON = "48.8566", "2.3522"     # Paris : position de demonstration

# ------------------------------------------------------------------ style (langage KV)
KV = """
#:import dp kivy.metrics.dp

<WLabel>:
    text_size: self.width, None
    size_hint_y: None
    height: self.texture_size[1] + dp(6)
    halign: 'left'
    valign: 'top'
    color: 0.09, 0.09, 0.10, 1

<RowLabel>:
    text_size: self.size
    halign: 'left'
    valign: 'middle'
    color: 0.09, 0.09, 0.10, 1

<FInput>:
    size_hint_y: None
    height: dp(42)
    multiline: False
    padding: dp(10), dp(11)
    background_normal: ''
    background_active: ''
    background_color: 1, 1, 1, 1
    foreground_color: 0.09, 0.09, 0.10, 1
    cursor_color: 0.1, 0.1, 0.1, 1
    hint_text_color: 0.6, 0.6, 0.62, 1
    write_tab: False
    canvas.after:
        Color:
            rgba: 0.80, 0.82, 0.85, 1
        Line:
            rounded_rectangle: self.x, self.y, self.width, self.height, dp(8)
            width: 1

<Btn>:
    background_normal: ''
    background_down: ''
    background_color: 0, 0, 0, 0
    size_hint_y: None
    height: dp(44)
    bold: True
    canvas.before:
        Color:
            rgba: self.bg_color
        RoundedRectangle:
            pos: self.pos
            size: self.size
            radius: [dp(12)]

<Card>:
    orientation: 'vertical'
    size_hint_y: None
    height: self.minimum_height
    padding: dp(12)
    spacing: dp(6)
    canvas.before:
        Color:
            rgba: self.bg_color
        RoundedRectangle:
            pos: self.pos
            size: self.size
            radius: [dp(14)]
        Color:
            rgba: self.accent
        Rectangle:
            pos: self.x, self.y + dp(8)
            size: dp(5), self.height - dp(16)

<Pill>:
    size_hint: None, None
    size: dp(96), dp(26)
    bold: True
    font_size: '12sp'
    canvas.before:
        Color:
            rgba: self.bg_color
        RoundedRectangle:
            pos: self.pos
            size: self.size
            radius: [dp(13)]

<SosButton>:
    size_hint: None, None
    size: dp(190), dp(190)
    canvas.before:
        Color:
            rgba: 0.78, 0.16, 0.16, 0.18
        Ellipse:
            pos: self.x - dp(11), self.y - dp(11)
            size: self.width + dp(22), self.height + dp(22)
        Color:
            rgba: (0.60, 0.10, 0.10, 1) if self.state == 'down' else (0.78, 0.16, 0.16, 1)
        Ellipse:
            pos: self.pos
            size: self.size
    Label:
        text: "ENVOYER\\nL'ALERTE"
        bold: True
        font_size: '22sp'
        halign: 'center'
        valign: 'middle'
        size_hint: None, None
        pos: root.pos
        size: root.size
        text_size: self.size
        color: 1, 1, 1, 1

<AreaInput>:
    multiline: True
    height: dp(78)
    font_size: '11sp'
    padding: dp(8), dp(8)
"""


# ------------------------------------------------------------------ petits composants
class WLabel(Label):
    """Texte qui passe a la ligne et prend la hauteur qu'il faut."""


class RowLabel(Label):
    """Texte aligne a gauche dans une ligne de hauteur fixe."""


class FInput(TextInput):
    """Champ de saisie."""


class AreaInput(FInput):
    """Zone de texte sur plusieurs lignes (codes, SMS)."""


class Btn(Button):
    kind = StringProperty("normal")                 # normal | primary | danger | warn | ghost
    bg_color = ColorProperty((0.93, 0.94, 0.95, 1))

    def __init__(self, **kw):
        super().__init__(**kw)
        self.bind(kind=self._paint, state=self._paint)
        self._paint()

    def _paint(self, *_):
        base = {"normal": (0.90, 0.91, 0.93, 1), "primary": BLUE, "danger": RED,
                "warn": ORANGE, "ghost": (0, 0, 0, 0)}[self.kind]
        if self.state == "down":
            base = tuple(c * 0.82 for c in base[:3]) + (base[3],)
        self.bg_color = base
        self.color = (1, 1, 1, 1) if self.kind in ("primary", "danger", "warn") else TEXT


class Card(BoxLayout):
    bg_color = ColorProperty(CARD)
    accent = ColorProperty((0, 0, 0, 0))


class Pill(Label):
    bg_color = ColorProperty((0.90, 0.95, 0.90, 1))


class SosButton(ButtonBehavior, FloatLayout):
    """Le grand bouton rond d'alerte."""


def vbox(**kw):
    """Colonne qui grandit avec son contenu (pour les ecrans qui defilent)."""
    box = BoxLayout(orientation="vertical", size_hint_y=None, padding=dp(14), spacing=dp(10), **kw)
    box.bind(minimum_height=box.setter("height"))
    return box


def scroll_screen(name, box):
    scr = Screen(name=name)
    sv = ScrollView(do_scroll_x=False, bar_width=dp(3))
    sv.add_widget(box)
    scr.add_widget(sv)
    return scr


def fmt_time(ts) -> str:
    return time.strftime("%d/%m %H:%M", time.localtime(ts))


def qr_texture(code: str):
    """Texture du QR code, ou None si 'qrcode' / 'pillow' ne sont pas installes."""
    img = ac.make_qr_image(code)
    if img is None:
        return None
    try:
        buf = BytesIO()
        img.convert("RGB").resize((230, 230), 0).save(buf, format="png")
        buf.seek(0)
        return CoreImage(buf, ext="png").texture
    except Exception:
        return None


# ================================================================== L'APPLICATION
class SosApp(App):
    COUNTDOWN = 3          # secondes pour annuler une alerte envoyee par erreur
    POLL_SECONDS = 1.5

    def __init__(self, profile=None, bus_dir=None, **kw):
        super().__init__(**kw)
        self.profile = profile or ARGS.profile
        self.store = ac.Store(HERE / "profiles" / self.profile)
        self.bus = ac.SmsBus(bus_dir or ARGS.bus)
        self.cancelled = False
        self.count = 0
        self.poll_event = None
        self.unlock_event = None
        self.last_sms = ""
        self.ui = {}                       # acces aux widgets importants (pratique pour les tests)

    # ------------------------------------------------------------ demarrage
    def build(self):
        Builder.load_string(KV)
        self.title = f"Alerte SOS chiffree - {self.profile}"
        Window.clearcolor = (1, 1, 1, 1)
        self.root = ScreenManager(transition=NoTransition())
        self.root.add_widget(self.make_setup())
        self.root.add_widget(self.make_unlock())
        self.root.current = "unlock" if self.store.exists() else "setup"
        return self.root

    def on_stop(self):
        if self.poll_event:
            self.poll_event.cancel()

    # ------------------------------------------------------------ creation du profil
    def make_setup(self):
        scr = Screen(name="setup")
        box = BoxLayout(orientation="vertical", padding=dp(22), spacing=dp(8))
        box.add_widget(Label(size_hint_y=1))
        box.add_widget(WLabel(text="Alerte SOS chiffree", bold=True, font_size="24sp"))
        box.add_widget(WLabel(text="Cree ton profil. Le PIN protege tes cles de contacts sur le telephone.",
                              color=MUTED))
        u = self.ui
        u["s_name"] = FInput(hint_text="Ton nom")
        u["s_phone"] = FInput(hint_text="Ton numero (+33 6 12 34 56 78)")
        u["s_pin"] = FInput(hint_text="Choisis un PIN (4 caracteres min.)", password=True)
        u["s_pin2"] = FInput(hint_text="Confirme le PIN", password=True)
        u["s_msg"] = WLabel(text="", color=RED)
        u["s_go"] = Btn(text="Creer mon profil", kind="primary", on_release=lambda *_: self.do_setup())
        for k in ("s_name", "s_phone", "s_pin", "s_pin2", "s_msg", "s_go"):
            box.add_widget(u[k])
        box.add_widget(Label(size_hint_y=1))
        scr.add_widget(box)
        return scr

    def do_setup(self):
        u = self.ui
        name, phone = u["s_name"].text.strip(), ac.normalize_phone(u["s_phone"].text)
        pin, pin2 = u["s_pin"].text, u["s_pin2"].text
        if not name or not phone:
            u["s_msg"].text = "Nom et numero obligatoires."
        elif len(pin) < 4:
            u["s_msg"].text = "Le PIN doit avoir au moins 4 caracteres."
        elif pin != pin2:
            u["s_msg"].text = "Les deux PIN sont differents."
        else:
            self.store.create(pin, name, phone)
            self.open_main()

    # ------------------------------------------------------------ deverrouillage
    def make_unlock(self):
        scr = Screen(name="unlock")
        box = BoxLayout(orientation="vertical", padding=dp(22), spacing=dp(8))
        box.add_widget(Label(size_hint_y=1))
        box.add_widget(WLabel(text="Profil verrouille", bold=True, font_size="24sp", halign="center"))
        box.add_widget(WLabel(text=f"Profil : {self.profile}", color=MUTED, halign="center"))
        u = self.ui
        u["u_pin"] = FInput(hint_text="PIN", password=True, halign="center",
                            on_text_validate=lambda *_: self.do_unlock())
        u["u_go"] = Btn(text="Deverrouiller", kind="primary", on_release=lambda *_: self.do_unlock())
        u["u_msg"] = WLabel(text="", color=RED, halign="center")
        u["u_flag"] = WLabel(text="", bold=True, halign="center", color=GREEN)
        for k in ("u_pin", "u_go", "u_msg", "u_flag"):
            box.add_widget(u[k])
        box.add_widget(Label(size_hint_y=1))
        scr.add_widget(box)
        scr.bind(on_pre_enter=lambda *_: self.refresh_unlock())
        return scr

    def refresh_unlock(self, *_):
        u = self.ui
        wait = self.store.lockout_remaining()
        u["u_flag"].text = f"Detecteur d'attaque (PIN) : {1 if wait else 0}"
        u["u_flag"].color = RED if wait else GREEN
        u["u_go"].disabled = bool(wait)
        if wait:
            u["u_msg"].text = f"Trop d'essais : bloque encore {wait} s."
            if not self.unlock_event:
                self.unlock_event = Clock.schedule_interval(self.refresh_unlock, 1)
        elif self.unlock_event:
            self.unlock_event.cancel()
            self.unlock_event = None
            u["u_msg"].text = ""

    def do_unlock(self):
        u = self.ui
        try:
            self.store.unlock(u["u_pin"].text)
        except ac.LockedOut as e:
            u["u_msg"].text = str(e)
        except ac.WrongPin as e:
            u["u_msg"].text = str(e)
        else:
            u["u_pin"].text = ""
            self.open_main()
            return
        u["u_pin"].text = ""
        self.refresh_unlock()

    def lock(self):
        self.cancelled = True
        if self.poll_event:
            self.poll_event.cancel()
            self.poll_event = None
        self.store = ac.Store(HERE / "profiles" / self.profile)
        self.ui["u_msg"].text = ""
        self.root.current = "unlock"

    # ------------------------------------------------------------ ecran principal
    def open_main(self):
        if self.root.has_screen("main"):
            self.root.remove_widget(self.root.get_screen("main"))
        self.root.add_widget(self.make_main())
        self.root.current = "main"
        self.refresh_all()
        if self.poll_event:
            self.poll_event.cancel()
        self.poll_event = Clock.schedule_interval(self.poll, self.POLL_SECONDS)

    def make_main(self):
        u, me = self.ui, self.store.me
        scr = Screen(name="main")
        col = BoxLayout(orientation="vertical")

        head = BoxLayout(size_hint_y=None, height=dp(58), padding=(dp(12), dp(8)), spacing=dp(6))
        u["me"] = RowLabel(text=f"[b]{me['name']}[/b]\n[color=666b73]{me['phone']}[/color]", markup=True)
        u["pill"] = Pill(text="Attaque : 0", color=GREEN)
        head.add_widget(u["me"])
        head.add_widget(u["pill"])
        head.add_widget(Btn(text="Verrouiller", size_hint_x=None, width=dp(92), height=dp(34),
                            on_release=lambda *_: self.lock()))
        col.add_widget(head)

        u["banner"] = Btn(text="", kind="danger", size_hint_y=None, height=0, opacity=0, disabled=True,
                          on_release=lambda *_: self.hide_banner())
        col.add_widget(u["banner"])

        self.tabs = ScreenManager(transition=NoTransition())
        self.tabs.add_widget(self.make_alert_tab())
        self.tabs.add_widget(self.make_contacts_tab())
        self.tabs.add_widget(self.make_inbox_tab())
        col.add_widget(self.tabs)

        nav = BoxLayout(size_hint_y=None, height=dp(54), padding=dp(4), spacing=dp(4))
        u["nav"] = {}
        for name, label in (("alert", "ALERTE"), ("contacts", "Contacts"), ("inbox", "Reception")):
            b = Btn(text=label, kind="ghost", on_release=lambda _b, n=name: self.show_tab(n))
            u["nav"][name] = b
            nav.add_widget(b)
        col.add_widget(nav)
        scr.add_widget(col)
        self.show_tab("alert")
        return scr

    def show_tab(self, name):
        self.tabs.current = name
        for n, b in self.ui["nav"].items():
            b.kind = "primary" if n == name else "ghost"

    def show_banner(self, text, kind="danger"):
        b = self.ui["banner"]
        b.text, b.kind = text, kind
        b.height, b.opacity, b.disabled = dp(52), 1, False
        b.text_size = (Window.width - dp(24), None)
        b.halign = "center"

    def hide_banner(self):
        b = self.ui["banner"]
        b.height, b.opacity, b.disabled = 0, 0, True

    # ------------------------------------------------------------ onglet ALERTE
    def make_alert_tab(self):
        u = self.ui
        box = vbox()
        gps = Card()
        gps.add_widget(WLabel(text="Position (GPS simule sur PC : saisis-la ici)", bold=True))
        row = BoxLayout(size_hint_y=None, height=dp(42), spacing=dp(8))
        u["lat"] = FInput(text=DEFAULT_LAT, hint_text="Latitude", input_filter=None)
        u["lon"] = FInput(text=DEFAULT_LON, hint_text="Longitude")
        row.add_widget(u["lat"])
        row.add_widget(u["lon"])
        gps.add_widget(row)
        gps.add_widget(WLabel(text="Accepte 35.541367 ou 35°32'28.9\"N (O/W = negatif). Tu peux aussi coller "
                                   "'latitude, longitude' ou un lien Google Maps dans le premier champ.",
                              color=MUTED, font_size="11sp"))
        box.add_widget(gps)

        box.add_widget(WLabel(text="Message court", color=MUTED))
        u["msg"] = FInput(text="Besoin d'aide, urgent")
        u["count"] = WLabel(text="", color=MUTED, halign="right")
        u["msg"].bind(text=lambda *_: self.update_count())
        box.add_widget(u["msg"])
        box.add_widget(u["count"])
        self.update_count()

        holder = FloatLayout(size_hint_y=None, height=dp(235))
        u["sos"] = SosButton(pos_hint={"center_x": 0.5, "center_y": 0.5}, on_release=lambda *_: self.start_alert())
        holder.add_widget(u["sos"])
        box.add_widget(holder)

        u["info"] = WLabel(text="", halign="center")
        box.add_widget(u["info"])
        u["result"] = BoxLayout(orientation="vertical", size_hint_y=None, spacing=dp(8))
        u["result"].bind(minimum_height=u["result"].setter("height"))
        box.add_widget(u["result"])
        return scroll_screen("alert", box)

    def update_count(self):
        n = len(self.ui["msg"].text.encode("utf-8"))
        over = n > ac.MSG_MAX
        self.ui["count"].text = f"{n}/{ac.MSG_MAX} octets" + ("  (sera coupe)" if over else "")
        self.ui["count"].color = RED if over else MUTED

    def set_info(self, text, color=TEXT):
        self.ui["info"].text, self.ui["info"].color = text, color

    def read_position(self):
        """Lit la position saisie : decimal (35.541367) ou degres (35°32'28.9"N).
        On peut aussi coller 'latitude, longitude' en entier dans le premier champ."""
        lat_t, lon_t = self.ui["lat"].text, self.ui["lon"].text
        link = ac.coords_from_link(lat_t) if lat_t.strip().lower().startswith("http") else None
        if link:                                            # lien Google Maps / OSM colle
            lat, lon = link
            ac.check_position(lat, lon)
            self.ui["lat"].text, self.ui["lon"].text = f"{lat:.6f}", f"{lon:.6f}"
            return lat, lon
        if not lon_t.strip():
            pair = ac.split_pair(lat_t)
            if pair:
                lat_t, lon_t = pair
        try:
            lat = ac.parse_coordinate(lat_t, "lat")
            lon = ac.parse_coordinate(lon_t, "lon")
        except ValueError as e:
            if "invalide" in str(e) or "utilise" in str(e):
                raise
            raise ValueError("Latitude et longitude doivent etre des nombres.")
        ac.check_position(lat, lon)
        self.ui["lat"].text, self.ui["lon"].text = f"{lat:.6f}", f"{lon:.6f}"   # affiche la valeur comprise
        return lat, lon

    def start_alert(self):
        if not self.store.data["recipients"]:
            return self.set_info("Aucun contact de confiance : ajoute-en dans l'onglet Contacts.", RED)
        try:
            self.read_position()
        except ValueError as e:
            return self.set_info(str(e), RED)
        self.cancelled = False
        self.count = self.COUNTDOWN
        box = BoxLayout(orientation="vertical", padding=dp(18), spacing=dp(10))
        box.add_widget(WLabel(text="Envoi de l'alerte dans...", bold=True, halign="center", font_size="18sp"))
        self.ui["countdown"] = Label(text=str(self.count), font_size="90sp", bold=True, color=RED)
        box.add_widget(self.ui["countdown"])
        box.add_widget(Btn(text="ANNULER", kind="danger", height=dp(54), on_release=lambda *_: self.cancel_alert()))
        self.modal = ModalView(size_hint=(0.86, None), height=dp(320), auto_dismiss=False,
                               background="", background_color=(1, 1, 1, 1))
        self.modal.add_widget(box)
        self.modal.open()
        Clock.schedule_once(self._tick, 1)

    def _tick(self, _dt):
        if self.cancelled:
            return
        self.count -= 1
        if self.count <= 0:
            self.modal.dismiss()
            self.do_send()
            return
        self.ui["countdown"].text = str(self.count)
        Clock.schedule_once(self._tick, 1)

    def cancel_alert(self):
        self.cancelled = True
        self.modal.dismiss()
        self.set_info("Alerte annulee.", MUTED)

    def do_send(self):
        try:
            lat, lon = self.read_position()
            sent = self.store.send_alert(self.bus, lat, lon, self.ui["msg"].text)
        except ValueError as e:
            return self.set_info(str(e), RED)
        self.set_info(f"Alerte chiffree envoyee a : {', '.join(n for n, _ in sent)}.", GREEN)
        res = self.ui["result"]
        res.clear_widgets()
        for name, sms in sent:
            card = Card()
            card.add_widget(WLabel(text=f"SMS envoye a {name} ({len(sms)} caracteres) :", bold=True))
            ti = AreaInput(text=sms, readonly=True)
            card.add_widget(ti)
            card.add_widget(Btn(text="Copier le SMS chiffre", height=dp(36),
                                on_release=lambda _b, s=sms: self.copy(s)))
            res.add_widget(card)
        self.last_sms = sent[0][1]

    def copy(self, text):
        try:
            Clipboard.copy(text)
        except Exception:
            pass

    # ------------------------------------------------------------ onglet CONTACTS
    def make_contacts_tab(self):
        u = self.ui
        box = vbox()
        box.add_widget(WLabel(text="Personnes que j'alerte", bold=True, font_size="16sp"))
        u["rec_list"] = Card()
        box.add_widget(u["rec_list"])
        form = Card()
        form.add_widget(WLabel(text="Ajouter un contact de confiance", color=MUTED))
        u["c_name"] = FInput(hint_text="Nom du contact")
        u["c_phone"] = FInput(hint_text="Numero (+33...)")
        form.add_widget(u["c_name"])
        form.add_widget(u["c_phone"])
        form.add_widget(Btn(text="Ajouter et creer l'invitation", kind="primary",
                            on_release=lambda *_: self.add_recipient()))
        box.add_widget(form)

        box.add_widget(WLabel(text="Personnes qui peuvent m'alerter", bold=True, font_size="16sp"))
        u["sen_list"] = Card()
        box.add_widget(u["sen_list"])
        inv = Card()
        u["inv_in"] = AreaInput(hint_text="Colle ici le code d'invitation (SOSKEY1:...)")
        inv.add_widget(u["inv_in"])
        inv.add_widget(Btn(text="Coller depuis le presse-papiers", height=dp(38),
                           on_release=lambda *_: self.paste_into(u["inv_in"])))
        inv.add_widget(Btn(text="Accepter l'invitation", kind="primary",
                           on_release=lambda *_: self.accept_invitation()))
        u["c_msg"] = WLabel(text="")
        inv.add_widget(u["c_msg"])
        box.add_widget(inv)
        return scroll_screen("contacts", box)

    def paste_into(self, widget):
        try:
            widget.text = Clipboard.paste() or ""
        except Exception:
            pass

    def refresh_contacts(self):
        u = self.ui
        for key, kind, with_invite in (("rec_list", "recipients", True), ("sen_list", "senders", False)):
            card = u[key]
            card.clear_widgets()
            items = self.store.data[kind]
            if not items:
                card.add_widget(WLabel(text="Personne pour le moment.", color=MUTED))
            for c in items:
                row = BoxLayout(size_hint_y=None, height=dp(48), spacing=dp(6))
                row.add_widget(RowLabel(text=f"[b]{c['name']}[/b]\n[color=666b73]{c['phone']}[/color]", markup=True))
                if with_invite:
                    row.add_widget(Btn(text="Invitation", size_hint_x=None, width=dp(88), height=dp(36),
                                       on_release=lambda _b, c=c: self.show_invitation(c)))
                row.add_widget(Btn(text="X", size_hint_x=None, width=dp(40), height=dp(36),
                                   on_release=lambda _b, k=kind, p=c["phone"]: self.remove_contact(k, p)))
                card.add_widget(row)

    def add_recipient(self):
        u = self.ui
        try:
            contact, _ = self.store.add_recipient(u["c_name"].text, u["c_phone"].text)
        except ValueError as e:
            u["c_msg"].text, u["c_msg"].color = str(e), RED
            return
        u["c_name"].text = u["c_phone"].text = ""
        self.refresh_contacts()
        self.show_invitation(contact)

    def remove_contact(self, kind, phone):
        self.store.remove(kind, phone)
        self.refresh_contacts()

    def accept_invitation(self):
        u = self.ui
        try:
            c = self.store.add_sender(u["inv_in"].text)
        except ValueError as e:
            u["c_msg"].text, u["c_msg"].color = str(e), RED
            return
        u["inv_in"].text = ""
        u["c_msg"].text = f"{c['name']} ({c['phone']}) peut maintenant t'envoyer des alertes."
        u["c_msg"].color = GREEN
        self.refresh_contacts()

    def show_invitation(self, contact):
        code = self.store.invitation_for(contact["phone"])
        self.current_code = code
        box = BoxLayout(orientation="vertical", padding=dp(14), spacing=dp(8))
        box.add_widget(WLabel(text=f"Invitation pour {contact['name']}", bold=True, halign="center", font_size="16sp"))
        box.add_widget(WLabel(text="Cette cle secrete permet de lire tes alertes. Donne-la en personne "
                                   "(scan du QR code), jamais par un canal public.", color=MUTED, font_size="12sp"))
        tex = qr_texture(code)
        if tex is not None:
            box.add_widget(Image(texture=tex, size_hint_y=None, height=dp(190)))
            self.ui["qr_shown"] = True
        else:
            box.add_widget(WLabel(text="(QR indisponible : pip install qrcode pillow)", color=MUTED))
            self.ui["qr_shown"] = False
        box.add_widget(AreaInput(text=code, readonly=True, height=dp(70), font_size="10sp"))
        box.add_widget(Btn(text="Copier le code", height=dp(38), on_release=lambda *_: self.copy(code)))
        self.inv_modal = ModalView(size_hint=(0.94, None), height=dp(560), background="",
                                   background_color=(1, 1, 1, 1))
        box.add_widget(Btn(text="Fermer", kind="primary", on_release=lambda *_: self.inv_modal.dismiss()))
        self.inv_modal.add_widget(box)
        self.inv_modal.open()

    # ------------------------------------------------------------ onglet RECEPTION
    def make_inbox_tab(self):
        u = self.ui
        box = vbox()
        box.add_widget(WLabel(text="Alertes recues", bold=True, font_size="16sp"))
        u["inbox_list"] = BoxLayout(orientation="vertical", size_hint_y=None, spacing=dp(10))
        u["inbox_list"].bind(minimum_height=u["inbox_list"].setter("height"))
        box.add_widget(u["inbox_list"])
        box.add_widget(WLabel(text="Lire un SMS recu (autre canal)", bold=True, font_size="16sp"))
        u["sms_in"] = AreaInput(hint_text="Colle ici le SMS recu (SOS1:...)")
        box.add_widget(u["sms_in"])
        box.add_widget(Btn(text="Coller depuis le presse-papiers", height=dp(38),
                           on_release=lambda *_: self.paste_into(u["sms_in"])))
        box.add_widget(Btn(text="Lire ce SMS", kind="primary", on_release=lambda *_: self.read_pasted()))
        return scroll_screen("inbox", box)

    def refresh_inbox(self):
        lst = self.ui["inbox_list"]
        lst.clear_widgets()
        inbox = self.store.data["inbox"]
        if not inbox:
            lst.add_widget(WLabel(text="Aucune alerte recue pour le moment.", color=MUTED))
        for a in inbox:
            card = Card(accent=RED)
            card.add_widget(WLabel(text=f"{a['sender']}   -   {fmt_time(a['time'])}", bold=True))
            card.add_widget(WLabel(text=a["message"] or "(sans message)", bold=True, font_size="17sp"))
            card.add_widget(WLabel(text=f"Position : {a['lat']:.6f}, {a['lon']:.6f}", color=MUTED))
            card.add_widget(WLabel(text=ac.to_dms(a["lat"], a["lon"]), color=MUTED))
            card.add_widget(WLabel(text="Integrite verifiee (CMAC) : OK", color=GREEN))
            if a.get("old"):
                card.add_widget(WLabel(text="Attention : alerte ancienne (plus de 24 h).", color=ORANGE))
            card.add_widget(Btn(text="Ouvrir la position sur la carte", kind="primary", height=dp(40),
                                on_release=lambda _b, a=a: self.open_map(a)))
            card.add_widget(Btn(text="Copier le lien de la carte", height=dp(36),
                                on_release=lambda _b, a=a: self.copy(ac.map_url(a["lat"], a["lon"]))))
            lst.add_widget(card)

    def open_map(self, alert):
        """Ouvre la carte dans le navigateur. Si ca echoue, copie le lien et l'affiche."""
        url = ac.map_url(alert["lat"], alert["lon"])
        opened = False
        try:
            opened = bool(webbrowser.open(url))
        except Exception:
            opened = False
        if not opened and sys.platform.startswith("win"):
            try:
                os.startfile(url)                      # plan B sous Windows
                opened = True
            except Exception:
                opened = False
        if opened:
            self.show_banner("Carte ouverte dans ton navigateur.", "warn")
        else:
            self.copy(url)
            self.show_banner("Navigateur introuvable. Le lien est copie : colle-le dans ton navigateur.", "warn")
        self.ui["last_map_url"] = url

    def read_pasted(self):
        text = self.ui["sms_in"].text.strip()
        if not text:
            return
        self.handle_results([self.store.process_sms(text)])
        self.ui["sms_in"].text = ""
        self.refresh_all()

    # ------------------------------------------------------------ reception automatique
    def poll(self, _dt=None):
        results = self.store.poll(self.bus)
        if results:
            self.handle_results(results)
            self.refresh_all()
        else:
            self.update_pill()

    def handle_results(self, results):
        for status, content in results:
            if status == "ok":
                self.show_banner(f"ALERTE de {content['sender']} : {content['message']}", "danger")
                self.show_tab("inbox")
            elif status == "bad":
                self.show_banner(f"SMS suspect rejete : {content}", "warn")
            elif status == "replay":
                self.show_banner("Alerte deja recue : copie rejetee (rejeu).", "warn")

    def update_pill(self):
        flag = self.store.sms_attack_flag()
        p = self.ui["pill"]
        p.text = f"Attaque : {flag}"
        p.color = (1, 1, 1, 1) if flag else GREEN
        p.bg_color = RED if flag else (0.90, 0.95, 0.90, 1)

    def refresh_all(self):
        self.refresh_contacts()
        self.refresh_inbox()
        self.update_pill()


if __name__ == "__main__":
    SosApp().run()