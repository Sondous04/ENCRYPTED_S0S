# SOS chiffré : alerte d'urgence par SMS

Projet de télécommunications et de cryptographie. En danger, on appuie sur **un seul bouton** : l'application envoie sa **position GPS** et un **message court**, dans un **SMS chiffré**, à 2 ou 3 contacts de confiance. Personne d'autre ne peut lire la position, la modifier ou fabriquer une fausse alerte.

> **Projet pédagogique.** Les algorithmes (AES, CMAC) sont codés à la main pour apprendre le cours. Ne l'utilise pas comme une vraie application de secours : utilise les services d'urgence (112).

## Le problème

- Le SMS est rapide et universel, mais il n'est **pas chiffré de bout en bout** : il passe par l'opérateur.
- Les messageries chiffrées (Signal, WhatsApp) demandent une **connexion Internet**.
- La position est une **donnée très sensible**.

**Notre besoin :** un message qui passe avec le seul réseau mobile, chiffré de bout en bout, déclenché en un seul geste.

## Comment ça marche

1. Appui sur le bouton SOS, avec un décompte de 3 secondes annulable.
2. L'application prend la position et un message court (60 octets au plus).
3. Elle **chiffre** avec AES-CTR et **signe** avec AES-CMAC.
4. Le contact reçoit le SMS, vérifie la signature, déchiffre et peut ouvrir la position sur la carte.

### Contenu du SMS

```
"SOS1:" + base64( version (1) | id de clé (3) | nonce (8)
                  | AES-CTR( latitude (4) | longitude (4) | heure (4) | message (≤ 60) )
                  | tag CMAC (8) )
```

Environ 96 à 130 caractères, donc **un seul SMS**. La position est stockée en entiers (×10⁶), soit une précision d'environ 10 cm.

## Algorithmes utilisés

| Besoin | Algorithme |
|---|---|
| Confidentialité | **AES-CTR**, clé de 128 bits, codé à la main (vérifié avec les vecteurs FIPS-197) |
| Intégrité et authenticité | **AES-CMAC** (RFC 4493), tag tronqué à 8 octets |
| Protection du téléphone | **PIN + scrypt** : le PIN est transformé en clé qui chiffre le profil |
| Anti-rejeu | **Nonce** unique mémorisé : une alerte déjà reçue est rejetée |
| Détection d'attaque | Indicateur **1/0** : 3 SMS suspects en 60 s → « Attaque : 1 » |

La clé secrète de 16 octets est échangée **avant le danger**, par une invitation sous forme de **QR code**.

## Structure du projet

| Fichier | Rôle |
|---|---|
| `main.py` | Simulateur de téléphone (interface Kivy) |
| `alert_core.py` | Cœur de l'application : alerte, invitation, réseau SMS simulé, détecteur |
| `textencry.py` | AES, CTR, CMAC et RSA codés à la main |
| `attacker.py` | Outil du **pirate** pour tester les attaques |
| `phones.py` | Ouvre plusieurs téléphones d'un coup |
| `reset.py` | Remet la démonstration à zéro |
| `requirements.txt` | Bibliothèques Python nécessaires |

Le « réseau SMS » est simulé par un dossier (`sms_bus`) : aucune connexion Internet n'est nécessaire.

## Installation

Prérequis : Python 3 (testé avec 3.14) et Windows, Linux ou macOS.

```bash
git clone <URL-DU-DEPOT>
cd <NOM-DU-DEPOT>
python -m venv .venv
```

Activation de l'environnement :

```powershell
# Windows (PowerShell)
.venv\Scripts\Activate.ps1
```

```bash
# Linux / macOS
source .venv/bin/activate
```

Puis :

```bash
pip install -r requirements.txt
```

## Utilisation

**Remettre à zéro** (fenêtres fermées) :

```bash
python reset.py
```

**Ouvrir deux téléphones :**

```bash
python phones.py alice bob --height 640
```

ou, un terminal par téléphone :

```bash
python main.py --profile alice
python main.py --profile bob --x 420
```

À la première ouverture, crée un profil : nom, numéro de téléphone (différent pour chaque téléphone) et PIN d'au moins 4 caractères.

### Scénario de démonstration

1. Alice ajoute le numéro de Bob dans **Contacts**.
2. Alice envoie une alerte **avant** que Bob ait accepté l'invitation : Bob la rejette (« expéditeur inconnu »).
3. Bob accepte l'invitation d'Alice, Alice renvoie l'alerte : elle est reçue et vérifiée, et la position s'ouvre sur la carte.
4. Le pirate attaque (voir ci-dessous).

La position se saisit en décimal (`35.541367`), en degrés (`35°32'28.9"N`), en `latitude, longitude` collé dans le premier champ, ou avec un lien Google Maps complet.

## Tester les attaques

Dans un terminal séparé (avec l'environnement activé), remplace le numéro par celui du téléphone qui **reçoit** :

```bash
python attacker.py sniff
python attacker.py tamper
python attacker.py replay
python attacker.py forge --to 0600000000
python attacker.py flood --to 0600000000 --count 5
```

| Attaque | Défense | Réaction de l'application |
|---|---|---|
| Écoute (`sniff`) | AES-CTR | SMS illisible |
| Modification (`tamper`) | CMAC | « Alerte modifiée » |
| Rejeu (`replay`) | Nonce mémorisé | « Copie rejetée » |
| Fausse alerte (`forge`) | Clé partagée | « Expéditeur inconnu » |
| Inondation (`flood`) | 3 suspects en 60 s | Voyant « Attaque : 1 » |

`tamper` et `replay` reprennent la dernière alerte réelle : le contact doit avoir accepté l'invitation et reçu une alerte avant.

## Limites

- La position est saisie à la main sur PC (pas de GPS réel).
- La clé doit être partagée avant le danger et n'est pas renouvelée.
- Le réseau SMS est simulé.

## Améliorations possibles

- GPS réel sur Android.
- Échange de clé à distance (RSA ou Diffie-Hellman).
- Renouvellement régulier des clés.
- Envoi par un vrai réseau SMS.
- Code de contrainte : un second PIN qui envoie l'alerte en silence.

## Auteurs

[Prénom Nom] et [Prénom Nom], [formation / établissement], [année].
