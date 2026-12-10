#!/usr/bin/env python3
"""
Hybrid encryption written BY HAND (no 'cryptography' library):

  * AES-128 / 192 / 256 implemented from scratch (SubBytes, ShiftRows,
    MixColumns, AddRoundKey, key expansion) + CTR mode for any text length.
  * RSA-2048 implemented from scratch (Miller-Rabin primes, modular math).
  * The text size chooses the AES key size.
  * The RSA public key wraps the AES key; the private key file is locked
    with the master secret.
  * Attack detector: 1 = attack, 0 = no attack.
        attack == 0 -> wrap the REAL AES key   (text can be decrypted)
        attack == 1 -> wrap a WRONG random key (text is lost)

Only the Python standard library is used (secrets for randomness,
hashlib for key derivation). Integrity uses our own AES-CMAC.

!! Educational code. Home-made crypto is NOT safe for real secrets. !!

Run:  python textencry.py            (--simulate-attack to test the attack mode)
      python textencry.py --show-rounds   (prints the AES round table)
"""
import base64
import getpass
import hashlib
import json
import secrets
import sys
import time
from pathlib import Path

# ================================================================ SETTINGS
SIZE_LIMIT_128 = 64      # text up to 64 bytes   -> AES-128
SIZE_LIMIT_192 = 256     # text up to 256 bytes  -> AES-192, above -> AES-256
MAX_FAILS = 3            # failed decrypts allowed ...
WINDOW_SECONDS = 60      # ... inside this time window

BASE_DIR = Path(__file__).resolve().parent
PRIV_FILE = BASE_DIR / "private_key.json"
PUB_FILE = BASE_DIR / "public_key.json"
STATE_FILE = BASE_DIR / ".attack_state.json"

HEADER_BY_BITS = {128: 1, 192: 2, 256: 3}
BITS_BY_HEADER = {v: k for k, v in HEADER_BY_BITS.items()}


# ================================================================ AES (by hand)
def xtime(a: int) -> int:
    """Multiply by 2 in GF(2^8)."""
    a <<= 1
    if a & 0x100:
        a ^= 0x11B
    return a & 0xFF


def gmul(a: int, b: int) -> int:
    """Multiply two bytes in GF(2^8)."""
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = xtime(a)
        b >>= 1
    return r


def _build_sbox():
    """Build the S-box: multiplicative inverse in GF(2^8) + affine transform."""
    sbox = []
    for x in range(256):
        inv = 0
        if x:
            inv = x                      # x^254 = x^-1
            for _ in range(253):
                inv = gmul(inv, x)
        s = inv
        for shift in range(1, 5):
            s ^= ((inv << shift) | (inv >> (8 - shift))) & 0xFF
        sbox.append(s ^ 0x63)
    return sbox


SBOX = _build_sbox()


def key_expansion(key: bytes):
    """Return the list of round keys (each is 16 bytes)."""
    nk = len(key) // 4                   # 4, 6 or 8 words
    nr = nk + 6                          # 10, 12 or 14 rounds
    words = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (nr + 1)):
        temp = words[i - 1][:]
        if i % nk == 0:
            temp = temp[1:] + temp[:1]                 # RotWord
            temp = [SBOX[b] for b in temp]             # SubWord
            temp[0] ^= rcon
            rcon = xtime(rcon)
        elif nk > 6 and i % nk == 4:
            temp = [SBOX[b] for b in temp]
        words.append([a ^ b for a, b in zip(words[i - nk], temp)])
    return [sum(words[4 * r:4 * r + 4], []) for r in range(nr + 1)]


def sub_bytes(s):
    return [SBOX[b] for b in s]


def shift_rows(s):
    # state is column-major: index = row + 4*col ; row r shifts left by r
    return [s[r + 4 * ((c + r) % 4)] for c in range(4) for r in range(4)]


def mix_columns(s):
    out = []
    for c in range(4):
        a = s[4 * c:4 * c + 4]
        out += [
            gmul(a[0], 2) ^ gmul(a[1], 3) ^ a[2] ^ a[3],
            a[0] ^ gmul(a[1], 2) ^ gmul(a[2], 3) ^ a[3],
            a[0] ^ a[1] ^ gmul(a[2], 2) ^ gmul(a[3], 3),
            gmul(a[0], 3) ^ a[1] ^ a[2] ^ gmul(a[3], 2),
        ]
    return out


def add_round_key(s, rk):
    return [a ^ b for a, b in zip(s, rk)]


def _hex(s):
    return " ".join(f"{b:02x}" for b in s)


def aes_encrypt_block(block: bytes, round_keys, trace: bool = False) -> bytes:
    nr = len(round_keys) - 1
    s = add_round_key(list(block), round_keys[0])
    if trace:
        print(f"{'Round':<6}{'Start of round':<50}{'After SubBytes':<50}"
              f"{'After ShiftRows':<50}{'After MixColumns':<50}Round key")
        print(f"{'input':<6}{_hex(block)}")
        print(f"{0:<6}{_hex(s)}")
    for r in range(1, nr + 1):
        start = s
        s = sub_bytes(s)
        a = s
        s = shift_rows(s)
        b = s
        if r != nr:
            s = mix_columns(s)
        c = s if r != nr else None
        s = add_round_key(s, round_keys[r])
        if trace:
            print(f"{r:<6}{_hex(start):<50}{_hex(a):<50}{_hex(b):<50}"
                  f"{(_hex(c) if c else '-'):<50}{_hex(round_keys[r])}")
    return bytes(s)


def aes_ctr(key: bytes, nonce: bytes, data: bytes) -> bytes:
    """CTR mode: encrypts and decrypts any length. nonce = 12 bytes."""
    rks = key_expansion(key)
    out = bytearray()
    for i in range(0, len(data), 16):
        counter_block = nonce + (i // 16).to_bytes(4, "big")
        stream = aes_encrypt_block(counter_block, rks)
        chunk = data[i:i + 16]
        out += bytes(a ^ b for a, b in zip(chunk, stream))
    return bytes(out)


# ================================================================ CMAC (by hand)
def _dbl(block: bytes) -> bytes:
    """Multiply a 16-byte block by 2 in GF(2^128) (used to make the subkeys)."""
    n = int.from_bytes(block, "big") << 1
    if n >> 128:
        n = (n & ((1 << 128) - 1)) ^ 0x87
    return n.to_bytes(16, "big")


def aes_cmac(key: bytes, message: bytes) -> bytes:
    """AES-CMAC (RFC 4493): returns a 16-byte authentication tag."""
    rks = key_expansion(key)
    L = aes_encrypt_block(bytes(16), rks)
    k1 = _dbl(L)
    k2 = _dbl(k1)
    # split into 16-byte blocks (an empty message is one empty, padded block)
    blocks = [message[i:i + 16] for i in range(0, len(message), 16)] or [b""]
    last = blocks[-1]
    if len(last) == 16:
        last = bytes(a ^ b for a, b in zip(last, k1))
    else:
        last = last + b"\x80" + bytes(15 - len(last))
        last = bytes(a ^ b for a, b in zip(last, k2))
    state = bytes(16)
    for blk in blocks[:-1]:
        state = aes_encrypt_block(bytes(a ^ b for a, b in zip(state, blk)), rks)
    return aes_encrypt_block(bytes(a ^ b for a, b in zip(state, last)), rks)


def mac_key_from(key: bytes) -> bytes:
    """A separate key for the MAC, so the encryption key is never reused for it."""
    return hashlib.sha256(b"mac" + key).digest()[:len(key)]


# ================================================================ RSA (by hand)
SMALL_PRIMES = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71]


def is_prime(n: int, rounds: int = 40) -> bool:
    """Miller-Rabin primality test."""
    if n < 2:
        return False
    for p in SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def random_prime(bits: int) -> int:
    while True:
        c = secrets.randbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if is_prime(c):
            return c


def rsa_generate(bits: int = 2048):
    e = 65537
    while True:
        p, q = random_prime(bits // 2), random_prime(bits // 2)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if phi % e == 0:
            continue
        n = p * q
        if n.bit_length() != bits:
            continue
        d = pow(e, -1, phi)              # modular inverse
        return n, e, d


def rsa_size(n: int) -> int:
    return (n.bit_length() + 7) // 8


def rsa_wrap(key: bytes, n: int, e: int) -> bytes:
    """Pad with random bytes (so same key never gives same result), then m^e mod n."""
    k = rsa_size(n)
    pad_len = k - len(key) - 3
    pad = bytes(secrets.randbelow(255) + 1 for _ in range(pad_len))  # non-zero bytes
    em = b"\x00\x02" + pad + b"\x00" + key
    c = pow(int.from_bytes(em, "big"), e, n)
    return c.to_bytes(k, "big")


def rsa_unwrap(wrapped: bytes, n: int, d: int) -> bytes:
    k = rsa_size(n)
    m = pow(int.from_bytes(wrapped, "big"), d, n).to_bytes(k, "big")
    if m[0] != 0 or m[1] != 2 or 0 not in m[2:]:
        raise ValueError("bad RSA padding")
    return m[m.index(0, 2) + 1:]


# ================================================================ key storage
def _master_key(master: bytes, salt: bytes) -> bytes:
    return hashlib.scrypt(master, salt=salt, n=2 ** 14, r=8, p=1, dklen=32)


def _lock(master: bytes, plaintext: bytes) -> dict:
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    key = _master_key(master, salt)
    ct = aes_ctr(key, nonce, plaintext)
    tag = aes_cmac(mac_key_from(key), nonce + ct)
    return {"salt": salt.hex(), "nonce": nonce.hex(), "ct": ct.hex(), "tag": tag.hex()}


def _unlock(master: bytes, blob: dict) -> bytes:
    salt, nonce = bytes.fromhex(blob["salt"]), bytes.fromhex(blob["nonce"])
    ct, tag = bytes.fromhex(blob["ct"]), bytes.fromhex(blob["tag"])
    key = _master_key(master, salt)
    if not secrets.compare_digest(tag, aes_cmac(mac_key_from(key), nonce + ct)):
        raise ValueError("wrong master secret")
    return aes_ctr(key, nonce, ct)


def get_master_secret() -> bytes:
    import os
    secret = os.environ.get("AES_MASTER_SECRET")
    if not secret:
        if sys.stdin.isatty():
            secret = getpass.getpass("Master secret (hidden): ")
        else:
            secret = input("Master secret (visible in this console): ")
    if not secret:
        sys.exit("A master secret is required.")
    return secret.encode()


def load_or_create_rsa(master: bytes):
    if not PRIV_FILE.exists():
        print("Generating RSA-2048 keys by hand (this can take several seconds)...")
        n, e, d = rsa_generate(2048)
        PUB_FILE.write_text(json.dumps({"n": hex(n), "e": e}))
        secret = json.dumps({"n": hex(n), "d": hex(d)}).encode()
        PRIV_FILE.write_text(json.dumps(_lock(master, secret)))
        print("New RSA key pair created.")
    try:
        priv = json.loads(_unlock(master, json.loads(PRIV_FILE.read_text())))
    except ValueError:
        sys.exit("Wrong master secret (cannot open the private key).\n"
                 f"The key file is here: {PRIV_FILE}\n"
                 "Use the original secret, or run again with --reset to delete the old keys "
                 "and create new ones.")
    pub = json.loads(PUB_FILE.read_text())
    return (int(priv["n"], 16), int(priv["d"], 16)), (int(pub["n"], 16), pub["e"])


# ================================================================ attack detector
def _load_state() -> dict:
    try:
        return json.loads(STATE_FILE.read_text())
    except Exception:
        return {"fails": []}


def record_failure() -> None:
    state = _load_state()
    state["fails"].append(time.time())
    STATE_FILE.write_text(json.dumps(state))


def clear_failures() -> None:
    STATE_FILE.write_text(json.dumps({"fails": []}))


def detect_attack(force: bool = False) -> int:
    """Return 1 if an attack is detected, else 0."""
    if force:
        return 1
    now = time.time()
    recent = [t for t in _load_state()["fails"] if now - t <= WINDOW_SECONDS]
    return 1 if len(recent) >= MAX_FAILS else 0


# ================================================================ encrypt / decrypt
def key_bits_for(text: bytes) -> int:
    n = len(text)
    if n <= SIZE_LIMIT_128:
        return 128
    if n <= SIZE_LIMIT_192:
        return 192
    return 256


def encrypt(text: str, public, attack: int, show_rounds: bool = False):
    n, e = public
    data = text.encode("utf-8")
    bits = key_bits_for(data)
    aes_key = secrets.token_bytes(bits // 8)
    nonce = secrets.token_bytes(12)
    if show_rounds:
        print(f"\nAES-{bits} round table for the first block:")
        aes_encrypt_block(nonce + (0).to_bytes(4, "big"), key_expansion(aes_key), trace=True)
        print()
    ct = aes_ctr(aes_key, nonce, data)
    header = bytes([HEADER_BY_BITS[bits]])
    # integrity tag: lets us detect a wrong key or modified data
    tag = aes_cmac(mac_key_from(aes_key), header + nonce + ct)
    # Under attack, wrap a WRONG key: the text can never be decrypted.
    to_wrap = secrets.token_bytes(bits // 8) if attack else aes_key
    wrapped = rsa_wrap(to_wrap, n, e)
    enc_key = base64.b64encode(wrapped).decode()
    enc_text = base64.b64encode(header + nonce + tag + ct).decode()
    return enc_key, enc_text


def decrypt(enc_key: str, enc_text: str, private) -> str:
    n, d = private
    wrapped = base64.b64decode(enc_key)
    raw = base64.b64decode(enc_text)
    header = raw[:1]
    nonce = raw[1:13]
    tag = raw[13:29]
    ct = raw[29:]
    if header[0] not in BITS_BY_HEADER:
        raise ValueError("bad header")
    if len(wrapped) != rsa_size(n):
        raise ValueError("bad encrypted key")
    aes_key = rsa_unwrap(wrapped, n, d)
    expected = aes_cmac(mac_key_from(aes_key), header + nonce + ct)
    if not secrets.compare_digest(tag, expected):
        raise ValueError("wrong key or modified data")
    return aes_ctr(aes_key, nonce, ct).decode("utf-8")


# ================================================================ CLI
FRIEND_FILE = BASE_DIR / "friend_public_key.json"


def export_public(public) -> str:
    """My public key as one text line that can be sent to the friend."""
    n, e = public
    return base64.b64encode(json.dumps({"n": hex(n), "e": e}).encode()).decode()


def import_public(text: str):
    d = json.loads(base64.b64decode(text.strip()))
    return int(d["n"], 16), d["e"]


def load_friend():
    try:
        d = json.loads(FRIEND_FILE.read_text())
        return int(d["n"], 16), d["e"]
    except Exception:
        return None


def reset_keys() -> None:
    for f in (PRIV_FILE, PUB_FILE, FRIEND_FILE, STATE_FILE):
        if f.exists():
            f.unlink()
            print(f"Deleted {f}")
    print("Old keys deleted. New ones will be created with the secret you enter now.")


def main() -> None:
    if "--reset" in sys.argv:
        reset_keys()
    master = get_master_secret()
    private, public = load_or_create_rsa(master)
    friend = load_friend()
    force = "--simulate-attack" in sys.argv
    show = "--show-rounds" in sys.argv
    while True:
        print("\n[p] show MY public key   [i] import FRIEND's public key")
        print("[e] encrypt for friend   [d] decrypt a message   [q] quit")
        choice = input("Choice: ").strip().lower()
        if choice == "q":
            break
        if choice == "p":
            print("Send this line to your friend (it is safe to share):")
            print(export_public(public))
        elif choice == "i":
            try:
                friend = import_public(input("Paste your friend's public key: "))
                FRIEND_FILE.write_text(json.dumps({"n": hex(friend[0]), "e": friend[1]}))
                print("Friend's public key saved.")
            except Exception:
                print("That is not a valid public key.")
        elif choice == "e":
            if friend is None:
                print("Import your friend's public key first ([i]).")
                continue
            text = input("Text to encrypt: ")
            attack = detect_attack(force)
            enc_key, enc_text = encrypt(text, friend, attack, show)
            print(f"Attack flag    : {attack}")
            print(f"Key size       : AES-{key_bits_for(text.encode())}")
            print(f"Encrypted key  : {enc_key}")
            print(f"Encrypted text : {enc_text}")
            print("Send BOTH lines to your friend.")
        elif choice == "d":
            enc_key = input("Enter the encrypted key : ").strip()
            enc_text = input("Enter the encrypted text: ").strip()
            try:
                print("Decrypted data :", decrypt(enc_key, enc_text, private))
                clear_failures()
            except Exception:
                record_failure()
                print("Decryption failed.")
                print(f"Attack flag : {detect_attack(force)}")


if __name__ == "__main__":
    main()
