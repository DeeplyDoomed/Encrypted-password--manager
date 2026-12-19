# vault.py - simple password manager for termux
# started this to learn how encryption works on android

import os, json, base64, getpass, sys
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

VAULT = os.path.expanduser("~/.myvault.json")

def getkey(pw, salt):
    k = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32,
                   salt=salt, iterations=390000)
    return k.derive(pw.encode())

def save(d, pw):
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = getkey(pw, salt)
    locked = AESGCM(key).encrypt(nonce, json.dumps(d).encode(), None)
    blob = {
        "salt": base64.b64encode(salt).decode(),
        "nonce": base64.b64encode(nonce).decode(),
        "data": base64.b64encode(locked).decode()
    }
    with open(VAULT, "w") as f:
        json.dump(blob, f)
    os.chmod(VAULT, 0o600)

def load(pw):
    with open(VAULT) as f:
        blob = json.load(f)
    salt = base64.b64decode(blob["salt"])
    nonce = base64.b64decode(blob["nonce"])
    key = getkey(pw, salt)
    raw = AESGCM(key).decrypt(nonce, base64.b64decode(blob["data"]), None)
    return json.loads(raw.decode())

def cmd_add(args, pw):
    d = load(pw) if os.path.exists(VAULT) else {}
    name, user, p = args
    d[name] = {"user": user, "pass": p}
    save(d, pw)
    print("saved " + name)

def main():
    if len(sys.argv) < 5 or sys.argv[1] != "add":
        print("usage: python vault.py add <name> <user> <pass>")
        return
    pw = getpass.getpass("master password: ")
    cmd_add(sys.argv[2:5], pw)

if __name__ == "__main__":
    main()
