"""Encrypted backup: copies the user's chosen folder into one encrypted archive.
Originals are never modified. The key is derived from the user's passphrase."""
import io, os, tarfile, getpass, base64
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

def make_key(passphrase: str, salt: bytes) -> bytes:
    return base64.urlsafe_b64encode(Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(passphrase.encode()))

def backup(src_dir: str, out_file: str) -> None:
    salt = os.urandom(16)
    f = Fernet(make_key(getpass.getpass("Backup passphrase: "), salt))
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for root, _, files in os.walk(src_dir):
            for name in files:
                tar.add(os.path.join(root, name))
    with open(out_file, "wb") as out:
        out.write(salt + f.encrypt(buf.getvalue()))

if __name__ == "__main__":
    backup(os.path.expanduser("~/Documents"), "documents-backup.bin")
