import hashlib, hmac, jwt
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, x25519, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from Crypto.PublicKey import RSA
from Crypto.Cipher import AES
from Crypto.Hash import SHA256

a = hashlib.sha256(b"x").hexdigest()
b = hashlib.md5(data)
c = hashlib.new("sha1")
d = hashlib.sha3_256()
e = hmac.new(key, msg, hashlib.sha256)
f = rsa.generate_private_key(public_exponent=65537, key_size=2048)
g = ec.generate_private_key(ec.SECP256R1())
h = ed25519.Ed25519PrivateKey.generate()
i = x25519.X25519PrivateKey.generate()
j = Cipher(algorithms.AES(key), modes.GCM(iv))
k = AESGCM(key)
l = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=s, iterations=600000)
m = Scrypt(salt=s, length=32, n=2**14, r=8, p=1)
n = HKDF(algorithm=hashes.SHA512(), length=32, salt=None, info=b"")
o = jwt.encode(payload, key, algorithm="RS256")
p = jwt.decode(tok, key, algorithms=["ES256", "HS256"])
q = RSA.generate(2048)
r = AES.new(key, AES.MODE_GCM)
s = SHA256.new(b"x")
t = hashlib.sha1(x)  # cupel: ignore
