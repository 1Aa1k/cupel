package demo

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/md5"
	"crypto/mlkem"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/pbkdf2"
	"golang.org/x/crypto/scrypt"
	"github.com/golang-jwt/jwt/v5"
)

func demo() {
	_ = sha256.Sum256(data)
	_ = sha1.New()
	_ = md5.Sum(data)
	_ = sha512.New384()
	_ = sha512.Sum512_256(data)
	_ = hmac.New(sha256.New, key)
	_, _ = rsa.GenerateKey(rand.Reader, 2048)
	_, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, _, _ = ed25519.GenerateKey(rand.Reader)
	_, _ = ecdh.X25519().GenerateKey(rand.Reader)
	_, _ = mlkem.GenerateKey768()
	_, _ = aes.NewCipher(key)
	_, _ = cipher.NewGCM(block)
	_, _ = chacha20poly1305.New(key)
	_ = argon2.IDKey(pw, salt, 1, 64*1024, 4, 32)
	_, _ = scrypt.Key(pw, salt, 32768, 8, 1, 32)
	_ = pbkdf2.Key(pw, salt, 4096, 32, sha256.New)
	_ = jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	_ = sha1.Sum(data) // cupel: ignore
}
