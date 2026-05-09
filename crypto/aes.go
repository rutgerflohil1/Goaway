package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"hash"
	"io"

	"golang.org/x/crypto/hkdf"
)

// KeyPadding derives a 32-byte encryption key from the user key using HKDF-SHA256, replacing insecure zero-padding
func KeyPadding(key []byte) []byte {
	if string(key) == "" {
		return nil
	}

	hasher := func() hash.Hash { return sha256.New() }
	hkdfReader := hkdf.New(hasher, key, []byte("goaway-aes-key"), []byte("V2.2"))
	derivedKey := make([]byte, 32)
	io.ReadFull(hkdfReader, derivedKey)
	return derivedKey
}

// genNonce generates a random nonce of the specified length for AES-GCM encryption
func genNonce(nonceSize int) []byte {
	nonce := make([]byte, nonceSize)
	io.ReadFull(rand.Reader, nonce)
	return nonce
}

// AESDecrypt decrypts data using AES-256-GCM; returns raw data when key is nil
func AESDecrypt(cryptedData, key []byte) []byte {
	if key == nil {
		return cryptedData
	}

	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	nonceSize := gcm.NonceSize()
	nonce, cryptedData := cryptedData[:nonceSize], cryptedData[nonceSize:]
	origData, _ := gcm.Open(nil, nonce, cryptedData, nil)
	return origData
}

// AESEncrypt encrypts data using AES-256-GCM; returns raw data when key is nil
func AESEncrypt(origData, key []byte) []byte {
	if key == nil {
		return origData
	}

	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	nonce := genNonce(gcm.NonceSize())
	return gcm.Seal(nonce, nonce, origData, nil)
}
