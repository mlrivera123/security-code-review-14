package encryption_test

import (
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unkeyed/unkey/pkg/encryption"
)

// TestEncryptDecryptWithAAD documents the round-trip contract for the AAD
// variant: the same key, nonce, ciphertext, and aad must decrypt to the
// original plaintext.
func TestEncryptDecryptWithAAD(t *testing.T) {
	t.Parallel()

	data := make([]byte, 1024)
	_, err := rand.Read(data)
	require.NoError(t, err)

	key := make([]byte, 32)
	_, err = rand.Read(key)
	require.NoError(t, err)

	aad := []byte("vault.v1.data\x00ws_test\x00dek_test")

	nonce, ciphertext, err := encryption.EncryptWithAAD(key, data, aad)
	require.NoError(t, err)
	require.Len(t, nonce, 12)

	plaintext, err := encryption.DecryptWithAAD(key, nonce, ciphertext, aad)
	require.NoError(t, err)
	require.Equal(t, data, plaintext)
}

// TestDecryptWithAAD_WrongAADFails is the core security guarantee: a
// ciphertext that was sealed with one AAD must not authenticate against a
// different AAD, even when key and nonce are correct. This is what blocks
// confused-deputy attacks where a row is moved between containers.
func TestDecryptWithAAD_WrongAADFails(t *testing.T) {
	t.Parallel()

	data := []byte("super secret payload")
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)

	originalAAD := []byte("vault.v1.data\x00ws_alpha\x00dek_one")
	tamperedAAD := []byte("vault.v1.data\x00ws_beta\x00dek_one")

	nonce, ciphertext, err := encryption.EncryptWithAAD(key, data, originalAAD)
	require.NoError(t, err)

	_, err = encryption.DecryptWithAAD(key, nonce, ciphertext, tamperedAAD)
	require.Error(t, err, "decryption must fail when AAD is changed")

	// Sanity check the original AAD still decrypts.
	plaintext, err := encryption.DecryptWithAAD(key, nonce, ciphertext, originalAAD)
	require.NoError(t, err)
	require.Equal(t, data, plaintext)
}

// TestDecryptWithAAD_NilAADMatchesEmpty verifies the identity nil == empty
// for AAD values. AES-GCM treats nil and an empty slice the same way; the
// wrapper preserves that.
func TestDecryptWithAAD_NilAADMatchesEmpty(t *testing.T) {
	t.Parallel()

	data := []byte("payload")
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)

	nonce, ciphertext, err := encryption.EncryptWithAAD(key, data, nil)
	require.NoError(t, err)

	plaintext, err := encryption.DecryptWithAAD(key, nonce, ciphertext, []byte{})
	require.NoError(t, err)
	require.Equal(t, data, plaintext)
}

// TestLegacyDecryptCompatibility documents the migration contract: a
// ciphertext sealed with the legacy (no-AAD) Encrypt function must remain
// decryptable via the legacy Decrypt function, even after the AAD-bound
// variants are introduced. This is what lets the vault keep reading
// pre-migration data.
func TestLegacyDecryptCompatibility(t *testing.T) {
	t.Parallel()

	data := []byte("legacy payload")
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)

	nonce, ciphertext, err := encryption.Encrypt(key, data)
	require.NoError(t, err)

	plaintext, err := encryption.Decrypt(key, nonce, ciphertext)
	require.NoError(t, err)
	require.Equal(t, data, plaintext)
}

// TestLegacyCiphertextFailsAADDecrypt verifies the asymmetry that the vault
// fallback path relies on: a ciphertext sealed without AAD must NOT
// authenticate when the decrypt side passes a non-empty AAD. This is what
// lets the vault unambiguously distinguish "legacy row, fall back" from
// "tampered row, surface error" - the former triggers the fallback,
// the latter triggers the eventual decrypt error.
func TestLegacyCiphertextFailsAADDecrypt(t *testing.T) {
	t.Parallel()

	data := []byte("legacy payload")
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)

	// Seal without AAD (legacy path).
	nonce, ciphertext, err := encryption.Encrypt(key, data)
	require.NoError(t, err)

	// Attempting to open with a non-empty AAD must fail because the
	// stored GCM tag was computed with no AAD.
	_, err = encryption.DecryptWithAAD(key, nonce, ciphertext, []byte("vault.v1.data\x00ws\x00dek"))
	require.Error(t, err)
}
