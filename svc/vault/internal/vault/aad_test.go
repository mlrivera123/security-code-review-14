package vault

import (
	"context"
	"fmt"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/require"
	vaultv1 "github.com/unkeyed/unkey/gen/proto/vault/v1"
)

// TestAAD_ConfusedDeputyBlocked is the regression test for finding #8 in the
// security audit. The attack model is an operator (or an attacker who gained
// raw write access to vault storage) who copies a DEK row from one keyring's
// folder into another keyring's folder. Without AAD binding, any ciphertext
// previously sealed under that DEK could then be decrypted under the second
// keyring - the GCM tag still authenticates because the key/nonce/ciphertext
// tuple is intact, but the CONTAINER context is laundered.
//
// The fix binds (keyring, dek_id) into the GCM tag via AAD, so the test
// below now fails with a tag-authentication error rather than silently
// returning the plaintext.
func TestAAD_ConfusedDeputyBlocked(t *testing.T) {
	service := setupTestService(t)
	ctx := context.Background()

	const sourceKeyring = "ws_alice"
	const targetKeyring = "ws_mallory"
	const plaintext = "alice's secret payload"

	// 1. Alice encrypts a payload under her keyring. This implicitly
	//    creates a DEK in the source keyring's storage folder.
	encReq := connect.NewRequest(&vaultv1.EncryptRequest{
		Keyring: sourceKeyring,
		Data:    plaintext,
	})
	encReq.Header().Set("Authorization", fmt.Sprintf("Bearer %s", service.bearer))
	encRes, err := service.Encrypt(ctx, encReq)
	require.NoError(t, err)
	require.NotEmpty(t, encRes.Msg.GetEncrypted())

	// 2. Sanity check: Alice can decrypt her own ciphertext.
	decReq := connect.NewRequest(&vaultv1.DecryptRequest{
		Keyring:   sourceKeyring,
		Encrypted: encRes.Msg.GetEncrypted(),
	})
	decReq.Header().Set("Authorization", fmt.Sprintf("Bearer %s", service.bearer))
	decRes, err := service.Decrypt(ctx, decReq)
	require.NoError(t, err)
	require.Equal(t, plaintext, decRes.Msg.GetPlaintext())

	// 3. Mallory has raw access to the storage backend and copies the
	//    encrypted DEK row from Alice's folder into her own folder. This
	//    is the operative step of the confused-deputy attack: the
	//    keyring service will now find the DEK when asked for it under
	//    the target keyring.
	//
	//    The keyring layer prefixes its storage paths with "keyring/"
	//    (see internal/keyring/keyring.go - buildLookupKey is
	//    unexported, so the test reproduces the format inline).
	dekStorageKey := fmt.Sprintf("keyring/%s/%s", sourceKeyring, encRes.Msg.GetKeyId())
	dekBlob, found, err := service.storage.GetObject(ctx, dekStorageKey)
	require.NoError(t, err)
	require.True(t, found, "encrypted DEK row must exist in source keyring after encrypt")

	targetStorageKey := fmt.Sprintf("keyring/%s/%s", targetKeyring, encRes.Msg.GetKeyId())
	require.NoError(t, service.storage.PutObject(ctx, targetStorageKey, dekBlob))

	// Bust the in-process key cache so the next decrypt re-reads from
	// storage rather than serving Alice's cached DEK.
	service.keyCache.Clear(ctx)

	// 4. Mallory attempts to decrypt Alice's ciphertext under the target
	//    keyring. Without AAD this would succeed - the DEK is reachable,
	//    the key/nonce/ciphertext tuple is intact, and GCM has nothing
	//    else to check. With (keyring, dek_id) bound into the AAD the
	//    tag computed at encrypt time references "ws_alice" and the tag
	//    recomputed at decrypt time references "ws_mallory", so the
	//    open() call rejects the ciphertext.
	mallReq := connect.NewRequest(&vaultv1.DecryptRequest{
		Keyring:   targetKeyring,
		Encrypted: encRes.Msg.GetEncrypted(),
	})
	mallReq.Header().Set("Authorization", fmt.Sprintf("Bearer %s", service.bearer))
	_, err = service.Decrypt(ctx, mallReq)
	require.Error(t, err,
		"confused-deputy decrypt under a different keyring must fail; AAD binding broken?")
}

// TestAAD_DataAADIsBoundToKeyringAndDEK is a unit-level guard for the
// dataAAD helper. The exact format is part of the on-disk contract: any
// change to it will fail to authenticate against ciphertexts written by
// the previous version of the code, so the byte layout deserves an
// explicit test.
func TestAAD_DataAADIsBoundToKeyringAndDEK(t *testing.T) {
	t.Parallel()

	want := []byte("vault.v1.data\x00ws_alpha\x00dek_one")
	require.Equal(t, want, dataAAD("ws_alpha", "dek_one"))

	// Different keyring, same dek -> different AAD.
	require.NotEqual(t, dataAAD("ws_alpha", "dek_one"), dataAAD("ws_beta", "dek_one"))
	// Same keyring, different dek -> different AAD.
	require.NotEqual(t, dataAAD("ws_alpha", "dek_one"), dataAAD("ws_alpha", "dek_two"))
}
