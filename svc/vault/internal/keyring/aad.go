package keyring

// kekAAD returns the additional-authenticated-data byte string for an
// encrypted DEK (a "data encryption key" sealed under a "key encryption
// key"). Binding (kek_id, dek_id) into the GCM tag prevents a
// confused-deputy attack where an operator with raw access to the
// encrypted DEK storage moves a row between identities, allowing a DEK
// to be decrypted under the wrong KEK or surfaced as a different DEK.
//
// The format mirrors the user-data AAD on the rpc_encrypt side:
//
//	"vault.v1.kek" 0x00 kek_id 0x00 dek_id
//
// The "vault.v1.kek" domain separator is distinct from the data-AAD
// domain so the two cannot be confused even if the same key, nonce and
// ciphertext were used in both contexts.
//
// kek_id and dek_id are uid-prefixed strings and never contain a NUL byte.
func kekAAD(kekID string, dekID string) []byte {
	const domain = "vault.v1.kek"

	out := make([]byte, 0, len(domain)+1+len(kekID)+1+len(dekID))
	out = append(out, domain...)
	out = append(out, 0x00)
	out = append(out, kekID...)
	out = append(out, 0x00)
	out = append(out, dekID...)
	return out
}
