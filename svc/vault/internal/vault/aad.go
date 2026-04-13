package vault

// dataAAD returns the additional-authenticated-data byte string for a piece
// of user-supplied ciphertext stored in the vault. Binding (keyring, dek_id)
// into the GCM tag prevents a "confused deputy" attack where an operator
// with row-level write access to the encrypted_keys table moves a
// ciphertext from one container to another and decryption silently
// succeeds.
//
// The format is intentionally simple, length-delimited, and self-describing
// so that it can be reproduced byte-for-byte at decrypt time:
//
//	"vault.v1.data" 0x00 keyring 0x00 dek_id
//
// The "vault.v1.data" prefix is a domain separator: a future revision
// (e.g. "vault.v2.data") would not authenticate against ciphertexts
// produced by this version and vice versa, which is the behaviour we want
// for a hard cutover.
//
// The NUL separators are unambiguous: keyring values are workspace
// identifiers and dek_id values are uid-prefixed strings, neither of which
// contain a NUL byte.
func dataAAD(keyring string, dekID string) []byte {
	const domain = "vault.v1.data"

	out := make([]byte, 0, len(domain)+1+len(keyring)+1+len(dekID))
	out = append(out, domain...)
	out = append(out, 0x00)
	out = append(out, keyring...)
	out = append(out, 0x00)
	out = append(out, dekID...)
	return out
}
