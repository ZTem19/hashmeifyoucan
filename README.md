# hashmeifyoucan

## Secure socket protocol

The server sends its RSA public key first. The client verifies the server's
RSA signature on the server's ephemeral DH public key, and both sides derive
the same 32-byte AES-256-GCM key with HKDF-SHA256.

After the handshake:

1. The server adds a timestamp and nonce to each command.
2. The command is RSA-PSS signed, then the signed JSON is AES-GCM encrypted.
3. The client decrypts the envelope, verifies the RSA signature, and rejects
   stale or reused nonces.
4. The client sends its response as an AES-GCM encrypted JSON envelope.
5. The server decrypts the response and applies the same freshness checks.

Binary fields are Base64-encoded inside length-prefixed JSON frames. The
`iv` is public and must be transmitted with its ciphertext; it is generated
randomly for every AES-GCM message and must not be reused with the same key.