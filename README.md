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

### Josh Pfaff
### Replay attack prevention

Before sending, each command or response gets a current Unix timestamp and a
random 16-byte nonce. The receiver checks the timestamp is within 60 seconds
and rejects a nonce it has already seen during that connection. Commands are
checked after signature verification; responses are checked after AES-GCM
decryption.

### Preparing JSON for transmission

Messages are dictionaries serialized as UTF-8 JSON. Byte fields such as the
AES-GCM IV and ciphertext are Base64-encoded, while text and numeric fields
remain JSON values. Each JSON message is preceded by its byte length as a
4-byte unsigned, network-order integer so the receiver can identify the frame.

### Processing received JSON

The receiver reads the 4-byte length, then reads exactly that many bytes
(TCP may split a frame across reads), decodes the JSON, and checks it is an
object. Expected binary fields are Base64-decoded. The receiver then verifies
the signature and/or decrypts the envelope before trusting message contents,
and applies the timestamp and nonce checks.

The AES-GCM `iv` is public and is transmitted with its ciphertext. A fresh,
random 12-byte IV is generated for every message and must not be reused with
the same key.