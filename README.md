# hashmeifyoucan


### ZT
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


## Communication Flowchart
```
[Utility Company Server]                                         [Residential Meter Client]
          |                                                                   |
          | --- 1. Send Server RSA Public Key (No security) ----------------> |
          |                                                                   |
          | --- 2. Send Server DH Ephemeral Public Key (RSA SIGNED)  -------> |
          |                                                                   |
          | <--- 3. Send Client DH Ephemeral Public Key (No security) ------- |
          |                                                                   |
[Derive AES Key]                                                    [Derive AES Key]
Use HKDF(SHA-256) on the DH                                         Use HKDF(SHA-256) on the DH 
shared secret to create the                                         shared secret to create the
32-byte AES key.                                                    32-byte AES key.
          |                                                                   |
[Prepare Server Command]
1. Create JSON dictionary: 
   { "command": "SEND DATA", 
     "timestamp": <value> }
2. Encrypt JSON with AES-GCM
   (using 12-byte random IV).
3. Sign the ciphertext/message 
   using RSA-PSS (SHA-256).
4. Encode to Base64.
          |                                                                   |
          | --- 4. Transmit Base64 Encrypted & Signed Command --------------> |
          |                                                                   |
                                                                    [Verify & Process]
                                                                    1. Decode Base64.
                                                                    2. Decrypt payload using AES-GCM.
                                                                    3. Verify RSA-PSS signature
                                                                       using Server's RSA Public Key.
                                                                    4. Check Timestamp/Nonce to 
                                                                       prevent replay attacks.
                                                                    5. Execute SEND DATA command.
                                                                              |
                                                                    [Prepare Client Response]
                                                                    1. Create JSON dictionary:
                                                                       { "reading": <random_value>,
                                                                         "timestamp": <value> }
                                                                    2. Encrypt JSON with AES-GCM.
                                                                    3. Encode to Base64.
          |                                                                   |
          | <--- 5. Transmit Base64 Encrypted Response ---------------------- |
          |                                                                   |
[Process Response]
1. Decode Base64.
2. Decrypt payload using AES-GCM.
3. Check Timestamp/Nonce to 
   prevent replay attacks.
4. Read meter data.
```

## Messages
Messages should be send as json data with the length prefixed to the entire payload as follows:
<br>
unencrypted:
<br>
```
length as unsigned 32 bit integer
{
    data: bytes
}
```
encrypted:
```
length as unsigned 32 bit integer
{
    data:
        command:
        timestamp:
    signature: rsa_signature
}
```
## RSA
Sign then encrypt

### AES-256-GCM in the client

In `ElectricMeter/client.py`, the client derives a 32-byte AES key from the
Diffie-Hellman shared secret using HKDF with SHA-256. `aes_encrypt` checks that
the key is 32 bytes, creates a fresh random 12-byte IV, and encrypts the
plaintext with AES-GCM. It returns the IV and ciphertext; the ciphertext
includes the GCM authentication tag. `aes_decrypt` uses those values to recover
the plaintext and authenticate it. If the key, IV, ciphertext, or tag is
invalid, decryption fails rather than returning unauthenticated plaintext.

The IV is sent alongside the ciphertext in the JSON envelope. `send_json`
Base64-encodes these byte fields, then prefixes the serialized JSON with its
4-byte network-order length for transmission. When receiving a server command,
the client decodes the envelope and decrypts it before checking the RSA
signature inside the plaintext. For responses, `send_encrypted_response`
serializes the response with freshness fields, encrypts it, and sends the same
IV-and-ciphertext envelope. The AES helpers support optional associated data,
but the current client call sites do not provide any.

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

## Diffie-Hellman key exchange 

 

The client and server use ephemeral Diffie-Hellman (`dh` from `cryptography.hazmat.primitives.asymmetric`) combined with `HKDF` to establish a shared secret over an untrusted TCP socket. Ephemeral key pairs provide: 

 

- **Forward secrecy:** fresh private/public key pairs are generated per session and discarded afterward, so compromising the server's long-term RSA key does not compromise past session keys. 

- **Man-in-the-Middle (MitM) protection:** the server signs its Diffie-Hellman public key with its RSA-PSS private key (`send_json_signed`), and the client verifies the signature (`rcv_json_signed`) before completing the exchange. 

 

Both peers initialize identical RFC 3526 2048-bit MODP Group parameters (`known_g = 2` and the 2048-bit prime `known_p`) and derive a 32-byte symmetric key using `generate_diffie_hellman_secret_key` in [`ElectricUtilityCompany/server.py`](ElectricUtilityCompany/server.py) and [`ElectricUtilityCompany/client.py`](ElectricUtilityCompany/client.py): 

 

```python 

from cryptography.hazmat.primitives.asymmetric import dh 

from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat 

from ElectricUtilityCompany.server import ( 

    generate_diffie_hellman_secret_key, 

    known_g, 

    known_p, 

) 

 

parameters = dh.DHParameterNumbers(known_p, known_g).parameters() 

private_key = parameters.generate_private_key() 

public_key_der = private_key.public_key().public_bytes( 

    encoding=Encoding.DER, 

    format=PublicFormat.SubjectPublicKeyInfo, 

) 

 

# After exchanging DER-encoded public keys over the socket: 

shared_aes_key = generate_diffie_hellman_secret_key(private_key, peer_public_key_der) 

assert len(shared_aes_key) == 32 