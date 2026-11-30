# From the documentation webpage, under THE HAZARDOUS MATERIALS LAYER on the left
# of the webpage, we will use:
# Primitives -> Asymmetric algorithms -> RSA for key generation, digital signature, and
#   encryption/decryption.
# Primitives -> Message digests (Hashing) for providing a hash function to digital signatures.
# Primitives -> Asymmetric algorithms -> Diffie-Hellman key exchange (with forward secrecy)
#   to generate a shared secret over an insecure communication channel.
# Primitives -> Authenticated encryption -> AESGCM for symmetric encryption and decryption using
#   AES with GCM mode of operation.
# Primitives -> Serialization for creating raw bytes from objects. These raw bytes can be transmitted
#   over insecure communication channel.

import socket
import struct
import json
import base64
import time
import os
from time import sleep
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding, dh
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_der_public_key
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
 

# h. Add freshness fields BEFORE signing/encrypting the message.
# The timestamp and nonce must be authenticated along with the message.
def add_freshness(message):
    return dict(message, timestamp=time.time(), nonce=os.urandom(16).hex())


def check_replay(message, seen_nonces):
    # Call AFTER signature verification or authenticated AES decryption.
    # Keep the same set for all received messages; clocks must agree within 60s.
    # Do not clear it while old authenticated messages can still be accepted.
    if not abs(time.time() - message["timestamp"]) <= 60:
        raise ValueError("Message timestamp is outside the allowed window")
    if message["nonce"] in seen_nonces:
        raise ValueError("Replay detected")
    seen_nonces.add(message["nonce"])


# i. Convert byte values (keys, signatures, IVs, ciphertext) to Base64 strings.
# Accepts a flat dictionary; text and numeric values stay unchanged.
def send_json(sock, message):
    json_dict = {
        key: base64.b64encode(value).decode('utf-8')
        if isinstance(value, bytes) else value
        for key, value in message.items()
    }
    message_bytes = json.dumps(json_dict).encode('utf-8')
    sock.sendall(struct.pack('!I', len(message_bytes)) + message_bytes)


# j. TCP may split a message across multiple recv() calls.
def receive_exact(sock, length):
    data = b''
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise ConnectionError("Peer disconnected")
        data += chunk
    return data


def receive_json(sock, byte_fields=()):
    # Supply the binary field names, e.g. byte_fields=("server_public_key",).
    # Parsing does not authenticate a message; verify/decrypt before using it.
    length = struct.unpack('!I', receive_exact(sock, 4))[0]
    message = json.loads(receive_exact(sock, length).decode('utf-8'))
    if not isinstance(message, dict):
        raise ValueError("Expected a JSON dictionary")
    for key in byte_fields:
        message[key] = base64.b64decode(message[key], validate=True)
    return message


# ===================================================================
# Setup Phase: Using pre-defined Diffie-Hellman parameters for both
#              the server and the client
#              RFC 3526 , 2048-bit MODP Group
# ===================================================================
known_g = 2     # Standard generator
known_p = int(  # known prime
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16
    )

# ============================================================================
# This function derives a shared secret key between the server and the client
#     using Diffie-Hellmen.
#
# Inputs:
#     private_key: The DH private key of the client
#     peer_raw_dh_public_key: The DH public key of the server in raw bytes
#
# Returns:
#     Derived shared secret key
# ============================================================================
def generate_diffie_hellman_secret_key(private_key, peer_raw_dh_public_key):
    
    # Load the DER bytes into a public key object
    peer_public_key = load_der_public_key(peer_raw_dh_public_key)

    shared_key = private_key.exchange(peer_public_key)

    # From the generated shared key, we want to use a hash function to generate
    # a 32-byte secret key
    derived_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=None
    ).derive(shared_key)

    return derived_key


#### RSA SECTION ####
rsa_pub_key: rsa.RSAPublicKey

# global variable to indicate whether RSA mode is enabled or not
# if on will ignore commands with false signature, turned on automatically when the client receives the server's public key
rsa_mode: bool = False


#### HELPER FUNCTIONS ####

def send_json(connection: socket.socket, message: dict) -> None:
    json_dict = {
        key: base64.b64encode(value).decode("utf-8")
        if isinstance(value, bytes) else value
        for key, value in message.items()
    }
    data = json.dumps(json_dict).encode("utf-8")
    connection.sendall(struct.pack("!I", len(data)) + data)


def receive_exact(connection: socket.socket, length: int) -> bytes:
    data = b""
    while len(data) < length:
        chunk = connection.recv(length - len(data))
        if not chunk:
            raise ConnectionError("Server disconnected")
        data += chunk
    return data


def rcv_json(connection: socket.socket, byte_fields=()) -> dict:
    length = struct.unpack("!I", receive_exact(connection, 4))[0]
    data = json.loads(receive_exact(connection, length).decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Expected a JSON object")
    for field in byte_fields:
        data[field] = base64.b64decode(data[field], validate=True)
    return data

def rcv_json_signed(connection: socket.socket) -> dict | None:
    """Receive a signed JSON object from the connection and return it as a dictionary.
        This function will block until data arrives. It first reads the length of the JSON string, then reads the actual JSON string.
        It verifies the signature and returns the dictionary if the signature is valid, otherwise it returns None."""
    
    data = rcv_json(connection)
    
    payload = data.get("payload")
    b64_signature = data.get("signature")
    if not isinstance(payload, str) or not isinstance(b64_signature, str):
        raise ValueError("Signed message is missing payload or signature")
    payload_bytes = payload.encode("utf-8")
    signature = base64.b64decode(b64_signature, validate=True)

    if(verify_signature(payload_bytes, signature)):
        print("Valid signature detected. Processing the message.")
        payload = json.loads(payload_bytes.decode('utf-8'))
        return payload
    else:
        print("Invalid signature detected. Ignoring the message.")
        return None 


def verify_signature(payload, signature) -> bool:
    try:
        rsa_pub_key.verify(
            signature,
            payload,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True
        
    except InvalidSignature:
        return False


def aes_encrypt(
    key: bytes,
    plaintext: bytes,
    associated_data: bytes | None = None
) -> tuple[bytes, bytes]:
    if len(key) != 32:
        raise ValueError("AES-256 key must be 32 bytes")
    iv = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(iv, plaintext, associated_data)
    return iv, ciphertext


def aes_decrypt(
    key: bytes,
    iv: bytes,
    ciphertext: bytes,
    associated_data: bytes | None = None
) -> bytes:
    if len(key) != 32:
        raise ValueError("AES-256 key must be 32 bytes")
    return AESGCM(key).decrypt(iv, ciphertext, associated_data)


def send_encrypted_response(
    connection: socket.socket,
    aes_key: bytes,
    response: dict
) -> None:
    plaintext = json.dumps(
        add_freshness(response),
        sort_keys=True
    ).encode("utf-8")
    iv, ciphertext = aes_encrypt(aes_key, plaintext)
    send_json(connection, {"iv": iv, "ciphertext": ciphertext})
# =======================================================
# This is the main entry point of the client's operations
#
# Use the following function to send a message to the server:
#     client_socket.sendall()
#
# Use the following function to receive a message from the server:
#     client_socket.recv()
#
# =======================================================
def run_client():
    # Connect to server
    client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    client_socket.connect(('127.0.0.1', 8080))
    print("Connected to server.")

    # Your Code is here
    
    # RSA CODE HERE
    json_data = rcv_json(client_socket)
    global rsa_pub_key
    rsa_key_data = json_data.get("rsa_public_key")
    if not isinstance(rsa_key_data, str):
        raise ValueError("Server RSA public key is missing")
    rsa_pub_key = serialization.load_pem_public_key(
        rsa_key_data.encode("utf-8")
    )
    print("Received server RSA public key.")
    
    # ==========================================
    # DIFFIE-HELLMAN KEY EXCHANGE (CLIENT SIDE)
    # ==========================================

    # Initialize DH parameters using pre-defined known_p and known_g
    parameters = dh.DHParameterNumbers(known_p, known_g).parameters()

    # Generate client ephemeral private and public key pair
    client_dh_priv = parameters.generate_private_key()
    client_dh_pub = client_dh_priv.public_key()

    # Receive server's DH public key
    server_dh_response = rcv_json_signed(client_socket)
    if server_dh_response is None:
        raise ValueError("Server DH public key signature is invalid")
    server_dh_pub_b64 = server_dh_response.get("dh_public_key")
    if not isinstance(server_dh_pub_b64, str):
        raise ValueError("Server DH public key is missing")
    server_dh_pub_der = base64.b64decode(server_dh_pub_b64)

    # Serialize client DH public key to DER (SubjectPublicKeyInfo) and base64 encode
    client_dh_pub_der_bytes = client_dh_pub.public_bytes(
        encoding=Encoding.DER,
        format=PublicFormat.SubjectPublicKeyInfo
    )
    client_dh_pub_b64 = base64.b64encode(client_dh_pub_der_bytes).decode('utf-8')

    # Send client's DH public key back to the server
    client_dh_msg = {"dh_public_key": client_dh_pub_b64}
    send_json(client_socket, client_dh_msg)

    # Compute shared secret and derive the 32-byte AES key using HKDF
    client_aes_key = generate_diffie_hellman_secret_key(client_dh_priv, server_dh_pub_der)
    print("Client successfully established DH shared secret and derived AES key.")

 
    seen_nonces: set[str] = set()
    while True:
        try:
            envelope = rcv_json(
                client_socket,
                byte_fields=("iv", "ciphertext")
            )
        except ConnectionError:
            print("Connection closed by server.")
            break
        signed_bytes = aes_decrypt(
            client_aes_key,
            envelope["iv"],
            envelope["ciphertext"]
        )
        signed_message = json.loads(signed_bytes.decode("utf-8"))
        if not isinstance(signed_message, dict):
            raise ValueError("Expected signed command object")
        payload_text = signed_message.get("payload")
        signature_text = signed_message.get("signature")
        if not isinstance(payload_text, str) or not isinstance(signature_text, str):
            raise ValueError("Signed command is missing payload or signature")
        if not verify_signature(
            payload_text.encode("utf-8"),
            base64.b64decode(signature_text, validate=True)
        ):
            print("Rejected command with invalid signature.")
            continue

        command = json.loads(payload_text)
        if not isinstance(command, dict):
            raise ValueError("Expected command JSON object")
        check_replay(command, seen_nonces)

        command_name = command.get("command")
        if command_name == "SEND DATA":
            # A fixed simulated meter reading is valid for this assignment.
            response = {"status": "OK", "reading": 123.45}
        elif command_name == "START_SERVICE":
            response = {"status": "OK", "message": "Service started"}
        elif command_name == "SHUTDOWN":
            response = {"status": "OK", "message": "Shutting down"}
            send_encrypted_response(client_socket, client_aes_key, response)
            break
        else:
            response = {"status": "ERROR", "message": "Unknown command"}
        send_encrypted_response(client_socket, client_aes_key, response)

    client_socket.close()

if __name__ == "__main__":
    run_client()
