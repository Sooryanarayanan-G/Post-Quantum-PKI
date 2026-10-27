from transport import *
import oqs
import json
import base64
import pathlib
import shutil
import subprocess
import struct

from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

OPENSSL = shutil.which("openssl") or "openssl"

HOST = "0.0.0.0"
PORT = 5000

PROTOCOL_ID = b"CS6530-A4|B-to-A|v1"
HKDF_INFO = b"CS6530-A4|B-to-A|ML-KEM-768|AES-256-GCM|v1"
AAD = b"CS6530-A4|client-B|server-A|v1"

keyDirectory = pathlib.Path("../keys")
certDirectory = pathlib.Path("../certs")

# Certs as consts
ROOT_CERT = certDirectory / "root-ca-cert.pem"
INTERMEDIATE_CERT = certDirectory / "intermediate-cert.pem"
SERVER_CERT = certDirectory / "server-a-cert.pem"

# Necessary keys as consts
SIGNING_PRIVATE_KEY = keyDirectory / "private/server-a-signing-private.pem"
SIGNING_PUBLIC_KEY = keyDirectory / "public/server-a-signing-public.pem"
KEM_PRIVATE_KEY = keyDirectory / "private/server-a-kem-private.pem"
KEM_PUBLIC_KEY = keyDirectory / "public/server-a-kem-public.der"

# Helper functions for redundant things
def b64(data):
    return base64.b64encode(data).decode("ascii")

def unb64(data):
    return base64.b64decode(data, validate=True)

def CreateTranscript(fields):
    result = bytearray()
    for field in fields:
        result += struct.pack("!I", len(field))
        result += field
    return bytes(result)

def RunOpenSSL(*args):
    return subprocess.run([OPENSSL, *map(str, args)], check=True, capture_output=True)

class ServerA:
    def __init__(self):
        # Simplified check
        requiredFileNames = [ROOT_CERT, INTERMEDIATE_CERT, SERVER_CERT, SIGNING_PRIVATE_KEY, KEM_PRIVATE_KEY, KEM_PUBLIC_KEY]
        missingFiles = [str(p) for p in requiredFileNames if not p.is_file()]
        if missingFiles:
            raise FileNotFoundError("Missing certs or keys:\n" + "\n".join(missingFiles))

    # Sign the exact DER-encoded KEM public-key bytes.
    def SignKEMPublicKey(self):
        kemPublicKeyDer = KEM_PUBLIC_KEY.read_bytes()
        inputFile = certDirectory / "kem-public-to-sign.der"
        signatureFile = certDirectory / "kem-public-signature.bin"

        inputFile.write_bytes(kemPublicKeyDer)
        RunOpenSSL("pkeyutl", "-sign", "-inkey", SIGNING_PRIVATE_KEY, "-rawin", "-in", inputFile, "-out", signatureFile)
        return signatureFile.read_bytes()

    def SendMessageOne(self, conn, address):
        print(f"> Client Connect: {address}")
        message = {
            "server_cert_chain": [
                b64(SERVER_CERT.read_bytes()),
                b64(INTERMEDIATE_CERT.read_bytes()),
            ],
            "kem_public_key_der": b64(KEM_PUBLIC_KEY.read_bytes()),
            "kem_signature": b64(self.SignKEMPublicKey()),
        }
        
        send_message(conn, json.dumps(message).encode("utf-8"))

    def ValidateClientChain(self, chain):
        if not isinstance(chain, list) or len(chain) != 2:
            raise ValueError("Expected client leaf and intermediate certificates")

        leaf = certDirectory / "client-leaf.pem"
        intermediate = certDirectory / "client-intermediate.pem"
        publicKey = certDirectory / "client-public.pem"

        leaf.write_bytes(unb64(chain[0]))
        intermediate.write_bytes(unb64(chain[1]))

        RunOpenSSL("verify", "-CAfile", ROOT_CERT, "-untrusted", intermediate, leaf)
        RunOpenSSL("x509", "-in", leaf, "-pubkey", "-noout", "-out", publicKey)

        return publicKey.read_bytes()

    def VerifyClientSignature(self, publicKeyPem, transcript, signature):
        pub = certDirectory / "client-public.pem"
        data = certDirectory / "transcript.bin"
        sig = certDirectory / "signature.bin"

        pub.write_bytes(publicKeyPem)
        data.write_bytes(transcript)
        sig.write_bytes(signature)

        RunOpenSSL("pkeyutl", "-verify", "-pubin", "-inkey", pub, "-rawin", "-in", data, "-sigfile", sig)

    def GetSharedSecret(self, ciphertext):
        ct = certDirectory / "kem-ciphertext.bin"
        secret = certDirectory / "shared-secret.bin"
        ct.write_bytes(ciphertext)

        RunOpenSSL("pkeyutl", "-decap", "-inkey", KEM_PRIVATE_KEY, "-in", ct, "-secret", secret)
        return secret.read_bytes()  
    
    def ReceiveMessageTwo(self, conn):
        rawMsg = receive_message(conn)
        if not rawMsg:
            raise ConnectionError("Client disconnected...")

        record = json.loads(rawMsg.decode("utf-8"))

        kemCiphertext = unb64(record["kem_ciphertext"])
        salt = unb64(record["salt"])
        nonce = unb64(record["nonce"])
        encryptedMessage = unb64(record["encrypted_message"])
        clientChain = record["client_cert_chain"]
        signature = unb64(record["transcript_signature"])

        # Checks
        if len(salt) != 32:
            raise ValueError("Salt must be 32 bytes")
        if len(nonce) != 12:
            raise ValueError("Nonce must be 12 bytes")
        if len(encryptedMessage) < 16:
            raise ValueError("Encrypted message is missing its GCM tag")

        # Validate B's certificate path before trusting its signing key.
        clientPublicKey = self.ValidateClientChain(clientChain)

        transcript = CreateTranscript([PROTOCOL_ID, kemCiphertext, salt, nonce, encryptedMessage])

        # Verify B's signature.
        self.VerifyClientSignature(clientPublicKey, transcript, signature)

        # Recover the shared secret and derive the AES-256 key.
        shared_secret = self.GetSharedSecret(kemCiphertext)
        session_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=HKDF_INFO).derive(shared_secret)

        plaintext = AESGCM(session_key).decrypt(nonce, encryptedMessage, AAD)

        print("> Client record authenticated and decrypted.")
        print("Message:", plaintext.decode("utf-8"))

    def StartServer(self):
        print(f"> Server listening on port {PORT}...")
        print("- Ctrl-C to stop -")
        while True:
            conn, address = accept_peer(PORT, HOST)
            with conn:
                try:
                    self.SendMessageOne(conn, address)
                    self.ReceiveMessageTwo(conn)
                except Exception as e:
                    print(e)


server = ServerA()
server.StartServer()