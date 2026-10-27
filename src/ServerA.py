from transport import *
import oqs
import json
import base64
import pathlib
import shutil
import subprocess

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
        result = subprocess.run([OPENSSL, "pkeyutl", "-sign", "-inkey", str(SIGNING_PRIVATE_KEY), "-rawin"], input=kemPublicKeyDer, capture_output=True, check=True)
        return result.stdout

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

    def StartServer(self):
        print(f"> Server listening on port {PORT}...")
        print("- Ctrl-C to stop -")
        while True:
            conn, address = accept_peer(PORT, HOST)
            with conn:
                try:
                    self.SendMessageOne(conn, address)
                except Exception as e:
                    print(e)


server = ServerA()
server.StartServer()