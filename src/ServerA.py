from transport import *
import oqs
import json
import base64
import pathlib


HOST = "0.0.0.0"
PORT = 5000

PROTOCOL_ID = b"CS6530-A4|B-to-A|v1"
HKDF_INFO = b"CS6530-A4|B-to-A|ML-KEM-768|AES-256-GCM|v1"
AAD = b"CS6530-A4|client-B|server-A|v1"

keyDirectory = pathlib.Path("../keys")
certDirectory = pathlib.Path("../certs")

class ServerA:
    def __init__(self):
        try:
            self.signingPrivateKey = (keyDirectory / "private/server-a-signing-private.bin").read_bytes()
            self.signingPublicKey = (keyDirectory / "public/server-a-signing-public.bin").read_bytes()
            self.kemPrivateKey = (keyDirectory / "private/server-a-kem-private.bin").read_bytes()
            self.kemPublicKey = (keyDirectory / "public/server-a-kem-public.bin").read_bytes()
            self.serverCertificate = json.loads((certDirectory / "server-a-cert.json").read_text())
            self.intermediateCACertificate = json.loads((certDirectory / "intermediate-cert.txt").read_text())
        except Exception as e:
            print("Server could not start, missing keys or certs:", e)

    def SendMessageOne(self, conn, address):
        print(f"> Client Connect: {address}")
        kemPublicKeyDer = pathlib.Path(keyDirectory / "public/server-a-kem-public.der").read_bytes()
        signingPrivateKey = pathlib.Path(keyDirectory / "private/server-a-signing-private.pem").read_bytes()
        
        with oqs.Signature("ML-DSA-44", secret_key=signingPrivateKey) as signer:
            kemSignature = signer.sign(kemPublicKeyDer)
        
        message = {
            "server_cert_chain": [
                base64.b64encode(pathlib.Path(certDirectory / "server-a-cert.pem").read_bytes()).decode("ascii"), 
                base64.b64encode(pathlib.Path(certDirectory / "intermediate-cert.pem").read_bytes()).decode("ascii")
            ],
            "kem_public_key_der": base64.b64encode(kemPublicKeyDer).decode("ascii"),
            "kem_signature": base64.b64encode(kemSignature).decode("ascii"),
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