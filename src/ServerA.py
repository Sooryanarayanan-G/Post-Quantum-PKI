from transport import *
import oqs
import json
import base64
import Path

keyDirectory = Path("../keys")
certDirectory = Path("../certs")

HOST = "0.0.0.0"
PORT = 5000

class ServerA:
    def __init__(self):
        self.signingPrivateKey = (keyDirectory / "private/server-a-signing-private.bin").read_bytes()
        self.kemPrivateKey = (keyDirectory / "private/server-a-kem-private.bin").read_bytes()
        self.serverCertificate = json.loads((certDirectory / "server-a-cert.json").read_text())
        self.intermediateCACertificate = json.loads((certDirectory / "intermediate-cert.txt").read_text())