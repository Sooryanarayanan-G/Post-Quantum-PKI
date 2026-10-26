from transport import *
import oqs
import json
import base64
import pathlib

keyDirectory = pathlib.Path("../keys")
certDirectory = pathlib.Path("../certs")

HOST = "0.0.0.0"
PORT = 5000

class ServerA:
    def __init__(self):
        self.signingPrivateKey = (keyDirectory / "private/server-a-signing-private.bin").read_bytes()
        self.signingPublicKey = (keyDirectory / "public/server-a-signing-public.bin").read_bytes()
        self.kemPrivateKey = (keyDirectory / "private/server-a-kem-private.bin").read_bytes()
        self.kemPublicKey = (keyDirectory / "public/server-a-kem-public.bin").read_bytes()
        self.serverCertificate = json.loads((certDirectory / "server-a-cert.json").read_text())
        self.intermediateCACertificate = json.loads((certDirectory / "intermediate-cert.txt").read_text())

    def HandleClient(self, conn, address):
        print(f"> Client Connect: {address}")

    def StartServer(self):
        print(f"> Server listening on port {PORT}...")
        print("- Ctrl-C to stop -")
        while True:
            conn, address = accept_peer(PORT, HOST)
            with conn:
                try:
                    self.HandleClient(conn, address)
                except Exception as e:
                    print(e)


server = ServerA()
server.StartServer()