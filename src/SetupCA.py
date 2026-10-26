import oqs
import pathlib
import json
import base64

keyDirectory = pathlib.Path("../keys/")
certDirectory = pathlib.Path("../certs/")


# Acts as the root ca.
class RootCA:
    publicKeyPath = keyDirectory / "public/root-ca-public.bin"
    privateKeyPath = keyDirectory / "private/root-ca-private.bin"
    def __init__(self):
        print("> Generating keys for Root CA")
        if (self.publicKeyPath.exists() and self.privateKeyPath.exists()):
            print("> Key pair already exists for Root CA")
            return
        
        with oqs.Signature("ML-DSA-44") as caRoot:
            publicKey = caRoot.generate_keypair()
            privateKey = caRoot.export_secret_key()

        self.publicKeyPath.write_bytes(publicKey)
        self.privateKeyPath.write_bytes(privateKey)

        print("> Root CA keys generated")

    def SignPayload(self, payload):
        privateKey = self.privateKeyPath.read_bytes()
        with oqs.Signature("ML-DSA-44", secret_key = privateKey) as caRoot:
            sign = caRoot.sign(payload)
        return sign

# Acts as an intermediate CA.
class IntermediateCA:
    publicKeyPath = keyDirectory / "public/intermediate-ca-public.bin"
    privateKeyPath = keyDirectory / "private/intermediate-ca-private.bin"
    certPath = certDirectory / "intermediate-cert.txt"
    def __init__(self, rootCA):
        if (self.publicKeyPath.exists() and self.privateKeyPath.exists()):
            print("> Key pair already exists for intermediate CA")
            return
        with oqs.Signature("ML-DSA-44") as caInter:
            publicKey = caInter.generate_keypair()
            privateKey = caInter.export_secret_key()

        self.publicKeyPath.write_bytes(publicKey)
        self.privateKeyPath.write_bytes(privateKey)
        
        payload = {
            "subject": "Intermediate CA",
            "issuer": "Root CA",
            "algorithm": "ML-DSA-44",
            "public-key": base64.b64encode(publicKey).decode()
        }
        jsonPayload = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()

        certificate = {
            "payload": jsonPayload.decode(),
            "sign": base64.b64encode(rootCA.SignPayload(jsonPayload)).decode()
        }

        self.certPath.write_text(json.dumps(certificate, indent=2))

        print("> Intermediate CA keys generated")
        print("> Intermediate CA signed by Root CA")



def VerifyCertificate(certPath, issuerPublicKeyPath):
    certificate = json.loads(certPath.read_text())
    payloadJson = json.loads(certificate["payload"])
    payload = json.dumps(payloadJson, sort_keys=True, separators=(",", ":")).encode()

    signature = base64.b64decode(certificate["sign"])
    issuerPublicKey = issuerPublicKeyPath.read_bytes()

    with oqs.Signature("ML-DSA-44") as verifier:
        return verifier.verify(payload, signature, issuerPublicKey)


# Call all functions for setup
rootCA = RootCA()
intermediateCA = IntermediateCA(rootCA)

validity = VerifyCertificate(intermediateCA.certPath, rootCA.publicKeyPath)
print("> Validity of Intermediate Cert:", validity)