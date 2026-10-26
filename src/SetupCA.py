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
            print("> Key pair already exists for Root CA\n")
            return
        
        with oqs.Signature("ML-DSA-44") as caRoot:
            publicKey = caRoot.generate_keypair()
            privateKey = caRoot.export_secret_key()

        self.publicKeyPath.write_bytes(publicKey)
        self.privateKeyPath.write_bytes(privateKey)

        print("> Root CA keys generated\n")

    def SignPayload(self, payload):
        privateKey = self.privateKeyPath.read_bytes()
        with oqs.Signature("ML-DSA-44", secret_key = privateKey) as caRoot:
            sign = caRoot.sign(payload)
        return sign

    def IssueCertificate(self, intermediateCA):
        payload = {
            "subject": "Intermediate CA",
            "issuer": "Root CA",
            "algorithm": "ML-DSA-44",
            "public-key": base64.b64encode(intermediateCA.publicKeyPath.read_bytes()).decode()
        }
        jsonPayload = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()

        certificate = {
            "payload": jsonPayload.decode(),
            "sign": base64.b64encode(self.SignPayload(jsonPayload)).decode()
        }

        intermediateCA.certPath.write_text(json.dumps(certificate, indent=2))
        print("> Intermediate CA certificate issued by Root CA\n")

# Acts as an intermediate CA.
class IntermediateCA:
    publicKeyPath = keyDirectory / "public/intermediate-ca-public.bin"
    privateKeyPath = keyDirectory / "private/intermediate-ca-private.bin"
    certPath = certDirectory / "intermediate-cert.txt"
    def __init__(self, rootCA):
        print("> Generating keys for Intermediate CA")
        if (self.publicKeyPath.exists() and self.privateKeyPath.exists()):
            print("> Key pair already exists for Intermediate CA\n")
            return
        with oqs.Signature("ML-DSA-44") as caInter:
            publicKey = caInter.generate_keypair()
            privateKey = caInter.export_secret_key()

        self.publicKeyPath.write_bytes(publicKey)
        self.privateKeyPath.write_bytes(privateKey)
        
        print("> Intermediate CA keys generated")

    def SignPayload(self, payload):
        privateKey = self.privateKeyPath.read_bytes()

        with oqs.Signature("ML-DSA-44", secret_key=privateKey) as signer:
            return signer.sign(payload)

    def IssueCertificate(self, serverA):
        payload = {
            "subject": "Server A",
            "issuer": "Intermediate CA",
            "signing-algorithm": "ML-DSA-44",
            "signing-public-key": base64.b64encode(serverA.signingPublicKeyPath.read_bytes()).decode(),
            "kem-algorithm": "ML-KEM-768",
            "kem-public-key": base64.b64encode(serverA.kemPublicKeyPath.read_bytes()).decode()
        }

        jsonPayload = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()

        signature = self.SignPayload(jsonPayload)
        certificate = {"payload": jsonPayload.decode(), "sign": base64.b64encode(signature).decode()}
        serverA.certPath.write_text(json.dumps(certificate, indent=2))

        print("> Server A certificate issued by Intermediate CA")

class ServerA:
    signingPublicKeyPath = keyDirectory / "public/server-a-signing-public.bin"
    signingPrivateKeyPath = keyDirectory / "private/server-a-signing-private.bin"
    kemPublicKeyPath = keyDirectory / "public/server-a-kem-public.bin"
    kemPrivateKeyPath = keyDirectory / "private/server-a-kem-private.bin"

    certPath = certDirectory / "server-a-cert.json"

    def __init__(self, intermediateCA):
        spk = self.signingPublicKeyPath.exists()
        ssk = self.signingPrivateKeyPath.exists()
        kpk = self.kemPublicKeyPath.exists()
        ksk = self.kemPrivateKeyPath.exists()
        print("> Generating keys for Server A")
        if (spk and ssk and kpk and ksk):
            print("> Keys pairs already exist for Server A\n")
            return

        print("> Generating ML-DSA-44 keys for Server A")
        with oqs.Signature("ML-DSA-44") as signing:
            signingPublicKey = signing.generate_keypair()
            signingPrivateKey = signing.export_secret_key()

        print("> Generating ML-KEM-768 keys for Server A")
        with oqs.KeyEncapsulation("ML-KEM-768") as kem:
            kemPublicKey = kem.generate_keypair()
            kemPrivateKey = kem.export_secret_key()

        self.signingPublicKeyPath.write_bytes(signingPublicKey)
        self.signingPrivateKeyPath.write_bytes(signingPrivateKey)
        self.kemPublicKeyPath.write_bytes(kemPublicKey)
        self.kemPrivateKeyPath.write_bytes(kemPrivateKey)
        intermediateCA.IssueCertificate(self)
        print("> Server A key pairs generated\n")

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
rootCA.IssueCertificate(intermediateCA)

validity = VerifyCertificate(intermediateCA.certPath, rootCA.publicKeyPath)
print("> Validity of Intermediate Cert:", validity,"\n")

serverA = ServerA(intermediateCA)
intermediateCA.IssueCertificate(serverA)

validity = VerifyCertificate(serverA.certPath, intermediateCA.publicKeyPath)
print("> Validity of Server A Cert:", validity,"\n")