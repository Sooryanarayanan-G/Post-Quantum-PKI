import oqs
import pathlib
import json
import base64
import shutil
import subprocess

# OPENSSL = "/usr/local/openssl/bin/openssl"

OPENSSL = shutil.which("openssl") or "openssl"
DAYS = 1000     # Days set to 1000 so that the demo will still work after the semester

CA_EXTENSIONS = "[v3]\nbasicConstraints = critical,CA:TRUE\nkeyUsage = critical,keyCertSign,cRLSign\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid:always,issuer\n"

keyDirectory = pathlib.Path("../keys/")
certDirectory = pathlib.Path("../certs/")

# Function to create a new process to run openssl commands
def RunOpenSSL(*args):
    subprocess.run([OPENSSL, *map(str, args)], check=True)

# Common functions
def GenerateKeys(privateKeyPath, publicKeyPath, algorithm):
    if privateKeyPath.exists() and publicKeyPath.exists():
        print("> Key pair already exists for Root CA\n")
        return
    RunOpenSSL("genpkey", "-algorithm", algorithm, "-out", privateKeyPath)
    RunOpenSSL("pkey", "-in", privateKeyPath, "-pubout", "-out", publicKeyPath)
    print("> Keys generated\n")


def GenerateCSR(privateKeyPath, csrPath, commonName, configPath):
    RunOpenSSL("req", "-new", "-key", privateKeyPath, "-out", csrPath, "-subj", f"/CN={commonName}", "-config", configPath)

def IssueX509Certificate(csrPath, issuerCertPath, issuerPrivateKeyPath, certPath, extensions):
    extPath = certDirectory / "extensions.cnf"
    extPath.write_text(extensions)

    RunOpenSSL("x509", "-req", "-in", csrPath, "-CA", issuerCertPath, "-CAkey", issuerPrivateKeyPath, "-CAcreateserial",
        "-out", certPath, "-days", DAYS, "-extfile", extPath, "-extensions", "v3")

# Acts as the root ca.
class RootCA:
    publicKeyPath = keyDirectory / "public/root-ca-public.pem"
    privateKeyPath = keyDirectory / "private/root-ca-private.pem"
    certPath = certDirectory / "root-ca-cert.pem"
    def __init__(self):
        print("> Generating keys for Root CA")
        GenerateKeys(self.privateKeyPath, self.publicKeyPath, "ML-DSA-44")
        if (self.certPath.exists()):
            print("> Root CA cert already exists\n")
            return

        configPath = certDirectory / "root.cnf"
        configPath.write_text(
            "[req]\nprompt = no\ndistinguished_name = dn\n"
            "x509_extensions = v3\n\n"
            "[dn]\nCN = Root CA\n\n"
            + CA_EXTENSIONS + "\n"
        )
        RunOpenSSL("req", "-new", "-x509", "-key", self.privateKeyPath,"-out", self.certPath, "-days", DAYS, "-config", configPath, "-extensions", "v3")
        print("> Root CA certificate generated\n")

    def SignPayload(self, payload):
        privateKey = self.privateKeyPath.read_bytes()
        with oqs.Signature("ML-DSA-44", secret_key = privateKey) as caRoot:
            sign = caRoot.sign(payload)
        return sign

    def IssueCertificate(self, intermediateCA):
        GenerateCSR(intermediateCA.privateKeyPath, intermediateCA.csrPath, "Intermediate CA", certDirectory / "intermediate.cnf")
        IssueX509Certificate(intermediateCA.csrPath, self.certPath, self.privateKeyPath, intermediateCA.certPath, CA_EXTENSIONS)
        
        print("> Intermediate CA certificate issued by Root CA\n")

# Acts as an intermediate CA.
class IntermediateCA:
    publicKeyPath = keyDirectory / "public/intermediate-ca-public.pem"
    privateKeyPath = keyDirectory / "private/intermediate-ca-private.pem"
    certPath = certDirectory / "intermediate-cert.pem"
    csrPath = certDirectory / "intermediate-csr.csr"
    def __init__(self, rootCA):
        print("> Generating keys for Intermediate CA")
        GenerateKeys(self.privateKeyPath, self.publicKeyPath, "ML-DSA-44")

        if (self.certPath.exists()):
            print("> Intermediate CA certificate already exists\n")
            return
        configPath = certDirectory / "intermediate.cnf"
        configPath.write_text(
            "[req]\nprompt = no\ndistinguished_name = dn\n"
            "x509_extensions = v3\n\n"
            "[dn]\nCN = Intermediate CA\n\n"
            + CA_EXTENSIONS + "\n"
        )
        rootCA.IssueCertificate(self)
        print("> Intermediate CA keys and certificate ready\n")
        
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

# Extra functions
def VerifyCertificate(certPath, issuerPublicKeyPath):
    certificate = json.loads(certPath.read_text())
    payloadJson = json.loads(certificate["payload"])
    payload = json.dumps(payloadJson, sort_keys=True, separators=(",", ":")).encode()

    signature = base64.b64decode(certificate["sign"])
    issuerPublicKey = issuerPublicKeyPath.read_bytes()

    with oqs.Signature("ML-DSA-44") as verifier:
        return verifier.verify(payload, signature, issuerPublicKey)


# Call all functions for setup
print("===== ROOT CA =====")
rootCA = RootCA()
print("\n")
print("===== Intermediate CA =====")
intermediateCA = IntermediateCA(rootCA)
print("\n")

# rootCA.IssueCertificate(intermediateCA)

# validity = VerifyCertificate(intermediateCA.certPath, rootCA.publicKeyPath)
# print("> Validity of Intermediate Cert:", validity,"\n")

# serverA = ServerA(intermediateCA)
# intermediateCA.IssueCertificate(serverA)

# validity = VerifyCertificate(serverA.certPath, intermediateCA.publicKeyPath)
# print("> Validity of Server A Cert:", validity,"\n")