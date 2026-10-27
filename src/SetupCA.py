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
LEAF_EXTENSIONS = "[v3]\nbasicConstraints = critical,CA:FALSE\nkeyUsage = critical,digitalSignature\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid,issuer\n"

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

    def IssueCertificate(self, serverA):
        GenerateCSR(serverA.signingPrivateKeyPath, serverA.csrPath, "Server A", certDirectory / "servera.cnf")
        IssueX509Certificate(serverA.csrPath, self.certPath, self.privateKeyPath, serverA.certPath, LEAF_EXTENSIONS)

        print("> Server A certificate issued by Intermediate CA\n")

class ServerA:
    signingPublicKeyPath = keyDirectory / "public/server-a-signing-public.bin"
    signingPrivateKeyPath = keyDirectory / "private/server-a-signing-private.bin"
    kemPublicKeyPath = keyDirectory / "public/server-a-kem-public.bin"
    kemPrivateKeyPath = keyDirectory / "private/server-a-kem-private.bin"

    certPath = certDirectory / "server-a-cert.json"
    csrPath = certDirectory / "server-a.csr"
    kemSignaturePath = certDirectory / "server-a-kem-public.sig"
    
    def __init__(self, intermediateCA):
        print("> Generating keys for Server A")
        
        GenerateKeys(self.signingPrivateKeyPath, self.signingPublicKeyPath, "ML-DSA-44")
        print("> Generating ML-KEM-768 keys for Server A")

        if not self.kemPrivateKeyPath.exists():
            RunOpenSSL("genpkey", "-algorithm", "ML-KEM-768", "-out", self.kemPrivateKeyPath)
        RunOpenSSL("pkey", "-in", self.kemPrivateKeyPath, "-pubout", "-outform", "DER", "-out", self.kemPublicKeyPath)

        configPath = certDirectory / "servera.cnf"
        configPath.write_text(
            "[req]\nprompt = no\ndistinguished_name = dn\n"
            "x509_extensions = v3\n\n"
            "[dn]\nCN = Server A\n\n"
            + CA_EXTENSIONS + "\n"
        )
        
        if not self.certPath.exists():
            intermediateCA.IssueCertificate(self)

        # Sign the exact DER-encoded ML-KEM public key bytes.
        RunOpenSSL("pkeyutl", "-sign", "-inkey", self.signingPrivateKeyPath, "-rawin", "-in", self.kemPublicKeyPath, "-out", self.kemSignaturePath)
        print("> Server A key pairs and certificate ready\n")

# Extra functions
def VerifyCertificate(certPath, rootCertPath, intermediateCertPath=None):
    args = ["verify", "-CAfile", rootCertPath]
    if intermediateCertPath is not None:
        args += ["-untrusted", intermediateCertPath]

    args.append(certPath)
    RunOpenSSL(*args)

def VerifyKEMSignature(serverA):
    RunOpenSSL("pkeyutl", "-verify", "-pubin", "-inkey", serverA.signingPublicKeyPath, "-rawin", "-in", serverA.kemPublicKeyPath, "-sigfile", serverA.kemSignaturePath)


# Call all functions for setup
print("===== ROOT CA =====")
rootCA = RootCA()
print("===== Intermediate CA =====")
intermediateCA = IntermediateCA(rootCA)
print("\n")
print("===== Server A =====")
serverA = ServerA(intermediateCA)
print("\n")

print("----- Verifying certificates and signatures-----")
VerifyCertificate(rootCA.certPath, rootCA.certPath)
VerifyCertificate(intermediateCA.certPath, rootCA.certPath)
VerifyCertificate(serverA.certPath, rootCA.certPath, intermediateCA.certPath)
VerifyKEMSignature(serverA)