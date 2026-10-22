import oqs
import pathlib

keyDirectory = pathlib.Path("../keys/")
certDirectory = pathlib.Path("../certs/")


# Acts as the root ca.
class RootCA:
    publicKeyPath = keyDirectory / "public/root-ca-public.bin"
    privateKeyPath = keyDirectory / "private/root-ca-private.bin"
    def __init__(self):
        print("> Generating keys for Root CA")
        if (self.publicKeyPath.exists() and self.privateKeyPath.exists()):
            print("> Key pair already exists")
        
        with oqs.Signature("ML-DSA-44") as caRoot:
            publicKey = caRoot.generate_keypair()
            privateKey = caRoot.export_secret_key()

        self.publicKeyPath.write_bytes(publicKey)
        self.privateKeyPath.write_bytes(privateKey)

        print("> Root CA keys generated")

    def SignMessage(self, message):
        privateKey = self.privateKeyPath.read_bytes()
        with oqs.Signature("ML-DSA-44", secret_key = privateKey) as caRoot:
            sign = caRoot.sign(message)
        return sign

# Acts as an intermediate CA.
class IntermediateCA:
    publicKeyPath = keyDirectory / "public/intermediate-ca-public.bin"
    privateKeyPath = keyDirectory / "private/intermediate-ca-private.bin"
    certPath = certDirectory / "intermediate-cert.txt"
    def __init__(self, rootCA):
        with oqs.Signature("ML-DSA-44") as caInter:
            publicKey = caInter.generate_keypair()
            privateKey = caInter.export_secret_key()

        message = b"Intermediate-CA-Certificate"
        self.publicKeyPath.write_bytes(publicKey)
        self.privateKeyPath.write_bytes(privateKey)

        certificate = {"msg": message, "sign": rootCA.sign(message)}
        self.certPath.write_text(certificate)

        print("> Intermediate CA keys generated")
        print("> Intermediate CA signed by Root CA")

    


# Call all functions for setup
rootCA = RootCA()
intermediateCA = IntermediateCA(rootCA)
