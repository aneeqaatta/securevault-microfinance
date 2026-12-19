"""Creates a self-signed HTTPS certificate for local testing.

Key type: ECDSA on curve P-256 (about the same strength as RSA-3072, with much
smaller keys and cheaper handshakes, which suits modest office hardware).
Usage:  python make_cert.py
"""
import datetime
import ipaddress

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from config import TLS_CERT, TLS_KEY

TLS_CERT.parent.mkdir(exist_ok=True)

key = ec.generate_private_key(ec.SECP256R1())

name = x509.Name([
    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SecureVault Micro-Finance (test)"),
    x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
])

now = datetime.datetime.now(datetime.timezone.utc)
cert = (
    x509.CertificateBuilder()
    .subject_name(name)
    .issuer_name(name)                      # self-signed: issuer == subject
    .public_key(key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(now - datetime.timedelta(minutes=5))
    .not_valid_after(now + datetime.timedelta(days=365))
    .add_extension(
        x509.SubjectAlternativeName([
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
        ]),
        critical=False,
    )
    .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    .sign(key, hashes.SHA256())
)

TLS_KEY.write_bytes(key.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption(),
))
TLS_CERT.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

print("Certificate:", TLS_CERT)
print("Private key:", TLS_KEY, "(keep this file private)")
print("Valid for 365 days. Fingerprint (SHA-256):",
      cert.fingerprint(hashes.SHA256()).hex())