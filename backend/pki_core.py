"""
PKI Core - Cryptographic Engine for EHR System
Implements RSA-2048, RSA-PSS, AES-256-CFB, PBKDF2, X.509 v3
"""

import os
import json
import base64
import hashlib
import datetime
import ipaddress

from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

CA_DIR = os.path.join(os.path.dirname(__file__), '..', 'ca')
CA_KEY_PATH = os.path.join(CA_DIR, 'ca.key')
CA_CERT_PATH = os.path.join(CA_DIR, 'ca.crt')
REVOKED_PATH = os.path.join(CA_DIR, 'revoked_serials.txt')
AUDIT_LOG_PATH = os.path.join(CA_DIR, 'audit_log.json')

os.makedirs(CA_DIR, exist_ok=True)


# ─── Key Derivation & Symmetric Encryption ───────────────────────────────────

def derive_key(passphrase: str, salt: bytes) -> bytes:
    """Derive 32-byte AES key from passphrase using PBKDF2-HMAC-SHA256."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=480000,
        backend=default_backend()
    )
    return kdf.derive(passphrase.encode())


def encrypt_private_key(key_pem: bytes, passphrase: str) -> dict:
    """Encrypt PEM private key with AES-256-CFB + PBKDF2."""
    salt = os.urandom(16)
    iv = os.urandom(16)
    key = derive_key(passphrase, salt)
    cipher = Cipher(algorithms.AES(key), modes.CFB(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(key_pem) + encryptor.finalize()
    return {
        "salt": base64.b64encode(salt).decode(),
        "iv": base64.b64encode(iv).decode(),
        "ciphertext": base64.b64encode(ciphertext).decode()
    }


def decrypt_private_key(encrypted: dict, passphrase: str) -> bytes:
    """Decrypt AES-256-CFB encrypted private key."""
    salt = base64.b64decode(encrypted["salt"])
    iv = base64.b64decode(encrypted["iv"])
    ciphertext = base64.b64decode(encrypted["ciphertext"])
    key = derive_key(passphrase, salt)
    cipher = Cipher(algorithms.AES(key), modes.CFB(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    return decryptor.update(ciphertext) + decryptor.finalize()


# ─── CA Management ────────────────────────────────────────────────────────────

def initialize_ca():
    """Create Root CA if it doesn't exist."""
    if os.path.exists(CA_KEY_PATH) and os.path.exists(CA_CERT_PATH):
        return

    # Generate CA key pair
    ca_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )

    # Self-signed CA certificate
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "EHR Root CA"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Secure EHR System"),
        x509.NameAttribute(NameOID.COUNTRY_NAME, "GB"),
    ])

    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.utcnow())
        .not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=True,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False
            ), critical=True
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256(), default_backend())
    )

    with open(CA_KEY_PATH, 'wb') as f:
        f.write(ca_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()
        ))

    with open(CA_CERT_PATH, 'wb') as f:
        f.write(ca_cert.public_bytes(serialization.Encoding.PEM))

    # Initialize empty revoked serials
    if not os.path.exists(REVOKED_PATH):
        open(REVOKED_PATH, 'w').close()

    log_event("CA_INITIALIZED", "Root CA created successfully", "system")
    print("[PKI] Root CA initialized.")


def load_ca():
    """Load CA key and certificate."""
    with open(CA_KEY_PATH, 'rb') as f:
        ca_key = serialization.load_pem_private_key(f.read(), password=None, backend=default_backend())
    with open(CA_CERT_PATH, 'rb') as f:
        ca_cert = x509.load_pem_x509_certificate(f.read(), default_backend())
    return ca_key, ca_cert


def get_ca_cert_pem() -> str:
    """Return CA certificate PEM string."""
    with open(CA_CERT_PATH, 'rb') as f:
        return f.read().decode()


# ─── Certificate Issuance ─────────────────────────────────────────────────────

def issue_certificate(common_name: str, email: str, role: str, passphrase: str) -> dict:
    """
    Generate RSA key pair, issue X.509 certificate signed by Root CA.
    Returns certificate PEM + encrypted private key dict.
    """
    initialize_ca()
    ca_key, ca_cert = load_ca()

    # Generate end-entity key pair (RSA-2048)
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend()
    )

    # Subject
    subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        x509.NameAttribute(NameOID.EMAIL_ADDRESS, email),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, f"EHR - {role}"),
        x509.NameAttribute(NameOID.COUNTRY_NAME, "GB"),
    ])

    serial = x509.random_serial_number()
    now = datetime.datetime.utcnow()

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(private_key.public_key())
        .serial_number(serial)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=True,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=False,
                crl_sign=False, encipher_only=False, decipher_only=False
            ), critical=True
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION]),
            critical=False
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.RFC822Name(email)]),
            critical=False
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256(), default_backend())
    )

    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption()
    )

    encrypted_key = encrypt_private_key(key_pem, passphrase)

    log_event("CERT_ISSUED", f"Certificate issued to {common_name} ({role})", common_name)

    return {
        "certificate": cert_pem,
        "encrypted_private_key": encrypted_key,
        "serial_number": str(serial),
        "valid_from": now.isoformat(),
        "valid_to": (now + datetime.timedelta(days=365)).isoformat(),
        "subject": common_name,
        "email": email,
        "role": role
    }


# ─── Signing ──────────────────────────────────────────────────────────────────

def sign_document(document: str, encrypted_key: dict, passphrase: str) -> str:
    """
    Sign a document using RSA-PSS with SHA-256.
    Returns hex-encoded signature.
    """
    try:
        key_pem = decrypt_private_key(encrypted_key, passphrase)
    except Exception:
        raise ValueError("Incorrect passphrase — cannot decrypt private key.")

    private_key = serialization.load_pem_private_key(key_pem, password=None, backend=default_backend())

    signature = private_key.sign(
        document.encode('utf-8'),
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    return signature.hex()


# ─── Verification ─────────────────────────────────────────────────────────────

def is_revoked(serial_number: int) -> bool:
    """Check if a certificate serial number is in the revocation list."""
    if not os.path.exists(REVOKED_PATH):
        return False
    with open(REVOKED_PATH, 'r') as f:
        revoked = [line.strip() for line in f.readlines() if line.strip()]
    return str(serial_number) in revoked


def verify_document(document: str, signature_hex: str, cert_pem: str) -> dict:
    """
    Full PKI verification:
    1. Parse certificate
    2. Check revocation
    3. Verify CA signature on certificate
    4. Verify document signature
    """
    initialize_ca()
    _, ca_cert = load_ca()

    try:
        user_cert = x509.load_pem_x509_certificate(cert_pem.encode(), default_backend())
    except Exception as e:
        return {"valid": False, "reason": f"Invalid certificate format: {str(e)}"}

    # Check revocation
    if is_revoked(user_cert.serial_number):
        log_event("VERIFY_REVOKED", f"Verification rejected: certificate revoked (serial {user_cert.serial_number})", "patient")
        return {"valid": False, "reason": "Certificate has been revoked by the administrator."}

    # Verify CA signature on certificate
    try:
        ca_cert.public_key().verify(
            user_cert.signature,
            user_cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            user_cert.signature_hash_algorithm
        )
    except Exception:
        log_event("VERIFY_FAILED", "Certificate not issued by trusted CA", "patient")
        return {"valid": False, "reason": "Certificate was not issued by the trusted CA."}

    # Check validity period
    now = datetime.datetime.now(datetime.timezone.utc)
    try:
        nv_before = user_cert.not_valid_before_utc
        nv_after = user_cert.not_valid_after_utc
    except AttributeError:
        nv_before = user_cert.not_valid_before.replace(tzinfo=datetime.timezone.utc)
        nv_after = user_cert.not_valid_after.replace(tzinfo=datetime.timezone.utc)
    if now < nv_before or now > nv_after:
        return {"valid": False, "reason": "Certificate has expired or is not yet valid."}
    # Verify document signature (RSA-PSS)
    try:
        signature_bytes = bytes.fromhex(signature_hex)
        user_cert.public_key().verify(
            signature_bytes,
            document.encode('utf-8'),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
    except Exception:
        log_event("VERIFY_TAMPERED", "Document signature verification failed — tampered", "patient")
        return {"valid": False, "reason": "Document has been tampered with — signature does not match."}

    subject = user_cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    org = user_cert.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)[0].value
    log_event("VERIFY_SUCCESS", f"Document verified — signed by {subject}", "patient")

    return {
        "valid": True,
        "reason": "Document is authentic and has not been tampered with.",
        "signer": subject,
        "role": org.replace("EHR - ", ""),
        "serial": str(user_cert.serial_number),
        "valid_from": nv_before.isoformat(),
        "valid_to": nv_after.isoformat()
    }


# ─── Revocation ───────────────────────────────────────────────────────────────

def revoke_certificate(cert_pem: str) -> dict:
    """Add certificate serial number to revocation list."""
    try:
        cert = x509.load_pem_x509_certificate(cert_pem.encode(), default_backend())
    except Exception as e:
        return {"success": False, "error": f"Invalid certificate: {str(e)}"}

    serial = str(cert.serial_number)
    subject = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value

    if is_revoked(cert.serial_number):
        return {"success": False, "error": "Certificate is already revoked."}

    with open(REVOKED_PATH, 'a') as f:
        f.write(serial + '\n')

    log_event("CERT_REVOKED", f"Certificate revoked for {subject} (serial {serial})", "admin")
    return {"success": True, "serial": serial, "subject": subject}


def list_revoked() -> list:
    """Return list of all revoked serial numbers."""
    if not os.path.exists(REVOKED_PATH):
        return []
    with open(REVOKED_PATH, 'r') as f:
        return [line.strip() for line in f.readlines() if line.strip()]


# ─── Audit Logging ────────────────────────────────────────────────────────────

def log_event(event_type: str, description: str, actor: str):
    """Append a timestamped event to the audit log."""
    logs = []
    if os.path.exists(AUDIT_LOG_PATH):
        try:
            with open(AUDIT_LOG_PATH, 'r') as f:
                logs = json.load(f)
        except Exception:
            logs = []

    entry = {
        "id": len(logs) + 1,
        "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
        "event_type": event_type,
        "description": description,
        "actor": actor
    }
    logs.append(entry)

    with open(AUDIT_LOG_PATH, 'w') as f:
        json.dump(logs, f, indent=2)


def get_audit_log() -> list:
    """Return all audit log entries."""
    if not os.path.exists(AUDIT_LOG_PATH):
        return []
    with open(AUDIT_LOG_PATH, 'r') as f:
        return json.load(f)
