import os
import logging
from flask import Flask, request, jsonify, Response
import pki_core


# ════════════════════════════════════════════════════════════════════════════
# APP INITIALISATION
# ════════════════════════════════════════════════════════════════════════════

app = Flask(__name__)


# ── Logging ──────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
logger = logging.getLogger(__name__)


# ── CORS ──────────────────────────────────────────────────────────────────────
# Try to use Flask-CORS if installed, otherwise apply headers manually
try:
    from flask_cors import CORS
    CORS(app, origins=["*"])
    logger.info("Flask-CORS loaded successfully")

except ImportError:
    logger.warning("flask_cors not installed — applying manual CORS headers")

    @app.after_request
    def add_cors(response):
        response.headers['Access-Control-Allow-Origin']  = '*'
        response.headers['Access-Control-Allow-Headers'] = 'Content-Type, Authorization'
        response.headers['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS'
        return response

    @app.route('/<path:path>', methods=['OPTIONS'])
    def options_handler(path):
        return Response('', status=204, headers={
            'Access-Control-Allow-Origin':  '*',
            'Access-Control-Allow-Headers': 'Content-Type, Authorization',
            'Access-Control-Allow-Methods': 'GET, POST, OPTIONS'
        })


# ── Root CA Auto-Initialise ───────────────────────────────────────────────────
try:
    pki_core.initialize_ca()
    logger.info("Root CA initialised successfully")
except Exception as e:
    logger.error(f"Root CA initialisation failed: {e}")


# ════════════════════════════════════════════════════════════════════════════
# HELPER FUNCTIONS
# ════════════════════════════════════════════════════════════════════════════

def validate_fields(data, required_fields):
    """
    Check all required fields exist in the request body and are not empty.
    Returns an error message string if any field is missing, otherwise None.
    """
    if not data:
        return "Request body is empty or not valid JSON"
    for field in required_fields:
        if not data.get(field):
            return f"Missing required field: '{field}'"
    return None


def ok(data, status=200):
    """Return a standard success JSON response."""
    return jsonify(data), status


def err(message, status=400):
    """Return a standard error JSON response and log it."""
    logger.warning(f"[{status}] {message}")
    return jsonify({"error": message}), status


# ════════════════════════════════════════════════════════════════════════════
# ROUTES
# ════════════════════════════════════════════════════════════════════════════

# ── GET /health ───────────────────────────────────────────────────────────────
@app.route('/health', methods=['GET'])
def health():
    """
    Health check endpoint.
    Used by the frontend status bar to confirm backend is running.

    Returns:
        status   (str) — "ok"
        service  (str) — Service name
        version  (str) — API version
    """
    return ok({
        "status":    "ok",
        "service":   "EHR PKI Backend",
        "version":   "2.0.0",
        "endpoints": [
            "GET  /health",
            "GET  /ca/cert",
            "GET  /revoked",
            "GET  /audit/log",
            "POST /register",
            "POST /sign",
            "POST /verify",
            "POST /revoke"
        ]
    })


# ── GET /ca/cert ──────────────────────────────────────────────────────────────
@app.route('/ca/cert', methods=['GET'])
def get_ca_cert():
    """
    Return the Root CA certificate PEM string.
    Displayed in the CA Officer portal when View CA Certificate is clicked.

    Returns:
        ca_certificate (str) — Root CA certificate in PEM format
    """
    try:
        cert_pem = pki_core.get_ca_cert_pem()
        logger.info("Root CA certificate fetched")
        return ok({"ca_certificate": cert_pem})

    except FileNotFoundError:
        return err("Root CA certificate not found. Run initialize_ca() first.", 404)
    except Exception as e:
        logger.error(f"Failed to get CA certificate: {e}")
        return err(f"Could not retrieve CA certificate: {str(e)}", 500)


# ── POST /register ────────────────────────────────────────────────────────────
@app.route('/register', methods=['POST'])
def register():
    """
    Issue a new X.509 v3 certificate to a clinician.
    Called from the CA Officer portal when Issue Certificate is clicked.

    Request Body (JSON):
        name       (str) — Full name of the clinician
        email      (str) — Email address
        role       (str) — Doctor / Nurse / Pharmacist / Radiologist / Surgeon / CA Officer
        passphrase (str) — Passphrase to encrypt private key (minimum 8 characters)

    Returns:
        certificate           (str)  — X.509 v3 certificate PEM
        encrypted_private_key (dict) — AES-256-CFB encrypted key: {salt, iv, ciphertext}
        subject               (str)  — Full name
        email                 (str)  — Email address
        role                  (str)  — Role
        serial_number         (str)  — Certificate serial number
        valid_from            (str)  — ISO date string
        valid_to              (str)  — ISO date string
    """
    data = request.get_json()

    # Validate all required fields exist
    error = validate_fields(data, ['name', 'email', 'role', 'passphrase'])
    if error:
        return err(error, 400)

    name       = data['name'].strip()
    email      = data['email'].strip()
    role       = data['role'].strip()
    passphrase = data['passphrase']

    # Field-level validation
    if not name:
        return err("Full name cannot be empty", 400)
    if '@' not in email or '.' not in email:
        return err("Invalid email address format", 400)
    if len(passphrase) < 8:
        return err("Passphrase must be at least 8 characters", 400)

    valid_roles = ['Doctor', 'Nurse', 'Pharmacist', 'Radiologist', 'Surgeon', 'CA Officer']
    if role not in valid_roles:
        return err(f"Invalid role. Must be one of: {', '.join(valid_roles)}", 400)

    try:
        result = pki_core.issue_certificate(name, email, role, passphrase)
        logger.info(f"Certificate issued — Name: {name} | Role: {role} | Email: {email}")
        return ok(result, 200)

    except Exception as e:
        logger.error(f"Certificate issuance failed for {name}: {e}")
        return err(f"Certificate issuance failed: {str(e)}", 500)


# ── POST /sign ────────────────────────────────────────────────────────────────
@app.route('/sign', methods=['POST'])
def sign():
    """
    Sign a document using RSA-PSS with SHA-256.
    Called from Doctor and Nurse portals when Sign Document is clicked.

    Request Body (JSON):
        document              (str)  — Plain text document to sign
        encrypted_private_key (dict) — JSON object with keys: salt, iv, ciphertext
        passphrase            (str)  — Passphrase to decrypt the private key
        signer                (str)  — Optional: role label for audit log entry

    Returns:
        signature (str) — RSA-PSS hex encoded digital signature (512 hex chars)
    """
    data = request.get_json()

    # Validate required fields
    error = validate_fields(data, ['document', 'encrypted_private_key', 'passphrase'])
    if error:
        return err(error, 400)

    # Validate encrypted_private_key structure
    enc_key = data['encrypted_private_key']
    if not isinstance(enc_key, dict):
        return err("encrypted_private_key must be a JSON object", 400)
    for key_field in ['salt', 'iv', 'ciphertext']:
        if key_field not in enc_key:
            return err(f"encrypted_private_key is missing field: '{key_field}'", 400)

    document   = data['document'].strip()
    passphrase = data['passphrase']
    signer     = data.get('signer', 'unknown').strip()

    if not document:
        return err("Document content cannot be empty", 400)

    try:
        signature = pki_core.sign_document(document, enc_key, passphrase)

        # Write to audit trail
        pki_core.log_event(
            "DOC_SIGNED",
            f"Document signed: {document[:60]}{'...' if len(document) > 60 else ''}",
            signer
        )

        logger.info(f"Document signed successfully by: {signer}")
        return ok({"signature": signature}, 200)

    except ValueError as e:
        # Raised when passphrase is wrong or key is corrupted
        logger.warning(f"Sign failed — bad passphrase or key for {signer}: {e}")
        return err(str(e), 401)

    except Exception as e:
        logger.error(f"Signing failed for {signer}: {e}")
        return err(f"Signing failed: {str(e)}", 500)


# ── POST /verify ──────────────────────────────────────────────────────────────
@app.route('/verify', methods=['POST'])
def verify():
    """
    Verify a signed document using a 5-step pipeline:
        Step 1 — Parse certificate PEM and extract subject fields
        Step 2 — Check serial number against revocation blacklist
        Step 3 — Verify certificate was signed by Root CA (trust chain)
        Step 4 — Check certificate validity period (not expired or not yet valid)
        Step 5 — Verify RSA-PSS signature matches the document content

    Called from the Patient portal when Verify Document is clicked.

    Request Body (JSON):
        document    (str) — Original plain text document
        signature   (str) — RSA-PSS hex signature string
        certificate (str) — Clinician X.509 certificate PEM

    Returns (on success):
        valid      (bool)  — True
        reason     (str)   — Human-readable success message
        signer     (str)   — Full name from certificate subject
        role       (str)   — Role from certificate subject
        serial     (str)   — Certificate serial number
        valid_from (str)   — Certificate start date ISO string
        valid_to   (str)   — Certificate expiry date ISO string

    Returns (on failure):
        valid  (bool) — False
        reason (str)  — Exact reason why verification failed
    """
    data = request.get_json()

    # Validate required fields
    error = validate_fields(data, ['document', 'signature', 'certificate'])
    if error:
        return err(error, 400)

    document    = data['document'].strip()
    signature   = data['signature'].strip()
    certificate = data['certificate'].strip()

    if not document:
        return err("Document content cannot be empty", 400)
    if not signature:
        return err("Signature cannot be empty", 400)
    if 'BEGIN CERTIFICATE' not in certificate:
        return err("Certificate must be in PEM format (-----BEGIN CERTIFICATE-----)", 400)

    try:
        result = pki_core.verify_document(document, signature, certificate)

        # Determine audit log event type based on result
        if result.get('valid'):
            pki_core.log_event(
                "VERIFY_SUCCESS",
                f"Document verified — signed by {result.get('signer', 'unknown')}",
                "patient"
            )
            logger.info(f"Verification SUCCESS — signer: {result.get('signer')}")

        else:
            reason = result.get('reason', '').lower()
            if 'revoked' in reason:
                event_type = "VERIFY_REVOKED"
            elif 'tamper' in reason or 'signature' in reason or 'invalid' in reason:
                event_type = "VERIFY_TAMPERED"
            elif 'expired' in reason:
                event_type = "VERIFY_EXPIRED"
            elif 'trust' in reason or 'ca' in reason:
                event_type = "VERIFY_UNTRUSTED"
            else:
                event_type = "VERIFY_FAILED"

            pki_core.log_event(
                event_type,
                f"Verification failed: {result.get('reason', 'unknown')}",
                "patient"
            )
            logger.info(
                f"Verification FAILED — "
                f"event: {event_type} | "
                f"reason: {result.get('reason')}"
            )

        return ok(result, 200)

    except Exception as e:
        logger.error(f"Verification error: {e}")
        return err(f"Verification error: {str(e)}", 500)


# ── POST /revoke ──────────────────────────────────────────────────────────────
@app.route('/revoke', methods=['POST'])
def revoke():
    """
    Revoke a certificate by adding its serial number to the blacklist file.
    Called from the Admin portal when Revoke Certificate is clicked.
    After revocation, all future calls to /verify using this cert will fail.

    Request Body (JSON):
        certificate (str) — Full certificate PEM to revoke

    Returns (on success):
        success (bool) — True
        subject (str)  — Full name from the revoked certificate
        serial  (str)  — Serial number now in the blacklist

    Returns (on failure):
        success (bool) — False
        error   (str)  — Reason for failure
    """
    data = request.get_json()

    if not data or not data.get('certificate'):
        return err("Missing required field: 'certificate'", 400)

    certificate = data['certificate'].strip()
    if 'BEGIN CERTIFICATE' not in certificate:
        return err("Certificate must be in PEM format (-----BEGIN CERTIFICATE-----)", 400)

    try:
        result = pki_core.revoke_certificate(certificate)

        if result.get('success'):
            logger.info(
                f"Certificate revoked — "
                f"Subject: {result.get('subject')} | "
                f"Serial: {result.get('serial')}"
            )
            return ok(result, 200)
        else:
            return err(result.get('error', 'Revocation failed'), 400)

    except Exception as e:
        logger.error(f"Revocation error: {e}")
        return err(f"Revocation failed: {str(e)}", 500)


# ── GET /revoked ──────────────────────────────────────────────────────────────
@app.route('/revoked', methods=['GET'])
def get_revoked():
    """
    Return the full list of revoked certificate serial numbers.
    Called from the Admin portal to populate the Revoked Certificates table.

    Returns:
        revoked_serials (list) — List of serial number strings
        count           (int)  — Total number of revoked certificates
    """
    try:
        serials = pki_core.list_revoked()
        logger.info(f"Revoked list fetched — {len(serials)} entries")
        return ok({
            "revoked_serials": serials,
            "count": len(serials)
        })

    except Exception as e:
        logger.error(f"Failed to fetch revoked list: {e}")
        return err(f"Could not retrieve revoked list: {str(e)}", 500)


# ── GET /audit/log ────────────────────────────────────────────────────────────
@app.route('/audit/log', methods=['GET'])
def audit_log():
    """
    Return the complete PKI audit log.
    Called from the Admin portal when Load Audit Log is clicked.

    Event types logged:
        CA_INITIALIZED    — Root CA was created on startup
        CERT_ISSUED       — Certificate issued to a clinician
        DOC_SIGNED        — Document was signed by a clinician
        VERIFY_SUCCESS    — Document verified successfully
        VERIFY_TAMPERED   — Signature mismatch — document was modified
        VERIFY_REVOKED    — Certificate was on the revocation blacklist
        VERIFY_EXPIRED    — Certificate validity period has passed
        VERIFY_UNTRUSTED  — Certificate was not issued by the Root CA
        VERIFY_FAILED     — Verification failed for another reason
        CERT_REVOKED      — Certificate revoked by admin

    Returns:
        logs  (list) — List of event objects:
                       { id, timestamp, event_type, description, actor }
        count (int)  — Total number of log events
    """
    try:
        logs = pki_core.get_audit_log()
        logger.info(f"Audit log fetched — {len(logs)} events")
        return ok({
            "logs":  logs,
            "count": len(logs)
        })

    except Exception as e:
        logger.error(f"Failed to fetch audit log: {e}")
        return err(f"Could not retrieve audit log: {str(e)}", 500)


# ════════════════════════════════════════════════════════════════════════════
# ERROR HANDLERS
# ════════════════════════════════════════════════════════════════════════════

@app.errorhandler(404)
def not_found(e):
    return err("Endpoint not found. Check the URL and try again.", 404)


@app.errorhandler(405)
def method_not_allowed(e):
    return err("HTTP method not allowed on this endpoint.", 405)


@app.errorhandler(500)
def internal_error(e):
    logger.error(f"Internal server error: {e}")
    return err("Internal server error. Check backend logs for details.", 500)


# ════════════════════════════════════════════════════════════════════════════
# RUN
# ════════════════════════════════════════════════════════════════════════════

if __name__ == '__main__':

    # Read config from environment variables
    # These defaults work for local development
    # Docker overrides them via docker-compose.yml environment section:
    #   FLASK_HOST=0.0.0.0
    #   FLASK_PORT=5000
    #   FLASK_DEBUG=false
    host  = os.environ.get('FLASK_HOST',  '0.0.0.0')
    port  = int(os.environ.get('FLASK_PORT',  5000))
    debug = os.environ.get('FLASK_DEBUG', 'false').lower() == 'true'

    print()
    print("=" * 60)
    print("  EHR PKI System — Backend API v2.0.0")
    print(f"  Running on  http://{host}:{port}")
    print("  Frontend at http://localhost:8080")
    print("=" * 60)
    print("  Endpoints:")
    print("    GET   /health")
    print("    GET   /ca/cert")
    print("    GET   /revoked")
    print("    GET   /audit/log")
    print("    POST  /register")
    print("    POST  /sign")
    print("    POST  /verify")
    print("    POST  /revoke")
    print("=" * 60)
    print()

    app.run(debug=debug, host=host, port=port)