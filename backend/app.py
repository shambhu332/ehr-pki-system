"""
EHR System - Flask REST API
Endpoints: /register, /sign, /verify, /revoke, /audit/log, /ca/cert
"""

from flask import Flask, request, jsonify
import pki_core

app = Flask(__name__)

try:
    from flask_cors import CORS
    CORS(app, origins=["*"])
except ImportError:
    @app.after_request
    def add_cors(response):
        response.headers['Access-Control-Allow-Origin'] = '*'
        response.headers['Access-Control-Allow-Headers'] = 'Content-Type'
        response.headers['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS'
        return response

    @app.route('/<path:path>', methods=['OPTIONS'])
    def options_handler(path):
        from flask import Response
        return Response('', status=204, headers={
            'Access-Control-Allow-Origin': '*',
            'Access-Control-Allow-Headers': 'Content-Type',
            'Access-Control-Allow-Methods': 'GET, POST, OPTIONS'
        })

pki_core.initialize_ca()


@app.route('/health', methods=['GET'])
def health():
    return jsonify({"status": "ok", "service": "EHR PKI Backend"})


@app.route('/ca/cert', methods=['GET'])
def get_ca_cert():
    """Return the Root CA certificate PEM."""
    try:
        cert_pem = pki_core.get_ca_cert_pem()
        return jsonify({"ca_certificate": cert_pem})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/register', methods=['POST'])
def register():
    """
    Issue a new X.509 certificate for a clinician.
    Body: { name, email, role, passphrase }
    """
    data = request.get_json()
    required = ['name', 'email', 'role', 'passphrase']
    for field in required:
        if not data or not data.get(field):
            return jsonify({"error": f"Missing required field: {field}"}), 400

    name = data['name'].strip()
    email = data['email'].strip()
    role = data['role'].strip()
    passphrase = data['passphrase']

    if len(passphrase) < 8:
        return jsonify({"error": "Passphrase must be at least 8 characters."}), 400

    try:
        result = pki_core.issue_certificate(name, email, role, passphrase)
        return jsonify(result), 200
    except Exception as e:
        return jsonify({"error": f"Certificate issuance failed: {str(e)}"}), 500


@app.route('/sign', methods=['POST'])
def sign():
    """
    Sign a document.
    Body: { document, encrypted_private_key, passphrase }
    """
    data = request.get_json()
    required = ['document', 'encrypted_private_key', 'passphrase']
    for field in required:
        if not data or not data.get(field):
            return jsonify({"error": f"Missing required field: {field}"}), 400

    try:
        signature = pki_core.sign_document(
            data['document'],
            data['encrypted_private_key'],
            data['passphrase']
        )
        pki_core.log_event("DOC_SIGNED", f"Document signed: {data['document'][:60]}...", data.get('signer', 'unknown'))
        return jsonify({"signature": signature}), 200
    except ValueError as e:
        return jsonify({"error": str(e)}), 401
    except Exception as e:
        return jsonify({"error": f"Signing failed: {str(e)}"}), 500


@app.route('/verify', methods=['POST'])
def verify():
    """
    Verify a signed document.
    Body: { document, signature, certificate }
    """
    data = request.get_json()
    required = ['document', 'signature', 'certificate']
    for field in required:
        if not data or not data.get(field):
            return jsonify({"error": f"Missing required field: {field}"}), 400

    try:
        result = pki_core.verify_document(
            data['document'],
            data['signature'],
            data['certificate']
        )
        return jsonify(result), 200
    except Exception as e:
        return jsonify({"error": f"Verification error: {str(e)}"}), 500


@app.route('/revoke', methods=['POST'])
def revoke():
    """
    Revoke a certificate.
    Body: { certificate }
    """
    data = request.get_json()
    if not data or not data.get('certificate'):
        return jsonify({"error": "Missing certificate PEM"}), 400

    result = pki_core.revoke_certificate(data['certificate'])
    if result['success']:
        return jsonify(result), 200
    else:
        return jsonify(result), 400


@app.route('/revoked', methods=['GET'])
def get_revoked():
    """Return list of revoked serial numbers."""
    return jsonify({"revoked_serials": pki_core.list_revoked()})


@app.route('/audit/log', methods=['GET'])
def audit_log():
    """Return the full audit log."""
    logs = pki_core.get_audit_log()
    return jsonify({"logs": logs, "count": len(logs)})


if __name__ == '__main__':
    print("=" * 60)
    print("  EHR PKI System — Backend API")
    print("  http://127.0.0.1:5000")
    print("=" * 60)
    app.run(debug=True, host='127.0.0.1', port=5000)
