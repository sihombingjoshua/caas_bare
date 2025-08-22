import os
from flask import Flask, request, jsonify
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization
from functools import wraps

# --- Application Setup ---
app = Flask(__name__)

# --- In-Memory Data Stores (for demonstration purposes) ---
# In a real application, use a secure database and a Key Vault/HSM.
TENANTS = {}
API_KEYS = {} # Maps API keys to tenant_id
SYMMETRIC_KEYS = {} # Stores Fernet keys, mapping key_id to the key object
ASYMMETRIC_KEYS = {} # Stores RSA key pairs, mapping key_id to key objects

# --- Authentication ---
def require_api_key(f):
    """Decorator to protect routes with API key authentication."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        api_key = request.headers.get('X-API-KEY')
        if not api_key or api_key not in API_KEYS:
            return jsonify({"error": "Unauthorized. Invalid or missing API Key."}), 401
        # Make tenant_id available to the decorated function
        kwargs['tenant_id'] = API_KEYS[api_key]
        return f(*args, **kwargs)
    return decorated_function

# --- API Endpoints ---

## 1. Onboarding and Registration
@app.route('/register', methods=['POST'])
def register_tenant():
    """
    Registers a new tenant and returns an API key.
    """
    data = request.get_json()
    if not data or 'name' not in data:
        return jsonify({"error": "Tenant name is required."}), 400

    tenant_id = f"tenant_{len(TENANTS) + 1}"
    api_key = f"key_{os.urandom(16).hex()}"
    
    TENANTS[tenant_id] = {'name': data['name'], 'apps': []}
    API_KEYS[api_key] = tenant_id

    return jsonify({
        "message": "Tenant registered successfully.",
        "tenant_id": tenant_id,
        "api_key": api_key
    }), 201

## 2. Key Management
@app.route('/keys/symmetric', methods=['POST'])
@require_api_key
def create_symmetric_key(tenant_id):
    """
    Generates a new symmetric (AES-256) key for encryption.
    The raw key is NEVER returned.
    """
    key_id = f"{tenant_id}_symm_{os.urandom(8).hex()}"
    key = Fernet.generate_key()
    
    # Store the key securely (in-memory for this example)
    SYMMETRIC_KEYS[key_id] = {
        'key_material': Fernet(key),
        'tenant_id': tenant_id
    }
    
    return jsonify({
        "message": "Symmetric key generated successfully.",
        "key_id": key_id,
        "algorithm": "AES-256-CBC"
    }), 201

@app.route('/keys/asymmetric', methods=['POST'])
@require_api_key
def create_asymmetric_key(tenant_id):
    """
    Generates a new asymmetric (RSA-2048) key pair for signing.
    The private key is NEVER returned.
    """
    key_id = f"{tenant_id}_asym_{os.urandom(8).hex()}"
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    public_key = private_key.public_key()
    
    # Store the key pair securely
    ASYMMETRIC_KEYS[key_id] = {
        'private_key': private_key,
        'public_key': public_key,
        'tenant_id': tenant_id
    }

    # Serialize and return the public key so it can be distributed
    public_key_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode('utf-8')
    
    return jsonify({
        "message": "Asymmetric key pair generated successfully.",
        "key_id": key_id,
        "algorithm": "RSA-2048",
        "public_key": public_key_pem
    }), 201

## 3. Cryptographic Operations
@app.route('/encrypt', methods=['POST'])
@require_api_key
def encrypt_data(tenant_id):
    """
    Encrypts plaintext data using a specified symmetric key.
    """
    data = request.get_json()
    key_id = data.get('key_id')
    plaintext = data.get('plaintext')

    if not key_id or not plaintext:
        return jsonify({"error": "key_id and plaintext are required."}), 400

    key_info = SYMMETRIC_KEYS.get(key_id)
    if not key_info or key_info['tenant_id'] != tenant_id:
        return jsonify({"error": "Key not found or access denied."}), 404
        
    # Data must be bytes
    plaintext_bytes = plaintext.encode('utf-8')
    ciphertext = key_info['key_material'].encrypt(plaintext_bytes)
    
    return jsonify({
        "key_id": key_id,
        "ciphertext": ciphertext.decode('utf-8')
    })

@app.route('/decrypt', methods=['POST'])
@require_api_key
def decrypt_data(tenant_id):
    """
    Decrypts ciphertext using a specified symmetric key.
    """
    data = request.get_json()
    key_id = data.get('key_id')
    ciphertext = data.get('ciphertext')

    if not key_id or not ciphertext:
        return jsonify({"error": "key_id and ciphertext are required."}), 400

    key_info = SYMMETRIC_KEYS.get(key_id)
    if not key_info or key_info['tenant_id'] != tenant_id:
        return jsonify({"error": "Key not found or access denied."}), 404

    try:
        ciphertext_bytes = ciphertext.encode('utf-8')
        plaintext = key_info['key_material'].decrypt(ciphertext_bytes)
        return jsonify({
            "key_id": key_id,
            "plaintext": plaintext.decode('utf-8')
        })
    except Exception as e:
        return jsonify({"error": "Decryption failed. Ciphertext may be invalid or corrupt."}), 400

@app.route('/sign', methods=['POST'])
@require_api_key
def sign_data(tenant_id):
    """
    Signs a piece of data (or its hash) with a specified private key.
    """
    data = request.get_json()
    key_id = data.get('key_id')
    message = data.get('message')

    if not key_id or not message:
        return jsonify({"error": "key_id and message are required."}), 400

    key_info = ASYMMETRIC_KEYS.get(key_id)
    if not key_info or key_info['tenant_id'] != tenant_id:
        return jsonify({"error": "Key not found or access denied."}), 404

    signature = key_info['private_key'].sign(
        message.encode('utf-8'),
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    return jsonify({
        "key_id": key_id,
        "signature": signature.hex() # Return signature as hex for easy transport
    })

@app.route('/verify', methods=['POST'])
@require_api_key
def verify_signature(tenant_id):
    """
    Verifies a signature against the original message and a public key.
    """
    data = request.get_json()
    key_id = data.get('key_id')
    message = data.get('message')
    signature_hex = data.get('signature')

    if not all([key_id, message, signature_hex]):
        return jsonify({"error": "key_id, message, and signature are required."}), 400

    key_info = ASYMMETRIC_KEYS.get(key_id)
    if not key_info or key_info['tenant_id'] != tenant_id:
        return jsonify({"error": "Key not found or access denied."}), 404
    
    try:
        signature = bytes.fromhex(signature_hex)
        key_info['public_key'].verify(
            signature,
            message.encode('utf-8'),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return jsonify({"status": "verified", "valid": True})
    except Exception:
        return jsonify({"status": "failed", "valid": False})

# --- Main Execution ---
if __name__ == '__main__':
    # For development only. Use a proper WSGI server like Gunicorn for production.
    app.run(debug=True, port=5001)