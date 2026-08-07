import sys
import json
import hmac
import hashlib
import base64
import argparse
from pathlib import Path

def sanitize_json_payload(raw_string):
    """Minifies JSON strings by stripping varying white spaces to guarantee predictable hash mapping."""
    try:
        # Load and redump as a minified string with sorted keys
        parsed_data = json.loads(raw_string)
        return json.dumps(parsed_data, separators=(',', ':'), sort_keys=True)
    except json.JSONDecodeError:
        # If the input isn't pure JSON, strip trailing whitespaces and process as raw string data
        return raw_string.strip()

def compute_financial_digests(payload, secret):
    """Generates standard financial signature formats used across banking endpoints."""
    # Convert string payloads into raw binary bytes blocks
    payload_bytes = payload.encode('utf-8')
    secret_bytes = secret.encode('utf-8')
    
    # 1. Compute standard HMAC variations
    hmac_256 = hmac.new(secret_bytes, payload_bytes, hashlib.sha256).hexdigest()
    hmac_512 = hmac.new(secret_bytes, payload_bytes, hashlib.sha512).hexdigest()
    
    # 2. Compute standard MD5 salt validation patterns (legacy banks)
    md5_hasher = hashlib.md5()
    md5_hasher.update(secret_bytes + payload_bytes)
    md5_salt = md5_hasher.hexdigest()
    
    # 3. Compute raw Base64 authentication wrappers
    b64_encoded = base64.b64encode(payload_bytes).decode('utf-8')
    
    return {
        "hmac_sha256": hmac_256,
        "hmac_sha512": hmac_512,
        "md5_salt": md5_salt,
        "base64_payload": b64_encoded
    }

def main():
    parser = argparse.ArgumentParser(
        description="Uniform Financial Transaction Hash Generator for Banking Sandboxes."
    )
    parser.add_argument(
        "file", 
        help="Path to the targeted mock transaction data payload file"
    )
    parser.add_argument(
        "-s", "--secret", 
        required=True, 
        help="Secret key string used to generate signatures"
    )
    
    args = parser.parse_args()
    file_path = Path(args.file)
    
    if not file_path.exists():
        print(f"Error: Target file path '{file_path}' does not exist.")
        sys.exit(1)
        
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            raw_content = f.read()
            
        processed_payload = sanitize_json_payload(raw_content)
        digests = compute_financial_digests(processed_payload, args.secret)
        
        print("--- UNIFORM FINANCIAL TRANSACTION SIGNATURES ---")
        print(f"Normalized Payload Data: {processed_payload}")
        print("-------------------------------------------------")
        print(f"HMAC-SHA256 Signature : {digests['hmac_sha256']}")
        print(f"HMAC-SHA512 Signature : {digests['hmac_sha512']}")
        print(f"MD5 Salted Hash        : {digests['md5_salt']}")
        print(f"Base64 Encoded Body    : {digests['base64_payload']}")
        print("-------------------------------------------------")
        
    except Exception as e:
        print(f"Critical execution error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()

