import json
import hashlib
import base64
import time
import secrets
from jwcrypto import jwk, jwt

# --- 1. SETUP: IDENTITY & HELPERS ---

def generate_did_key():
    """Generates a simple DID (Decentralized Identifier) and private key."""
    key = jwk.JWK.generate(kty='OKP', crv='Ed25519')
    # In a real app, you'd convert this to a 'did:key' string format.
    # For this example, we just use the key object acting as the DID controller.
    did = f"did:example:{key.thumbprint()}"
    return did, key

def hash_claim(salt, value):
    """Hashes a salt + value to create a digest for the SD-JWT."""
    # SD-JWT spec usually uses SHA-256
    data = f"{salt}{json.dumps(value)}".encode('utf-8')
    digest = hashlib.sha256(data).digest()
    return base64.urlsafe_b64encode(digest).decode('utf-8').rstrip('=')

class RevocationRegistry:
    """A mock 'Status List' to handle revocation."""
    def __init__(self):
        self.revoked_ids = set()

    def revoke(self, credential_id):
        self.revoked_ids.add(credential_id)

    def is_revoked(self, credential_id):
        return credential_id in self.revoked_ids

# --- 2. ISSUER LOGIC (Creating the Credential) ---

def issue_sd_jwt_credential(issuer_did, issuer_key, subject_data, revocation_registry):
    """
    Creates a credential where every field is 'selectively disclosable'.
    """
    
    # 1. Create Disclosures (Salt + Value)
    disclosures = {}
    sd_digests = {}
    
    for key, value in subject_data.items():
        salt = secrets.token_urlsafe(16)
        
        # The disclosure is what the user holds privately: [salt, value]
        # We store it as a string to easily pass around later
        disclosure_object = [salt, value]
        disclosure_str = json.dumps(disclosure_object)
        disclosures[key] = disclosure_str
        
        # The digest is what goes into the signed JWT
        digest = hash_claim(salt, value)
        sd_digests[key] = digest

    # 2. Construct the Payload
    credential_id = secrets.token_hex(8)
    payload = {
        "iss": issuer_did,
        "jti": credential_id,  # Unique ID for revocation tracking
        "iat": int(time.time()),
        "exp": int(time.time()) + 3600, # Expires in 1 hour
        "_sd": sd_digests, # The map of field names to hashes
        "status_list": {
            "url": "https://example.com/revocation-registry",
            "type": "TokenStatusList"
        }
    }

    # 3. Sign the JWT
    token = jwt.JWT(header={"alg": "EdDSA", "typ": "vc+sd-jwt"}, claims=payload)
    token.make_signed_token(issuer_key)
    signed_jwt = token.serialize()

    return {
        "credential": signed_jwt,
        "disclosures": disclosures, # The User keeps these secure!
        "credential_id": credential_id
    }

# --- 3. HOLDER LOGIC (Sharing Specific Data) ---

def create_presentation(wallet_data, fields_to_reveal):
    """
    The user chooses which fields to share.
    """
    print(f"\n[User Action] Generating presentation for: {fields_to_reveal}")
    
    presentation = {
        "credential": wallet_data["credential"],
        "revealed_disclosures": {}
    }

    # Only attach the "keys" (disclosures) for the requested fields
    for field in fields_to_reveal:
        if field in wallet_data["disclosures"]:
            presentation["revealed_disclosures"][field] = wallet_data["disclosures"][field]
        else:
            print(f"Warning: Field '{field}' not found in credential.")
            
    return presentation

# --- 4. VERIFIER LOGIC (Checking Access) ---

def verify_presentation(presentation, issuer_pub_key, revocation_registry):
    """
    Verifies the signature, checks hashes, and checks revocation status.
    """
    print("\n[Verifier] Verifying presentation...")
    
    try:
        # 1. Verify the JWT Signature
        token = jwt.JWT(key=issuer_pub_key, jwt=presentation["credential"])
        claims = json.loads(token.claims)
        
        # 2. Check Revocation
        credential_id = claims["jti"]
        if revocation_registry.is_revoked(credential_id):
            raise Exception("Credential has been REVOKED by the issuer.")

        # 3. Verify Disclosed Fields
        verified_data = {}
        stored_digests = claims["_sd"]
        
        for field, disclosure_str in presentation["revealed_disclosures"].items():
            # Parse the disclosure [salt, value]
            salt, value = json.loads(disclosure_str)
            
            # Re-hash it
            recalculated_digest = hash_claim(salt, value)
            
            # Compare with the signed digest in the JWT
            if stored_digests.get(field) == recalculated_digest:
                verified_data[field] = value
            else:
                raise Exception(f"Hash mismatch for field: {field}")

        print("✔ Signature Valid")
        print("✔ Revocation Check Passed")
        print(f"✔ Verified Data: {verified_data}")
        return True

    except Exception as e:
        print(f"❌ Verification Failed: {e}")
        return False

# --- MAIN EXECUTION FLOW ---

if __name__ == "__main__":
    # 1. Setup Identities
    issuer_did, issuer_key = generate_did_key()
    registry = RevocationRegistry()

    # 2. Define PII Data (Private)
    my_pii = {
        "name": "Alice Smith",
        "email": "alice@example.com",
        "credit_score": 750,
        "ssn": "000-00-0000"
    }

    # 3. Issue Credential
    print("--- Issuing Credential ---")
    wallet_entry = issue_sd_jwt_credential(issuer_did, issuer_key, my_pii, registry)
    print("Credential issued. Encrypted fields hidden in signature.")

    # 4. Scenario A: Sharing generic info (Name only)
    # Note: We do NOT share SSN or Credit Score
    presentation_a = create_presentation(wallet_entry, fields_to_reveal=["name"])
    verify_presentation(presentation_a, issuer_key, registry)

    # 5. Scenario B: Sharing sensitive info (Credit Score)
    presentation_b = create_presentation(wallet_entry, fields_to_reveal=["credit_score"])
    verify_presentation(presentation_b, issuer_key, registry)

    # 6. Scenario C: Revocation
    # The user tries to use the credential again, but the issuer has revoked it.
    print("\n--- Revoking Credential ---")
    registry.revoke(wallet_entry["credential_id"])
    
    presentation_c = create_presentation(wallet_entry, fields_to_reveal=["name"])
    verify_presentation(presentation_c, issuer_key, registry)
