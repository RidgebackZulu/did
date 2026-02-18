import asyncio
import json
import didkit

async def main():
    # Generate keypair
    jwk = didkit.generate_ed25519_key()
    print("Generated JWK:")
    print(json.loads(jwk))

    # Derive DID and verification method
    did = didkit.key_to_did("key", jwk)
    print("\nDID:", did)

    verification_method = didkit.key_to_verification_method("key", jwk)
    print("Verification Method:", verification_method)

    # Unsigned credential with selective PII
    credential = {
        "@context": ["https://www.w3.org/2018/credentials/v1"],
        "id": "http://example.org/credentials/123",
        "type": ["VerifiableCredential"],
        "issuer": did,
        "issuanceDate": "2025-12-27T00:00:00Z",
        "credentialSubject": {
            "id": "did:example:subject123",  # Subject/holder DID
            "name": "Alice Example",
            "email": "alice@example.com"
        }
    }
    print("\nUnsigned Credential:")
    print(json.dumps(credential, indent=2))

    # Options must be a dict and dumped OUTSIDE any await that could overwrite it
    issue_options = {
        "proofPurpose": "assertionMethod",
        "verificationMethod": verification_method
    }
    options_json = json.dumps(issue_options)  # Dump once, early

    # Issue the signed VC
    signed_vc = await didkit.issue_credential(
        json.dumps(credential),
        options_json,
        jwk
    )
    print("\nSigned Verifiable Credential:")
    print(json.dumps(json.loads(signed_vc), indent=2))

    # Verify it
    verify_result = await didkit.verify_credential(signed_vc, options_json)
    verify_json = json.loads(verify_result)
    if verify_json.get("errors"):
        print("\nVerification FAILED:", verify_json["errors"])
    else:
        print("\nVerification SUCCESSFUL!")

    print("\nRevocation note:")
    print("- With did:key, revoke by rotating to a new key/DID or deleting the private key.")
    print("- Stop sharing the VC, and configure verifiers to reject known-revoked IDs.")

# Run the async main
asyncio.run(main())
