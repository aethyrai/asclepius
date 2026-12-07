from cryptography.hazmat.primitives.serialization import pkcs7

signed = pkcs7.PKCS7SignatureBuilder().set_data(data).add_signer(cert, key, hashes.SHA256()).sign(enc, opts)
