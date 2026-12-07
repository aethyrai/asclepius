from cryptography.hazmat.primitives import hashes
signature = private_key.sign(image, ec.ECDSA(hashes.SHA256()))
