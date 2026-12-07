shared = ML_KEM_768.encaps(peer_public_key)
signature = ML_DSA_65.sign(secret_key, transcript)
