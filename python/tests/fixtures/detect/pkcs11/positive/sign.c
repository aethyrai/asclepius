CK_MECHANISM mech = { CKM_RSA_PKCS_PSS, &params, sizeof(params) };
CK_MECHANISM wrap = { CKM_RSA_PKCS_OAEP, &oaep, sizeof(oaep) };
CK_MECHANISM plain = { CKM_RSA_PKCS, NULL, 0 };
CK_MECHANISM ec = { CKM_ECDSA, NULL, 0 };
CK_MECHANISM derive = { CKM_ECDH1_DERIVE, &ecdh, sizeof(ecdh) };
CK_MECHANISM dh = { CKM_DH_PKCS_DERIVE, &pub, len };
