CK_MECHANISM gcm = { CKM_AES_GCM, &gcm_params, sizeof(gcm_params) };
CK_MECHANISM digest = { CKM_SHA256, NULL, 0 };
CK_KEY_TYPE kt = CKK_AES;
