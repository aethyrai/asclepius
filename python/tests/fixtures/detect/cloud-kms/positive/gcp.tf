resource "google_kms_crypto_key" "signer" {
  name    = "signer"
  purpose = "ASYMMETRIC_SIGN"
  version_template {
    algorithm = "RSA_SIGN_PSS_2048_SHA256"
  }
}
