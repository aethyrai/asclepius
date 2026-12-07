resource "aws_kms_key" "data" {
  customer_master_key_spec = "SYMMETRIC_DEFAULT"
}
resource "aws_kms_key" "mac" {
  customer_master_key_spec = "HMAC_256"
}
resource "google_kms_crypto_key" "data" {
  version_template {
    algorithm = "GOOGLE_SYMMETRIC_ENCRYPTION"
  }
}
resource "aws_kms_key" "pq" {
  customer_master_key_spec = "ML_DSA_65"
}
