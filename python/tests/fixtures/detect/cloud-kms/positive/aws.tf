resource "aws_kms_key" "signing" {
  description              = "release signing key"
  customer_master_key_spec = "RSA_4096"
  key_usage                = "SIGN_VERIFY"
}
