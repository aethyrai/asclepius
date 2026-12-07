package identity
import "crypto/ecdsa"
var curve = elliptic.P256()
key, _ := ecdsa.GenerateKey(curve, rand.Reader)
