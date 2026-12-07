openssl smime -sign -in msg.txt -signer cert.pem -inkey key.pem -out msg.p7s
openssl cms -binary -sign -in msg.txt -signer cert.pem -out msg.cms
