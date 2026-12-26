# A certificate chain

The certificate of a relay with a public name, as an authority issues it:
ECDSA P-256, valid until the end of 2099.

- `root.pem`: the authority that a client trusts.
- `chain.pem`: the certificate of `relay.example`, then the one of the
  intermediate authority that issued it.
- `key.pem`: the private key of `relay.example`. It exists only here.
- `renewed.pem` and `renewed-key.pem`: another certificate of `relay.example`,
  which it has signed itself, and its key.

The files were made once with OpenSSL 3.5:

```sh
request() {
  openssl req -x509 -config /dev/null -nodes \
    -newkey EC -pkeyopt ec_paramgen_curve:P-256 \
    -not_before 20260101000000Z -not_after 20991231235959Z "$@"
}
authority="-addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign"
request $authority -subj "/CN=Test root" -keyout root.key -out root.pem
request $authority -subj "/CN=Test intermediate" -CA root.pem -CAkey root.key \
  -keyout intermediate.key -out intermediate.pem
request -addext basicConstraints=critical,CA:FALSE \
  -addext keyUsage=critical,digitalSignature -addext extendedKeyUsage=serverAuth \
  -addext subjectAltName=DNS:relay.example -subj "/CN=relay.example" \
  -CA intermediate.pem -CAkey intermediate.key -keyout key.pem -out leaf.pem
cat leaf.pem intermediate.pem > chain.pem
request -subj "/CN=relay.example" -keyout renewed-key.pem -out renewed.pem
```

The keys of the two authorities are not part of the test data.
