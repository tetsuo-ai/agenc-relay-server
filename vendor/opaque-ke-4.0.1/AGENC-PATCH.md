# Changes to opaque-ke 4.0.1

The source is the crates.io release of `opaque-ke` 4.0.1. Protocol bytes, algorithms, features and the crate version are
unchanged; the vectors in `agenc-relay-auth` prove it.

- Password-derived OPRF and KSF outputs are erased after `get_password_derived_key` has used them.
- The session key of the server's finish step is returned in a field that erases itself, cannot be copied and does not
  implement `Debug`.
- The private SIGMA-I module is compiled only with `ed25519` or `ecdsa`, the features that use it.
- The build for a browser names its `getrandom` dependency, which only switches on the random numbers of the page, so
  that it compiles without a warning.
