# xmip-core-authenticate-digest

Authenticate by HTTP Digest (RFC 7616), inward. A technology of [xmip-core-authenticate](https://github.com/xmip-io/xmip-core-authenticate).

- **Inward**, `DigestAuthenticator` verifies a response against the stored `HA1` for the realm and a nonce this node issued. The first gate reads the `username` parameter as a `username` claim, the whole parameter list riding as the `digest.response` proof. This gate takes `HA1` for that user, realm and algorithm from the capability's password store (`authenticate::store`), recomputes the response, compares in constant time, and only then spends the nonce count, so a replay is refused as one and a wrong response spends nothing. MD5 and SHA-256, plain or `-sess`, with `qop=auth`; `auth-int`, a hashed username and RFC 2069's response without `qop` are refused by name.
- **Outward**, nothing: no Xmip transport answers a Digest challenge.

The module declares its mechanism, `digest` (`mechanism()`). `xmip-service` does not link it (open problem 33).

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
