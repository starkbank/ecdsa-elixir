# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and this project adheres to the following versioning pattern:

Given a version number MAJOR.MINOR.PATCH, increment:

- MAJOR version when **breaking changes** are introduced;
- MINOR version when **backwards compatible changes** are introduced;
- PATCH version when backwards compatible bug **fixes** are implemented.


## [Unreleased]

## [2.0.0] - 2026-12-17
### Added
- secp384r1 (P-384) curve, signing and verifying with SHA-384 by default
- hedged RFC 6979 nonces (deterministic derivation plus fresh random entropy) and low-S signatures when signing, with hash truncation for hashes larger than the curve order
- signature recovery id (`Ecdsa.sign` sets it, bit 1 when R.x >= N) and the `recoveryByte` option of `Signature.fromBase64/fromDer` and `withRecoveryId` option of `toDer/toBase64`; the recovery byte is accepted only in 27..30
- `KnownCurves.add/1` registers custom curves in `:persistent_term` after validating oid, generator on the curve, N*G at infinity and a unique name; `KnownCurves.getByOid/1` looks them up
- compressed public keys: `PublicKey.toCompressed/1` and `fromCompressed/2`, with 0 <= x < P and on-curve checks
- non-bang parsers (`fromBase64`, `fromDer`, `fromPem`, `fromString`) return `{:error, exception}` for any malformed input
- minimum Erlang/OTP documented as 22.1 (`:crypto.mac/4`, `:persistent_term`)
### Changed
- a hand-built `%Curve{}` carrying the secp384r1 OID now defaults to SHA-384 instead of SHA-256; pass `hashfunc: :sha256` to keep the previous default. Built-in OIDs (secp256k1, prime256v1, secp384r1) are refused by `KnownCurves.add/1`
- fixed-length Montgomery ladder for secret scalars (nonces, private keys); GLV endomorphism on secp256k1 and Shamir's trick with Joint Sparse Form for verification
- extended Euclid modular inverse, blinded with a random factor for the nonce and the ladder result
- `getCurveByOid/1` is deprecated in favor of `getByOid/1`
- DER parser raises instead of throwing; internal functions renamed to camelCase; `import Bitwise` replaces `use Bitwise`
### Security
- `Math.modularSquareRoot` raises on a non-residue instead of looping forever or returning an off-curve point
- retry after r = 0 or s = 0 advances both K and V (RFC 6979 3.2 h.3)
- low-S is emitted when signing; verification accepts both S values

## [1.1.0] - 2021-11-10
### Fixed
- point at infinity verification in signature and public key
- missing :crypto Erlang application reference to mix.exs
### Changed
- internal files and modules structure
- internal .Data structs to be integrated into the respective modules

## [1.0.1] - 2021-11-04
### Fixed
- signature r and s range check

## [1.0.0] - 2020-04-14
### Added
- first official version
