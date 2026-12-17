defmodule EllipticCurve do
  @moduledoc """
  Pure Elixir package used to generate and read private/public key pairs in PEM and DER formats,
  sign and verify messages using the Elliptic Curve Digital Signature Algorithm (ECDSA).

  Security features:
  - Hedged RFC 6979 nonces (deterministic derivation plus fresh random entropy)
  - Low-S signature normalization when signing (verification accepts both S values)
  - Public key on-curve validation
  - Fixed-length Montgomery ladder for secret scalars (fixed step count, not constant-time)
  - Hash truncation for oversized hashes
  - Extended Euclid for modular inverse (blinded for secret values)
  - Shamir's trick for fast verification
  - Tonelli-Shanks for modular square root

  Submodules:
  - Ecdsa: verifies and signs messages;
  - Signature: loads and dumps signatures;
  - PrivateKey: creates, loads and dumps private keys; also creates public keys from private keys;
  - PublicKey: loads and dumps public keys;
  """
end
