defmodule EllipticCurve.Ecdsa do
  @moduledoc """
  Used to sign and verify signatures using the Elliptic Curve Digital Signature Algorithm (ECDSA)

  Functions:
  - `sign()`
  - `verify?()`
  """

  alias EllipticCurve.Utils.Integer, as: IntegerUtils
  alias EllipticCurve.{Point, Signature, Math, Curve}
  alias EllipticCurve.Curve.KnownCurves

  import Bitwise

  @doc """
  Generates a message signature based on a private key.

  Uses hedged RFC 6979 nonces (deterministic derivation plus fresh random entropy), low-S normalization, and hash truncation.
  """
  def sign(message, privateKey, options \\ []) do
    %{hashfunc: hashfunc} = Enum.into(options, %{hashfunc: defaultHashfunc(privateKey.curve)})

    curveData = privateKey.curve
    byteMessage = :crypto.hash(hashfunc, message)
    numberMessage = IntegerUtils.numberFromByteString(byteMessage, Curve.nBitLength(curveData))

    state = IntegerUtils.rfc6979Init(byteMessage, privateKey.secret, curveData, hashfunc)

    {r, s, randSignPoint} = findValidRs(state, numberMessage, curveData, privateKey.secret)

    # Bit 0 is the parity of R.y, bit 1 says R.x overflowed the order (r = x - N).
    recoveryId = band(randSignPoint.y, 1) + if(randSignPoint.x >= curveData."N", do: 2, else: 0)

    # Low-S normalization; negating s negates R, which flips the parity of R.y.
    {s, recoveryId} =
      if s > div(curveData."N", 2) do
        {curveData."N" - s, bxor(recoveryId, 1)}
      else
        {s, recoveryId}
      end

    %Signature{r: r, s: s, recoveryId: recoveryId}
  end

  defp findValidRs(state, numberMessage, curveData, secret) do
    {randNum, newState} = IntegerUtils.rfc6979Next(state)

    randSignPoint = Math.multiply(curveData."G", randNum, curveData."N", curveData."A", curveData."P")
    r = IntegerUtils.modulo(randSignPoint.x, curveData."N")
    s = IntegerUtils.modulo(
      (numberMessage + r * secret) * Math.blindedInv(randNum, curveData."N"),
      curveData."N"
    )

    if r == 0 or s == 0 do
      findValidRs(IntegerUtils.rfc6979Advance(newState), numberMessage, curveData, secret)
    else
      {r, s, randSignPoint}
    end
  end

  @doc """
  Verifies a message signature based on a public key.

  Includes public key on-curve validation and uses Shamir's trick for fast verification.
  """
  def verify?(message, signature, publicKey, options \\ []) do
    %{hashfunc: hashfunc} = Enum.into(options, %{hashfunc: defaultHashfunc(publicKey.curve)})

    curveData = publicKey.curve
    byteMessage = :crypto.hash(hashfunc, message)
    numberMessage = IntegerUtils.numberFromByteString(byteMessage, Curve.nBitLength(curveData))

    r = signature.r
    s = signature.s

    cond do
      r < 1 or r > curveData."N" - 1 -> false
      s < 1 or s > curveData."N" - 1 -> false
      not Curve.contains?(curveData, publicKey.point) -> false
      true ->
        inv = Math.inv(s, curveData."N")

        v = Math.multiplyAndAdd(
          curveData."G",
          IntegerUtils.modulo(numberMessage * inv, curveData."N"),
          publicKey.point,
          IntegerUtils.modulo(r * inv, curveData."N"),
          curveData
        )

        if Point.isAtInfinity?(v) do
          false
        else
          IntegerUtils.modulo(v.x, curveData."N") == r
        end
    end
  end

  defp defaultHashfunc(%Curve{oid: oid}) do
    if oid == KnownCurves.secp384r1Oid(), do: :sha384, else: :sha256
  end
end
