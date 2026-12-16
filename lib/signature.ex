defmodule EllipticCurve.Signature do
  @moduledoc """
  Used to convert signature between struct (raw numbers r and s) and .der or .pem formats.

  Functions:
  - fromBase64()
  - fromBase64!()
  - fromDer()
  - fromDer!()
  - toBase64()
  - toDer()
  """

  alias __MODULE__, as: Signature
  alias EllipticCurve.Utils.{Der, Base64, BinaryAscii, Parse}

  @doc """
  Holds signature data. Is usually extracted from base64 strings.

  Parameters:
  - `:r` [integer]: first signature number;
  - `:s` [integer]: second signature number;
  - `:recoveryId` [integer]: recovery id for public key recovery (optional);
  """
  defstruct [:r, :s, :recoveryId]

  @doc """
  Converts a base 64 signature into the decoded struct format
  """
  def fromBase64(base64String, opts \\ []) do
    Parse.run(fn -> fromBase64!(base64String, opts) end)
  end

  def fromBase64!(base64String, opts \\ []) do
    recoveryByte = Keyword.get(opts, :recoveryByte, false)

    base64String
    |> Base64.decode()
    |> fromDer!(recoveryByte: recoveryByte)
  end

  @doc """
  Converts a der signature (raw binary) into the decoded struct format
  """
  def fromDer(der, opts \\ []) do
    Parse.run(fn -> fromDer!(der, opts) end)
  end

  def fromDer!(der, opts \\ []) do
    recoveryByte = Keyword.get(opts, :recoveryByte, false)

    {recoveryId, der} = splitRecoveryByte(der, recoveryByte)

    {rs, firstEmpty} = Der.removeSequence(der)

    if byte_size(firstEmpty) > 0 do
      raise "trailing junk after DER signature: " <> BinaryAscii.hexFromBinary(firstEmpty)
    end

    {r, rest} = Der.removeInteger(rs)
    {s, secondEmpty} = Der.removeInteger(rest)

    if byte_size(secondEmpty) > 0 do
      raise "trailing junk after DER numbers: " <> BinaryAscii.hexFromBinary(secondEmpty)
    end

    %Signature{r: r, s: s, recoveryId: recoveryId}
  end

  @doc """
  Converts a signature in decoded struct format into a base 64 string
  """
  def toBase64(signature, opts \\ []) do
    signature
    |> toDer(opts)
    |> Base64.encode()
  end

  @doc """
  Converts a signature in decoded struct format into der format (raw binary)
  """
  def toDer(signature, opts \\ []) do
    withRecoveryId = Keyword.get(opts, :withRecoveryId, false)

    encodedSequence = Der.encodeSequence([
      Der.encodeInteger(signature.r),
      Der.encodeInteger(signature.s)
    ])

    if withRecoveryId do
      <<27 + recoveryId!(signature)>> <> encodedSequence
    else
      encodedSequence
    end
  end

  defp splitRecoveryByte(der, recoveryByte) when recoveryByte in [nil, false], do: {nil, der}

  defp splitRecoveryByte(<<firstByte, rest::binary>>, _recoveryByte) when firstByte in 27..30,
    do: {firstByte - 27, rest}

  defp splitRecoveryByte(<<firstByte, _rest::binary>>, _recoveryByte),
    do: raise("recovery byte must be in 27..30, got #{firstByte}")

  defp splitRecoveryByte(_der, _recoveryByte), do: raise("missing recovery byte before DER signature")

  defp recoveryId!(%Signature{recoveryId: nil}) do
    raise "signature has no recoveryId: parse it with recoveryByte: true or create it with Ecdsa.sign"
  end

  defp recoveryId!(%Signature{recoveryId: recoveryId}), do: recoveryId
end
