defmodule SignatureWithRecoveryIdTest do
  use ExUnit.Case

  alias EllipticCurve.{PrivateKey, Ecdsa, Signature}

  test "testDerConversion" do
    privateKey = PrivateKey.generate()
    message = "This is a text message"

    signature1 = Ecdsa.sign(message, privateKey)

    der = Signature.toDer(signature1, withRecoveryId: true)
    {:ok, signature2} = Signature.fromDer(der, recoveryByte: true)

    assert signature1.r == signature2.r
    assert signature1.s == signature2.s
    assert signature1.recoveryId == signature2.recoveryId
  end

  test "testBase64Conversion" do
    privateKey = PrivateKey.generate()
    message = "This is a text message"

    signature1 = Ecdsa.sign(message, privateKey)

    base64 = Signature.toBase64(signature1, withRecoveryId: true)

    {:ok, signature2} = Signature.fromBase64(base64, recoveryByte: true)

    assert signature1.r == signature2.r
    assert signature1.s == signature2.s
    assert signature1.recoveryId == signature2.recoveryId
  end

  test "testEmptyDerWithRecoveryByteReturnsError" do
    assert {:error, %RuntimeError{message: "missing recovery byte" <> _}} = Signature.fromDer(<<>>, recoveryByte: true)
  end

  test "testEmptyBase64WithRecoveryByteReturnsError" do
    assert {:error, %RuntimeError{message: "missing recovery byte" <> _}} = Signature.fromBase64("", recoveryByte: true)
  end

  test "testEmptyDerWithRecoveryByteRaises" do
    assert_raise RuntimeError, ~r/missing recovery byte/, fn ->
      Signature.fromDer!(<<>>, recoveryByte: true)
    end

    assert_raise RuntimeError, ~r/missing recovery byte/, fn ->
      Signature.fromBase64!("", recoveryByte: true)
    end
  end

  test "testToDerWithoutRecoveryIdRaises" do
    signature = Ecdsa.sign("This is a text message", PrivateKey.generate())
    {:ok, parsed} = signature |> Signature.toDer() |> Signature.fromDer()

    assert parsed.recoveryId == nil

    assert_raise RuntimeError, ~r/signature has no recoveryId/, fn ->
      Signature.toDer(parsed, withRecoveryId: true)
    end

    assert_raise RuntimeError, ~r/signature has no recoveryId/, fn ->
      Signature.toBase64(parsed, withRecoveryId: true)
    end
  end

  test "testToDerWithoutRecoveryIdFlagIgnoresMissingId" do
    signature = Ecdsa.sign("This is a text message", PrivateKey.generate())
    {:ok, parsed} = signature |> Signature.toDer() |> Signature.fromDer()

    assert Signature.toDer(parsed) == Signature.toDer(signature)
  end
end
