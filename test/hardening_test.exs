defmodule MalformedInputTest do
  use ExUnit.Case

  alias EllipticCurve.{PrivateKey, PublicKey, Signature}

  # Wrong tag, bad base64, empty input and a zero-length INTEGER.
  @badDer [<<0x31, 0x00>>, <<>>, <<0x30, 0x04, 0x02, 0x00, 0x02, 0x00>>]
  @badBase64 ["MQA=", "!!", ""]

  test "testSignatureFromBase64ReturnsError" do
    for input <- @badBase64 do
      assert {:error, _} = Signature.fromBase64(input)
    end
  end

  test "testSignatureFromDerReturnsError" do
    for input <- @badDer do
      assert {:error, _} = Signature.fromDer(input)
    end
  end

  test "testSignatureFromBase64WithRecoveryByteReturnsError" do
    for input <- @badBase64 do
      assert {:error, _} = Signature.fromBase64(input, recoveryByte: true)
    end
  end

  test "testPublicKeyFromDerReturnsError" do
    for input <- @badDer do
      assert {:error, _} = PublicKey.fromDer(input)
    end
  end

  test "testPublicKeyFromPemReturnsError" do
    for input <- @badBase64 do
      assert {:error, _} = PublicKey.fromPem(input)
    end
  end

  test "testPrivateKeyFromDerReturnsError" do
    for input <- @badDer do
      assert {:error, _} = PrivateKey.fromDer(input)
    end
  end

  test "testPrivateKeyFromPemReturnsError" do
    for input <- @badBase64 do
      assert {:error, _} = PrivateKey.fromPem(input)
    end
  end

  test "testParsersReturnExceptionStructs" do
    assert {:error, %{__exception__: true}} = Signature.fromBase64("!!")
    assert {:error, %{__exception__: true}} = Signature.fromBase64("MQA=")
  end
end

defmodule RecoveryIdTest do
  use ExUnit.Case

  alias EllipticCurve.{Curve, Ecdsa, Math, Point, PrivateKey}
  alias EllipticCurve.Curve.KnownCurves
  alias EllipticCurve.Utils.Integer, as: IntegerUtils

  defp negate(curve, point), do: %Point{x: point.x, y: curve."P" - point.y}

  # Q = inv(r) * (s*R - z*G), with R rebuilt from (r, recoveryId).
  defp recoverPoint(curve, signature, message) do
    n = curve."N"
    z = IntegerUtils.numberFromByteString(:crypto.hash(:sha256, message), Curve.nBitLength(curve))
    x = signature.r + Bitwise.bsr(signature.recoveryId, 1) * n
    y = Curve.y(curve, x, Bitwise.band(signature.recoveryId, 1) == 0)
    sR = Math.multiply(%Point{x: x, y: y}, signature.s, n, curve."A", curve."P")
    zG = Math.multiply(curve."G", z, n, curve."A", curve."P")
    diff = Math.add(sR, negate(curve, zG), curve."A", curve."P")

    Math.multiply(diff, Math.inv(signature.r, n), n, curve."A", curve."P")
  end

  test "testRecoveryIdRebuildsPublicKey" do
    for curve <- [KnownCurves.secp256k1(), KnownCurves.prime256v1()], i <- 1..100 do
      privateKey = PrivateKey.generate(nil, curve)
      publicKey = PrivateKey.getPublicKey(privateKey)
      message = "recovery #{i}"
      signature = Ecdsa.sign(message, privateKey)

      assert signature.s <= div(curve."N", 2)
      assert recoverPoint(curve, signature, message) == publicKey.point
    end
  end

  test "testRecoveryIdBothParitiesSeen" do
    curve = KnownCurves.secp256k1()
    privateKey = PrivateKey.generate(nil, curve)
    ids = for i <- 1..60, do: Ecdsa.sign("parity #{i}", privateKey).recoveryId

    assert Enum.sort(Enum.uniq(ids)) == [0, 1]
  end
end

defmodule CompressedKeyValidationTest do
  use ExUnit.Case

  alias EllipticCurve.{Curve, Math, PublicKey}
  alias EllipticCurve.Curve.KnownCurves
  alias EllipticCurve.Utils.Integer, as: IntegerUtils

  defp hex(x), do: x |> Integer.to_string(16) |> String.pad_leading(64, "0")

  defp nonResidueX(curve, x \\ 5) do
    ySquared = IntegerUtils.modulo(x * x * x + curve."A" * x + curve."B", curve."P")

    if IntegerUtils.modPow(ySquared, div(curve."P" - 1, 2), curve."P") == curve."P" - 1 do
      x
    else
      nonResidueX(curve, x + 1)
    end
  end

  test "testFromCompressedRejectsXAtOrAboveP" do
    for curve <- [KnownCurves.secp256k1(), KnownCurves.prime256v1()], x <- [curve."P", curve."P" + 5] do
      assert_raise RuntimeError, ~r/out of range/, fn ->
        PublicKey.fromCompressed("02" <> hex(x), curve)
      end
    end
  end

  test "testFromCompressedRejectsNonResidue" do
    for curve <- [KnownCurves.secp256k1(), KnownCurves.prime256v1()] do
      x = nonResidueX(curve)

      assert_raise RuntimeError, ~r/quadratic residue/, fn ->
        PublicKey.fromCompressed("03" <> hex(x), curve)
      end
    end
  end

  test "testSquareRootOfNonResidueTerminates" do
    # 13 = 1 mod 4 and 17 = 1 mod 4 take the Tonelli loop; 7 = 3 mod 4 the shortcut.
    for {value, prime} <- [{2, 13}, {3, 17}, {3, 7}] do
      assert_raise RuntimeError, ~r/quadratic residue/, fn -> Math.modularSquareRoot(value, prime) end
    end
  end

  test "testSquareRootOfResidue" do
    for prime <- [13, 17, 7, 1_000_000_007], value <- [1, 4, 9, 10] do
      residue = IntegerUtils.modulo(value * value, prime)
      root = Math.modularSquareRoot(residue, prime)

      assert IntegerUtils.modulo(root * root, prime) == residue
    end
  end

  test "testSquareRootOfMultiplesOfPrimeIsZero" do
    assert Math.modularSquareRoot(0, 13) == 0
    assert Math.modularSquareRoot(13, 13) == 0
  end

  test "testCurveYRaisesOffCurve" do
    curve = KnownCurves.secp256k1()

    assert_raise RuntimeError, fn -> Curve.y(curve, nonResidueX(curve), true) end
  end
end

defmodule Rfc6979VectorTest do
  use ExUnit.Case

  alias EllipticCurve.Curve.KnownCurves
  alias EllipticCurve.Utils.Integer, as: IntegerUtils

  @secret 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721

  # RFC 6979 A.2.5 (P-256), message "sample", empty extra entropy.
  @vectors [
    {:sha256, 0xA6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60},
    {:sha512, 0x5FA81C63109BADB88C1F367B47DA606DA28CAD69AA22C4FE6AD7DF73A7173AA5}
  ]

  defp nonce(hashfunc, extraEntropy) do
    curve = KnownCurves.prime256v1()
    state = IntegerUtils.rfc6979Init(:crypto.hash(hashfunc, "sample"), @secret, curve, hashfunc, extraEntropy)
    {k, _state} = IntegerUtils.rfc6979Next(state)
    k
  end

  test "testNonceMatchesRfcVectors" do
    for {hashfunc, expected} <- @vectors do
      assert nonce(hashfunc, <<>>) == expected
    end
  end

  test "testExtraEntropyChangesNonce" do
    for {hashfunc, expected} <- @vectors do
      refute nonce(hashfunc, <<1::256>>) == expected
    end
  end

  test "testAdvanceMovesBothKAndV" do
    curve = KnownCurves.prime256v1()
    {k, v, _bits, _n, _hash} = state = IntegerUtils.rfc6979Init("sample", @secret, curve, :sha256, <<>>)
    {k2, v2, _bits, _n, _hash} = IntegerUtils.rfc6979Advance(state)

    refute k2 == k
    refute v2 == v
  end

  test "testBlindedInverseMatchesInverse" do
    curve = KnownCurves.secp256k1()

    for _ <- 1..50 do
      x = IntegerUtils.between(1, curve."N" - 1)

      assert EllipticCurve.Math.blindedInv(x, curve."N") == EllipticCurve.Math.inv(x, curve."N")
    end
  end
end

defmodule SignatureRecoveryByteTest do
  use ExUnit.Case

  alias EllipticCurve.Signature

  @der <<0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x07>>

  test "testRecoveryByteRange" do
    for byte <- 27..30 do
      assert {:ok, %Signature{r: 5, s: 7, recoveryId: id}} = Signature.fromDer(<<byte>> <> @der, recoveryByte: true)
      assert id == byte - 27
    end
  end

  test "testRecoveryByteOutsideRangeIsRejected" do
    for byte <- [0, 26, 31, 255] do
      assert {:error, %RuntimeError{message: "recovery byte" <> _}} =
               Signature.fromDer(<<byte>> <> @der, recoveryByte: true)
    end
  end

  test "testRecoveryByteOutsideRangeRaisesInBangVariant" do
    assert_raise RuntimeError, ~r/recovery byte must be/, fn ->
      Signature.fromDer!(<<26>> <> @der, recoveryByte: true)
    end
  end
end

defmodule KnownCurvesValidationTest do
  use ExUnit.Case

  alias EllipticCurve.Curve.KnownCurves

  defp candidate(name, oid), do: %{KnownCurves.secp256k1() | name: name, oid: oid}

  test "testAddRejectsGeneratorOffCurve" do
    curve = candidate(:badGeneratorCurve, [1, 9, 9, 1])
    curve = %{curve | G: %{curve."G" | y: curve."G".y + 1}}

    assert_raise RuntimeError, ~r/not on the curve/, fn -> KnownCurves.add(curve) end
    assert_raise RuntimeError, ~r/Unknown curve/, fn -> KnownCurves.getByOid([1, 9, 9, 1]) end
  end

  test "testAddRejectsWrongOrder" do
    curve = candidate(:badOrderCurve, [1, 9, 9, 2])
    curve = %{curve | N: curve."N" - 2}

    assert_raise RuntimeError, ~r/point at infinity/, fn -> KnownCurves.add(curve) end
  end

  test "testAddRejectsMissingOid" do
    assert_raise RuntimeError, ~r/oid is missing/, fn -> KnownCurves.add(candidate(:noOidCurve, nil)) end
    assert_raise RuntimeError, ~r/oid is missing/, fn -> KnownCurves.add(candidate(:emptyOidCurve, [])) end
  end

  test "testAddRejectsDuplicateName" do
    KnownCurves.add(candidate(:duplicateNameCurve, [1, 9, 9, 3]))

    assert_raise RuntimeError, ~r/already registered/, fn ->
      KnownCurves.add(candidate(:duplicateNameCurve, [1, 9, 9, 4]))
    end

    assert_raise RuntimeError, ~r/Unknown curve/, fn -> KnownCurves.getByOid([1, 9, 9, 4]) end
  end

  test "testAddRejectsBuiltInName" do
    assert_raise RuntimeError, ~r/already registered/, fn ->
      KnownCurves.add(candidate(:prime256v1, [1, 9, 9, 5]))
    end
  end

  test "testAddAcceptsValidCurve" do
    KnownCurves.add(candidate(:validAddedCurve, [1, 9, 9, 6]))

    assert %{name: :validAddedCurve} = KnownCurves.getByOid([1, 9, 9, 6])
  end
end
