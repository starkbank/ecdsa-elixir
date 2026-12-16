defmodule P384Test do
  use ExUnit.Case

  alias EllipticCurve.{Curve, Ecdsa, Math, Point, PrivateKey, PublicKey, Signature}
  alias EllipticCurve.Curve.KnownCurves
  alias EllipticCurve.Utils.Integer, as: IntegerUtils

  @rfcX 0x6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D896D5724E4C70A825F872C9EA60D2EDF5
  @rfcUx 0xEC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13
  @rfcUy 0x8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720
  @sampleR 0x94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C81A648152E44ACF96E36DD1E80FABE46
  @sampleS 0x99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94FA329C145786E679E7B82C71A38628AC8
  @testR 0x8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB0542A7F0812998DA8F1DD3CA3CF023DB
  @testS 0xDDD0760448D42D8A43AF45AF836FCE4DE8BE06B485E9B61B827C2F13173923E06A739F040649A667BF3B828246BAA5A5

  defp read(name), do: File.read!("test/" <> name)

  defp privateKey, do: PrivateKey.fromPem!(read("p384PrivateKey.pem"))

  defp publicKey, do: PublicKey.fromPem!(read("p384PublicKey.pem"))

  defp derSignature(name), do: Signature.fromDer!(read(name))

  test "testOpensslSignatureDefaultHash" do
    assert Ecdsa.verify?(read("message.txt"), derSignature("p384SignatureDer.txt"), publicKey())
  end

  test "testOpensslSha512Signature" do
    signature = derSignature("p384Sha512SignatureDer.txt")
    assert Ecdsa.verify?(read("message.txt"), signature, publicKey(), hashfunc: :sha512)
  end

  test "testPrivateKeyPem" do
    key = privateKey()
    der = PrivateKey.toDer(key)
    assert key.curve.name == :secp384r1
    assert byte_size(der) == 167
    assert binary_part(der, 0, 2) == <<0x30, 0x81>>
    assert PrivateKey.fromPem!(PrivateKey.toPem(key)).secret == key.secret
  end

  test "testDerivedPublicKey" do
    assert PrivateKey.getPublicKey(privateKey()).point == publicKey().point
  end

  test "testRoundTrip" do
    message = read("message.txt")
    signature = Ecdsa.sign(message, privateKey())
    assert signature.s <= div(KnownCurves.secp384r1()."N", 2)
    assert Ecdsa.verify?(message, signature, publicKey())
    <<first, rest::binary>> = message
    changed = <<:erlang.bxor(first, 1), rest::binary>>
    refute Ecdsa.verify?(changed, signature, publicKey())
  end

  test "testDefaultIsSha384" do
    message = read("message.txt")
    signature = Ecdsa.sign(message, privateKey())
    assert Ecdsa.verify?(message, signature, publicKey(), hashfunc: :sha384)
    refute Ecdsa.verify?(message, signature, publicKey(), hashfunc: :sha256)
  end

  test "testExplicitSha256" do
    message = read("message.txt")
    signature = Ecdsa.sign(message, privateKey(), hashfunc: :sha256)
    assert Ecdsa.verify?(message, signature, publicKey(), hashfunc: :sha256)
  end

  test "testRfc6979Vectors" do
    key = PrivateKey.generate(@rfcX, :secp384r1)
    assert PrivateKey.getPublicKey(key).point == %Point{x: @rfcUx, y: @rfcUy}
    pub = PrivateKey.getPublicKey(key)

    assert Ecdsa.verify?("sample", %Signature{r: @sampleR, s: @sampleS}, pub)
    assert Ecdsa.verify?("test", %Signature{r: @testR, s: @testS}, pub)
    refute Ecdsa.verify?("sample", %Signature{r: @sampleR, s: @sampleS + 1}, pub)
    refute Ecdsa.verify?("test", %Signature{r: @testR, s: @testS + 1}, pub)
  end

  test "testCompressedKey" do
    pub = publicKey()
    assert PublicKey.fromCompressed(PublicKey.toCompressed(pub), :secp384r1) == pub
  end

  test "testCrossCurveVerifyReturnsFalse" do
    message = read("message.txt")
    k1Key = PublicKey.fromPem!(read("publicKey.pem"))
    p256Key = PublicKey.fromPem!(read("p256PublicKey.pem"))

    refute Ecdsa.verify?(message, derSignature("p384SignatureDer.txt"), k1Key)
    refute Ecdsa.verify?(message, derSignature("signatureDer.txt"), publicKey())
    refute Ecdsa.verify?(message, derSignature("p256SignatureDer.txt"), publicKey())
    assert Ecdsa.verify?(message, derSignature("p256SignatureDer.txt"), p256Key)
  end

  test "testOutOfRangeScalars" do
    n = KnownCurves.secp384r1()."N"
    valid = derSignature("p384SignatureDer.txt")

    for signature <- [
          %Signature{r: 0, s: valid.s},
          %Signature{r: valid.r, s: 0},
          %Signature{r: n, s: valid.s},
          %Signature{r: valid.r, s: n}
        ] do
      refute Ecdsa.verify?("message", signature, publicKey())
    end
  end

  test "testInvalidPoints" do
    curve = KnownCurves.secp384r1()
    badPoint = %Point{x: curve."G".x, y: curve."G".y + 1}
    badString = PublicKey.toString(%PublicKey{point: badPoint, curve: curve})
    {:error, error} = PublicKey.fromString(badString, :secp384r1)
    assert error.message =~ "is not valid for curve"

    body = String.replace(read("p384PublicKey.pem"), ~r/-----[A-Z ]+-----|\s/, "")
    der = Base.decode64!(body)
    k1Oid = <<0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x0A>>
    p384Oid = <<0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22>>
    [head, tail] = :binary.split(der, p384Oid)
    {:error, error} = PublicKey.fromDer(head <> k1Oid <> tail)
    assert error.message =~ "is not valid for curve"
  end

  test "testDerLengthClasses" do
    message = read("message.txt")

    names = [
      "p384SignatureDer.txt",
      "p384SignatureDer101.txt",
      "p384SignatureDer102.txt",
      "p384SignatureDer103.txt"
    ]

    for name <- names do
      der = read(name)
      signature = Signature.fromDer!(der)
      assert Ecdsa.verify?(message, signature, publicKey())
      assert Signature.toDer(signature) == der
    end
  end

  test "testSecp256k1AndPrime256v1DefaultsStaySha256" do
    for curve <- [:secp256k1, :prime256v1] do
      key = PrivateKey.generate(nil, curve)
      pub = PrivateKey.getPublicKey(key)
      signature = Ecdsa.sign("message", key)
      assert Ecdsa.verify?("message", signature, pub, hashfunc: :sha256)
      assert Ecdsa.verify?("message", signature, pub)
    end
  end

  test "testNonceAndKeyWidth" do
    n = KnownCurves.secp384r1()."N"

    for _ <- 1..16 do
      key = PrivateKey.generate(nil, :secp384r1)
      signature = Ecdsa.sign("message", key)
      z = IntegerUtils.numberFromByteString(:crypto.hash(:sha384, "message"))
      k = IntegerUtils.modulo(Math.inv(signature.s, n) * (z + signature.r * key.secret), n)
      assert min(IntegerUtils.bitLength(k), IntegerUtils.bitLength(n - k)) >= 320
    end

    keys = for _ <- 1..16, do: PrivateKey.generate(nil, :secp384r1)
    assert Enum.any?(keys, fn key -> IntegerUtils.bitLength(key.secret) > 256 end)
  end

  test "testHedgedSignaturesDiffer" do
    assert Ecdsa.sign("message", privateKey()) != Ecdsa.sign("message", privateKey())
  end

  test "testLookup" do
    curve = KnownCurves.getByOid([1, 3, 132, 0, 34])
    assert curve.name == :secp384r1
    assert curve.nistName == "P-384"
    assert KnownCurves.getCurveByName(:secp384r1) == curve
    assert KnownCurves.getCurveByName("secp384r1") == curve
  end

  test "testPrime256v1" do
    key = PrivateKey.fromPem!(read("p256PrivateKey.pem"))
    pub = PublicKey.fromPem!(read("p256PublicKey.pem"))
    message = read("message.txt")

    assert key.curve.name == :prime256v1
    assert PrivateKey.getPublicKey(key).point == pub.point
    assert Ecdsa.verify?(message, derSignature("p256SignatureDer.txt"), pub)
    assert PrivateKey.fromPem!(PrivateKey.toPem(key)).secret == key.secret

    fresh = PrivateKey.generate(nil, :prime256v1)
    assert Ecdsa.verify?(message, Ecdsa.sign(message, fresh), PrivateKey.getPublicKey(fresh))
  end

  test "testFreshCurveWithSecp384r1OidDefaultsToSha384" do
    known = KnownCurves.secp384r1()
    curve = %Curve{
      A: known."A",
      B: known."B",
      P: known."P",
      N: known."N",
      G: known."G",
      name: :unregisteredP384,
      oid: [1, 3, 132, 0, 34]
    }
    key = PrivateKey.generate(nil, curve)
    pub = PrivateKey.getPublicKey(key)
    signature = Ecdsa.sign("message", key)

    assert Ecdsa.verify?("message", signature, pub, hashfunc: :sha384)
    refute Ecdsa.verify?("message", signature, pub, hashfunc: :sha256)
    assert Ecdsa.verify?("message", signature, pub)
  end

  test "testCurveWithoutOidKeepsSha256" do
    known = KnownCurves.secp256k1()
    curve = %Curve{
      A: known."A",
      B: known."B",
      P: known."P",
      N: known."N",
      G: known."G",
      name: :noOid,
      oid: nil
    }
    key = PrivateKey.generate(nil, curve)
    pub = PrivateKey.getPublicKey(key)
    signature = Ecdsa.sign("message", key)

    assert Ecdsa.verify?("message", signature, pub)
    assert Ecdsa.verify?("message", signature, pub, hashfunc: :sha256)
  end

  test "testLadderStepCountIsFixed" do
    curve = KnownCurves.secp384r1()
    n = curve."N"
    scalars = [1, 2, :erlang.bsl(1, 256), :erlang.bsl(1, 383), n - 1] ++ Enum.map(1..8, fn _ -> IntegerUtils.between(1, n - 1) end)

    counts =
      for k <- scalars do
        steps(curve, k)
      end

    assert Enum.uniq(counts) == [Curve.nBitLength(curve) + 1]
  end

  # The ladder is private, so count its steps through local-call tracing of
  # jacobianDouble: every step doubles exactly once, whatever the scalar bit.
  defp steps(curve, k) do
    Code.ensure_loaded(Math)
    tracer = spawn_link(fn -> countTraceCalls(0) end)

    :erlang.trace_pattern({Math, :jacobianDouble, 3}, true, [:local])
    :erlang.trace(self(), true, [:call, {:tracer, tracer}])

    try do
      Math.multiply(curve."G", k, curve."N", curve."A", curve."P")
    after
      :erlang.trace(self(), false, [:call])
      :erlang.trace_pattern({Math, :jacobianDouble, 3}, false, [:local])
    end

    ref = :erlang.trace_delivered(self())

    receive do
      {:trace_delivered, _, ^ref} -> :ok
    end

    send(tracer, {:count, self()})

    receive do
      {:count, count} -> count
    end
  end

  defp countTraceCalls(count) do
    receive do
      {:trace, _pid, :call, _mfa} -> countTraceCalls(count + 1)
      {:count, caller} -> send(caller, {:count, count})
    end
  end

  test "testLadderMatchesOpenssl" do
    curve = KnownCurves.secp384r1()
    n = curve."N"

    for k <- [1, 2, :erlang.bsl(1, 383), n - 1] ++ Enum.map(1..8, fn _ -> IntegerUtils.between(1, n - 1) end) do
      {<<4, x::binary-size(48), y::binary-size(48)>>, _} = :crypto.generate_key(:ecdh, :secp384r1, <<k::384>>)
      expected = %Point{x: :binary.decode_unsigned(x), y: :binary.decode_unsigned(y)}

      assert Math.multiply(curve."G", k, n, curve."A", curve."P") == expected
      assert PrivateKey.getPublicKey(PrivateKey.generate(k, curve)).point == expected
    end
  end

  test "testAddRefusesSecp384r1Oid" do
    known = KnownCurves.secp384r1()
    curve = %Curve{
      A: known."A",
      B: known."B",
      P: known."P",
      N: known."N",
      G: known."G",
      name: :clonedP384,
      oid: [1, 3, 132, 0, 34]
    }

    assert_raise RuntimeError, ~r/built in/, fn -> KnownCurves.add(curve) end
  end

  test "testMalformedPrivateKeyDerReturnsError" do
    der = PrivateKey.toDer(privateKey())
    assert <<0x30, 0x81, _length, _rest::binary>> = der

    for truncated <- [<<0x30>>, <<0x30, 0x81>>, binary_part(der, 0, 2 + 1), binary_part(der, 0, byte_size(der) - 1)] do
      assert {:error, _} = PrivateKey.fromDer(truncated)
    end
  end

  test "testCompressedNonResidueXReturnsError" do
    curve = KnownCurves.secp384r1()
    x = nonResidueX(curve)
    hex = x |> Integer.to_string(16) |> String.pad_leading(96, "0")

    assert_raise RuntimeError, ~r/quadratic residue/, fn ->
      PublicKey.fromCompressed("03" <> hex, :secp384r1)
    end
  end

  defp nonResidueX(curve, x \\ 5) do
    ySquared = IntegerUtils.modulo(x * x * x + curve."A" * x + curve."B", curve."P")

    if IntegerUtils.modPow(ySquared, div(curve."P" - 1, 2), curve."P") == curve."P" - 1 do
      x
    else
      nonResidueX(curve, x + 1)
    end
  end
end
