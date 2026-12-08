defmodule EllipticCurve.Curve.KnownCurves do
  @moduledoc """
  Describes the elliptic curves supported by the package.
  Supports dynamic curve registration via add/1 and lookup via getByOid/1.
  """

  alias EllipticCurve.{Curve, Math, Point}

  @secp256k1Oid [1, 3, 132, 0, 10]
  @prime256v1Oid [1, 2, 840, 10045, 3, 1, 7]
  @secp384r1Oid [1, 3, 132, 0, 34]

  @doc """
  Register a new curve (matching Python's curve.add()).

  Custom curves live in `:persistent_term`, so they outlive the process that
  registered them and lookups never go through a single process. Registering
  an oid triggers a node-wide GC pass, so register curves once at startup.
  A built-in curve's oid is refused: a registration must never change the
  parameters every key on the node is parsed with. A curve is refused too when
  its oid is missing, G is not on the curve, N*G is not the point at infinity,
  or its name is already taken by a built-in or registered curve.
  """
  def add(curve) do
    curve = Curve.withDerived(curve)
    validate!(curve)
    :persistent_term.put({__MODULE__, curve.oid}, curve)
  end

  @doc """
  Look up a curve by its OID list (matching Python's curve.getByOid()).
  """
  def getByOid(oid) do
    builtInByOid(oid) ||
      :persistent_term.get({__MODULE__, oid}, nil) ||
      raise("Unknown curve with oid #{inspect(oid)}")
  end

  @deprecated "Use getByOid/1"
  def getCurveByOid(oid) do
    getByOid(oid)
  end

  def getCurveByName(name) do
    case name do
      :secp256k1 -> secp256k1()
      :prime256v1 -> prime256v1()
      :secp384r1 -> secp384r1()
      name when is_binary(name) ->
        case name do
          "secp256k1" -> secp256k1()
          "prime256v1" -> prime256v1()
          "secp384r1" -> secp384r1()
          _ -> raise "Unknown curve: #{name}"
        end
      _ -> raise "Unknown curve: #{inspect(name)}"
    end
  end

  def secp256k1 do
    Curve.withDerived(%Curve{
      name: :secp256k1,
      A: 0x0000000000000000000000000000000000000000000000000000000000000000,
      B: 0x0000000000000000000000000000000000000000000000000000000000000007,
      P: 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
      N: 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
      G: %Point{
        x: 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
        y: 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
      },
      oid: @secp256k1Oid,
      # GLV endomorphism phi((x,y)) = (beta*x, y), equivalent to lambda*P.
      # Basis vectors from Gauss reduction; used to split a 256-bit scalar k
      # into two ~128-bit scalars (k1, k2) with k = k1 + k2*lambda (mod N).
      glvParams: %{
        beta: 0x7AE96A2B657C07106E64479EAC3434E99CF0497512F58995C1396C28719501EE,
        lambda: 0x5363AD4CC05C30E0A5261C028812645A122E22EA20816678DF02967C1B23BD72,
        a1: 0x3086D221A7D46BCDE86C90E49284EB15,
        b1: -0xE4437ED6010E88286F547FA90ABFE4C3,
        a2: 0x114CA50F7A8E2F3F657C1108D9D44CFD8,
        b2: 0x3086D221A7D46BCDE86C90E49284EB15
      }
    })
  end

  def prime256v1 do
    Curve.withDerived(%Curve{
      name: :prime256v1,
      nistName: "P-256",
      A: 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
      B: 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
      P: 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
      N: 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
      G: %Point{
        x: 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        y: 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
      },
      oid: @prime256v1Oid
    })
  end

  @doc false
  def secp384r1Oid, do: @secp384r1Oid

  def secp384r1 do
    Curve.withDerived(%Curve{
      name: :secp384r1,
      nistName: "P-384",
      A: 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFC,
      B: 0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
      P: 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF,
      N: 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
      G: %Point{
        x: 0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
        y: 0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F
      },
      oid: @secp384r1Oid
    })
  end

  defp validate!(curve) do
    if not is_list(curve.oid) or curve.oid == [], do: raise("Curve oid is missing")
    if builtInByOid(curve.oid), do: raise("Curve oid #{inspect(curve.oid)} is built in and cannot be replaced")
    if nameTaken?(curve.name), do: raise("Curve name #{inspect(curve.name)} is already registered")
    if not Curve.contains?(curve, curve."G"), do: raise("Curve generator is not on the curve")
    if not orderMatchesGenerator?(curve), do: raise("Curve generator times N is not the point at infinity")
  end

  defp nameTaken?(name) do
    registered = for {{__MODULE__, _oid}, %Curve{name: taken}} <- :persistent_term.get(), do: taken

    Enum.any?([:secp256k1, :prime256v1] ++ registered, &(to_string(&1) == to_string(name)))
  end

  # Math.multiply reduces its scalar mod N, so N*G is checked as (N-1)*G == -G.
  defp orderMatchesGenerator?(curve) do
    g = curve."G"
    point = Math.multiply(g, curve."N" - 1, curve."N", curve."A", curve."P")

    point.x == g.x and point.y == rem(curve."P" - g.y, curve."P")
  end

  defp builtInByOid(@secp256k1Oid), do: secp256k1()
  defp builtInByOid(@prime256v1Oid), do: prime256v1()
  defp builtInByOid(@secp384r1Oid), do: secp384r1()
  defp builtInByOid(_oid), do: nil
end
