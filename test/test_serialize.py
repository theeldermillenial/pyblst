"""Uncompressed points: ``serialize`` / ``deserialize`` against cardano-crypto-class.

cardano-node 11.2.4 links blst v0.3.15 (commit 6d960cd0) through
cardano-crypto-class (cardano-base c42ce806). Its ``blsDeserialize``
(``Cardano.Crypto.EllipticCurve.BLS12_381.Internal``, Internal.hs:965-979) is:

* a length other than 96 bytes (G1) or 192 bytes (G2) is ``BLST_BAD_ENCODING``,
  without calling blst;
* otherwise the error of ``blst_p{1,2}_deserialize`` when it is not
  ``BLST_SUCCESS``;
* otherwise ``BLST_POINT_NOT_IN_GROUP`` when ``blsInGroup`` fails.

pyblst reports a ``BLSTError`` as ``ValueError("blst error Blst(<code>)")``,
the same convention ``uncompress`` uses. The bytes go to blst unchanged, as in
Haskell, so blst's own encoding rules (compression bit, infinity bit, field
elements >= p) give the same verdicts in both.
"""

import pathlib
import re

import pytest

import pyblst

# cardano-base c42ce806,
# cardano-crypto-class/bls12-381-test-vectors/test_vectors/serde_test_vectors
# (Apache-2.0, Copyright Input Output Global and contributors). The order and
# the expected verdicts are testVectorSerDe in
# cardano-crypto-class/testlib/Test/Crypto/EllipticCurve.hs:312-364.
SERDE_VECTORS = [
    # g1UncompNotOnCurve
    "16b8f1d20fe2c13c6248d3d73d4d66d9c8587ac68a7976a3bbb8b5808320607400dbdb1918e3d3b90cfc38c4ddfade990a213d208fbf7898334f4deed7e5830fd266751315435ae19bb94f4d3dc92652f243dd1f96f3595ab473d2356d8fa8f6",
    # g1CompNotOnCurve
    "864cc4f64b12ca99ecdd1962572e6add609d9c619aab678b3fc298bc2f0f81feb4f0d3ebad7e850a8bcb52ca467e649d",
    # g1CompNotInGroup
    "9483141c933166b61990a706aca07f467d22bc34c6552f5bba91cb1fc21db51d03dfff6523a5e1b4285d54c47660eda1",
    # g1UncompNotInGroup
    "04092fbc9b385639343cf26c9faf845e7a98cb1f2c9306e8200185d95de059f83ad17c4b97f8c62cf6c347dc6eb5f2b10c07b24a20cbcbd5121ba97f906bee018c34a71c6075ec91556ef67edda7e5ca42e3a785a183f630d7e330d7384a9ccd",
    # g2UncompNotOnCurve
    "14f2c0c96d9f70e48a42cdcdae542bae833eb4a976d4f98410b4a3d77857762d1527ec6714a040baaec3bec41bf9cff00e1cf81ce61e95d97792d7c0db7a88545f10d9b0a5940457018817725da257766906ffbc6172b9c4d2d32a14d00c0d1d01e15280074a4a9fd2d21393f078ef55b16cfea5327993263bffe8e99e56837b2763abd221ed85d83f9187af8b9e928f00deff423fffdadb786e6678a59af305cdc02546d0f8ab4681acc1f00069b0c47bbc9f13d12fd9411f8df532096d53e4",
    # g2CompNotOnCurve
    "87861839e602fc5dfa0d0b72232dd81d2b0e4b660a7eba353da27e66ceaf2d6c7734925247281866a12d67752a1edaad01ea59e4e86e2e85a81a573cd68f6dfb526558d81a8f488f261f355ddac23f6caf07d27fda71d8f3968d4ceeda89a09d",
    # g2CompNotInGroup
    "8bd83699f607412448d202d948bb111badd456d68086ff9a5906ea3b2cda4111d3638391f7a7b153eea77ab47215d6fe13b350f59f884c6e31ac087239d9145b816424cba2c8bcb7b3ed7e19638089d91e5c9136d2aefc8da165284b42229a70",
    # g2UncompNotInGroup
    "1120dda4e2d4bcc2fb6984277af23a282ceabebfcd847b8e6130b31c1f2febc638de2fb90d366743bcd4147a974235210462011fd256214f85e5591a3574a3003ec2eeff92634fd9fdd3a64dde1ecd92f0beb5f9eeb4697348a60921b6d3feb303a20332decaaa7fab892e34a43c5e6a2e90455a754b92a2cde128c3eeb46e8c9e22f1920d338f5107e86baa934c5c5f11589c6d345e5adefc0cd27d079e22f4d21f6f4a3f764c3d47062299c2f56bf49f5ff7e6cd2966aa3f2c1d125b76049c",
]

# (index into SERDE_VECTORS, element class, decoder, expected BLSTError)
SERDE_CASES = [
    (0, pyblst.BlstP1Element, "deserialize", "BLST_POINT_NOT_ON_CURVE"),
    (2, pyblst.BlstP1Element, "uncompress", "BLST_POINT_NOT_IN_GROUP"),
    (1, pyblst.BlstP1Element, "uncompress", "BLST_POINT_NOT_ON_CURVE"),
    (3, pyblst.BlstP1Element, "deserialize", "BLST_POINT_NOT_IN_GROUP"),
    (4, pyblst.BlstP2Element, "deserialize", "BLST_POINT_NOT_ON_CURVE"),
    (6, pyblst.BlstP2Element, "uncompress", "BLST_POINT_NOT_IN_GROUP"),
    (5, pyblst.BlstP2Element, "uncompress", "BLST_POINT_NOT_ON_CURVE"),
    (7, pyblst.BlstP2Element, "deserialize", "BLST_POINT_NOT_IN_GROUP"),
]

# The BLS12-381 generators (affine x, y; for G2 each coordinate is c1 || c0 as
# blst serializes Fp2), the values blst_p1_generator / blst_p2_generator hold.
G1_X = "17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb"
G1_Y = "08b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1"
G1_COMPRESSED = "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb"
G2_COMPRESSED = (
    "93e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e"
    "024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8"
)

# The base field modulus p.
FIELD_P = int(
    "1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab",
    16,
)

ELEMENTS = [
    (pyblst.BlstP1Element, 96, 48),
    (pyblst.BlstP2Element, 192, 96),
]


def blst_error(cls, decoder: str, data: bytes) -> str:
    with pytest.raises(ValueError) as err:
        getattr(cls, decoder)(data)
    m = re.search(r"BLST_[A-Z_]+", str(err.value))
    assert m, f"no blst error code in {err.value!r}"
    return m[0]


def points(cls, n: int = 16):
    """Distinct group elements: hash_to_group over n messages."""
    return [cls.hash_to_group(b"pyblst-serde-test", bytes([i]) * (i + 1)) for i in range(n)]


@pytest.mark.parametrize("index,cls,decoder,code", SERDE_CASES)
def test_cardano_base_serde_vectors(index, cls, decoder, code):
    """cardano-crypto-class testVectorSerDe, case by case."""
    assert blst_error(cls, decoder, bytes.fromhex(SERDE_VECTORS[index])) == code


def test_g1_generator_encodings():
    g = pyblst.BlstP1Element.uncompress(bytes.fromhex(G1_COMPRESSED))
    assert g.serialize() == bytes.fromhex(G1_X + G1_Y)
    assert pyblst.BlstP1Element.deserialize(bytes.fromhex(G1_X + G1_Y)) == g


@pytest.mark.parametrize("cls,size,csize", ELEMENTS)
def test_round_trip(cls, size, csize):
    for p in points(cls):
        raw = p.serialize()
        assert isinstance(raw, bytes) and len(raw) == size
        q = cls.deserialize(raw)
        assert q == p
        assert q.compress() == p.compress()
        assert cls.uncompress(p.compress()).serialize() == raw


@pytest.mark.parametrize("cls,size,csize", ELEMENTS)
def test_wrong_length_is_bad_encoding(cls, size, csize):
    """Internal.hs:968/978: numBytes /= serializedSizePoint -> BLST_BAD_ENCODING."""
    raw = points(cls, 1)[0].serialize()
    for data in (b"", raw[:csize], raw[:-1], raw + b"\x00", raw + raw):
        assert blst_error(cls, "deserialize", data) == "BLST_BAD_ENCODING"


@pytest.mark.parametrize("cls,size,csize", ELEMENTS)
def test_infinity(cls, size, csize):
    inf = cls()
    raw = inf.serialize()
    assert raw == b"\x40" + bytes(size - 1)
    assert cls.deserialize(raw) == inf
    # The infinity bit with any other bit set is a bad encoding.
    assert blst_error(cls, "deserialize", raw[:-1] + b"\x01") == "BLST_BAD_ENCODING"
    assert blst_error(cls, "deserialize", b"\x41" + raw[1:]) == "BLST_BAD_ENCODING"
    # All-zero bytes are the affine point (0, 0), which is not on the curve.
    assert blst_error(cls, "deserialize", bytes(size)) == "BLST_POINT_NOT_ON_CURVE"


@pytest.mark.parametrize("cls,size,csize", ELEMENTS)
def test_compression_bit_decodes_the_compressed_prefix(cls, size, csize):
    """blst_p{1,2}_deserialize with the compression bit set uncompresses the
    first csize bytes and ignores the rest (blst src/e1.c, src/e2.c,
    POINTonE{1,2}_Deserialize_Z). blsDeserialize passes the bytes through,
    so Haskell accepts these too."""
    for p in points(cls, 4):
        assert cls.deserialize(p.compress() + bytes(size - csize)) == p
        assert cls.deserialize(p.compress() + b"\xff" * (size - csize)) == p


@pytest.mark.parametrize("cls,size,csize", ELEMENTS)
def test_sign_bit_without_compression_is_bad_encoding(cls, size, csize):
    raw = bytearray(points(cls, 1)[0].serialize())
    raw[0] |= 0x20
    assert blst_error(cls, "deserialize", bytes(raw)) == "BLST_BAD_ENCODING"


def test_g1_coordinate_not_below_p_is_bad_encoding():
    x_eq_p = FIELD_P.to_bytes(48, "big")
    assert blst_error(pyblst.BlstP1Element, "deserialize", x_eq_p + bytes.fromhex(G1_Y)) == (
        "BLST_BAD_ENCODING"
    )
    assert blst_error(pyblst.BlstP1Element, "deserialize", bytes.fromhex(G1_X) + x_eq_p) == (
        "BLST_BAD_ENCODING"
    )


@pytest.mark.parametrize("cls,size,csize", ELEMENTS)
def test_off_curve(cls, size, csize):
    raw = bytearray(points(cls, 1)[0].serialize())
    raw[-1] ^= 1
    assert blst_error(cls, "deserialize", bytes(raw)) == "BLST_POINT_NOT_ON_CURVE"


def test_g2_generator_round_trip():
    g = pyblst.BlstP2Element.uncompress(bytes.fromhex(G2_COMPRESSED))
    raw = g.serialize()
    compressed = bytes.fromhex(G2_COMPRESSED)
    # The uncompressed x is the compressed bytes without the three flag bits.
    assert raw[0] == compressed[0] & 0x1F and raw[1:96] == compressed[1:]
    assert pyblst.BlstP2Element.deserialize(raw) == g


def test_blst_pin():
    """The module reports the blst it was built from, and Cargo.lock agrees."""
    assert pyblst.BLST_VERSION == "0.3.15"
    assert pyblst.BLST_COMMIT == "6d960cd05d6fe2b5bc9ba161edf0c1a131b87c4c"
    lock = pathlib.Path(__file__).resolve().parent.parent / "Cargo.lock"
    if not lock.exists():
        pytest.skip("Cargo.lock is not next to the tests")
    entry = re.search(r'\[\[package\]\]\nname = "blst"\nversion = "([^"]+)"\nsource = "([^"]+)"', lock.read_text())
    assert entry, "no blst entry in Cargo.lock"
    assert entry[1] == pyblst.BLST_VERSION
    assert entry[2].endswith("#" + pyblst.BLST_COMMIT)
