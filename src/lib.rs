use pyo3::{prelude::*, exceptions::PyValueError};
use pyo3::types::{PyBytes, PyType};
use num_bigint::BigInt;
use num_integer::Integer;
use std::sync::LazyLock;

static SCALAR_PERIOD: LazyLock<BigInt> = LazyLock::new(|| {
    BigInt::from_bytes_be(
        num_bigint::Sign::Plus,
        &[
            0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1,
            0xd8, 0x05, 0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff,
            0x00, 0x00, 0x00, 0x01,
        ],
    )
});

const BLST_P1_COMPRESSED_SIZE: usize = 48;

const BLST_P2_COMPRESSED_SIZE: usize = 96;

const BLST_P1_SERIALIZED_SIZE: usize = 96;

const BLST_P2_SERIALIZED_SIZE: usize = 192;

/// The blst release this build compiles in. Cargo.toml pins the blst crate to
/// the git commit of tag v0.3.15 (6d960cd05d6fe2b5bc9ba161edf0c1a131b87c4c),
/// the blst that cardano-node 11.2.4 links: its flake.lock routes the root
/// `iohkNix` input to `iohkNix_2`, whose `blst` input is `blst_2`, locked to
/// supranational/blst v0.3.15 at that commit, and iohk-nix builds libblst
/// from it (overlays/crypto/libblst.nix, with -D__BLST_PORTABLE__).
const BLST_VERSION: &str = "0.3.15";

const BLST_COMMIT: &str = "6d960cd05d6fe2b5bc9ba161edf0c1a131b87c4c";

#[derive(Debug, Clone, PartialEq, thiserror::Error, miette::Diagnostic)]
pub enum Error {
    #[error("blst error {0:?}")]
    Blst(blst::BLST_ERROR),
    #[error("blst::hashToGroup")]
    HashToCurveDstTooBig,
}


impl std::convert::From<Error> for PyErr {
    fn from(err: Error) -> PyErr {
        PyValueError::new_err(format!("blst error {:?}", err))
    }
}


#[pyclass]
#[derive(Clone)]
pub struct BlstP1Element {
    _val: blst::blst_p1,
}

#[pyclass]
#[derive(Clone)]
pub struct BlstP2Element {
    _val: blst::blst_p2,
}

#[pyclass]
#[derive(Clone)]
pub struct BlstFP12Element {
    _val: blst::blst_fp12,
}




// Compressable trait and implementations taken over with thanks from aiken
// https://github.com/aiken-lang/aiken/blob/e1d46fa8f063445da8c0372e3c031c8a11ad0b14/crates/uplc/src/machine/runtime.rs#L1769C1-L1855C2
pub trait Compressable {
    fn compress(&self) -> Vec<u8>;

    fn uncompress(bytes: &[u8]) -> Result<Self, Error>
    where
        Self: std::marker::Sized;
}

impl Compressable for blst::blst_p1 {
    fn compress(&self) -> Vec<u8> {
        let mut out = [0; BLST_P1_COMPRESSED_SIZE];

        unsafe {
            blst::blst_p1_compress(&mut out as *mut _, self);
        };

        out.to_vec()
    }

    fn uncompress(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != BLST_P1_COMPRESSED_SIZE {
            return Err(Error::Blst(blst::BLST_ERROR::BLST_BAD_ENCODING));
        }

        let mut affine = blst::blst_p1_affine::default();

        let mut out = blst::blst_p1::default();

        unsafe {
            let err = blst::blst_p1_uncompress(&mut affine as *mut _, bytes.as_ptr());

            if err != blst::BLST_ERROR::BLST_SUCCESS {
                return Err(Error::Blst(err));
            }

            blst::blst_p1_from_affine(&mut out as *mut _, &affine);

            let in_group = blst::blst_p1_in_g1(&out);

            if !in_group {
                return Err(Error::Blst(blst::BLST_ERROR::BLST_POINT_NOT_IN_GROUP));
            }
        };

        Ok(out)
    }
}

impl Compressable for blst::blst_p2 {
    fn compress(&self) -> Vec<u8> {
        let mut out = [0; BLST_P2_COMPRESSED_SIZE];

        unsafe {
            blst::blst_p2_compress(&mut out as *mut _, self);
        };

        out.to_vec()
    }

    fn uncompress(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != BLST_P2_COMPRESSED_SIZE {
            return Err(Error::Blst(blst::BLST_ERROR::BLST_BAD_ENCODING));
        }

        let mut affine = blst::blst_p2_affine::default();

        let mut out = blst::blst_p2::default();

        unsafe {
            let err = blst::blst_p2_uncompress(&mut affine as *mut _, bytes.as_ptr());

            if err != blst::BLST_ERROR::BLST_SUCCESS {
                return Err(Error::Blst(err));
            }

            blst::blst_p2_from_affine(&mut out as *mut _, &affine);

            let in_group = blst::blst_p2_in_g2(&out);

            if !in_group {
                return Err(Error::Blst(blst::BLST_ERROR::BLST_POINT_NOT_IN_GROUP));
            }
        };

        Ok(out)
    }
}

// Uncompressed (serialized) form, the counterpart of cardano-crypto-class's
// blsSerialize / blsDeserialize (Cardano.Crypto.EllipticCurve.BLS12_381.Internal,
// cardano-base c42ce806, Internal.hs:965-979 for blsDeserialize).
//
// blsDeserialize: a length other than serializedSizePoint (96 bytes for G1,
// 192 for G2) is BLST_BAD_ENCODING without calling blst; otherwise the result
// of blst_p{1,2}_deserialize is returned as the error when it is not
// BLST_SUCCESS; a decoded point that is not in the prime-order subgroup
// (blsInGroup, i.e. blst_p{1,2}_in_g{1,2}) is BLST_POINT_NOT_IN_GROUP. This is
// the same shape as blsUncompress (Internal.hs:949-963), which `uncompress`
// above already follows.
//
// As in Haskell, the bytes go to blst unchanged, so blst's own rules apply:
// a first byte with the compression bit (0x80) set is decoded as a compressed
// point from the first 48 (G1) or 96 (G2) bytes and the rest is ignored, and
// the infinity encoding (0x40 followed by zeros) is the point at infinity
// (blst src/e1.c and src/e2.c, POINTonE{1,2}_Deserialize_Z).
pub trait Serializable {
    fn serialize(&self) -> Vec<u8>;

    fn deserialize(bytes: &[u8]) -> Result<Self, Error>
    where
        Self: std::marker::Sized;
}

impl Serializable for blst::blst_p1 {
    fn serialize(&self) -> Vec<u8> {
        let mut out = [0; BLST_P1_SERIALIZED_SIZE];

        unsafe {
            blst::blst_p1_serialize(&mut out as *mut _, self);
        };

        out.to_vec()
    }

    fn deserialize(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != BLST_P1_SERIALIZED_SIZE {
            return Err(Error::Blst(blst::BLST_ERROR::BLST_BAD_ENCODING));
        }

        let mut affine = blst::blst_p1_affine::default();

        let mut out = blst::blst_p1::default();

        unsafe {
            let err = blst::blst_p1_deserialize(&mut affine as *mut _, bytes.as_ptr());

            if err != blst::BLST_ERROR::BLST_SUCCESS {
                return Err(Error::Blst(err));
            }

            blst::blst_p1_from_affine(&mut out as *mut _, &affine);

            if !blst::blst_p1_in_g1(&out) {
                return Err(Error::Blst(blst::BLST_ERROR::BLST_POINT_NOT_IN_GROUP));
            }
        };

        Ok(out)
    }
}

impl Serializable for blst::blst_p2 {
    fn serialize(&self) -> Vec<u8> {
        let mut out = [0; BLST_P2_SERIALIZED_SIZE];

        unsafe {
            blst::blst_p2_serialize(&mut out as *mut _, self);
        };

        out.to_vec()
    }

    fn deserialize(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != BLST_P2_SERIALIZED_SIZE {
            return Err(Error::Blst(blst::BLST_ERROR::BLST_BAD_ENCODING));
        }

        let mut affine = blst::blst_p2_affine::default();

        let mut out = blst::blst_p2::default();

        unsafe {
            let err = blst::blst_p2_deserialize(&mut affine as *mut _, bytes.as_ptr());

            if err != blst::BLST_ERROR::BLST_SUCCESS {
                return Err(Error::Blst(err));
            }

            blst::blst_p2_from_affine(&mut out as *mut _, &affine);

            if !blst::blst_p2_in_g2(&out) {
                return Err(Error::Blst(blst::BLST_ERROR::BLST_POINT_NOT_IN_GROUP));
            }
        };

        Ok(out)
    }
}

#[pymethods]
impl BlstP1Element {
    #[new]
    fn new() -> Self {
        BlstP1Element {
            _val: blst::blst_p1::default(),
        }
    }

    fn compress(&self) -> Vec<u8> {
        self._val.compress()
    }

    #[classmethod]
    fn uncompress(_: &Bound<'_, PyType>, arg1: Bound<'_, PyBytes>) -> Result<Self, Error> {
        let out = blst::blst_p1::uncompress(&arg1.as_bytes())?;
        Ok(BlstP1Element { _val: out })
    }

    /// The uncompressed encoding (96 bytes), as blst_p1_serialize
    /// (cardano-crypto-class blsSerialize).
    fn serialize(&self) -> Vec<u8> {
        Serializable::serialize(&self._val)
    }

    /// Decode an uncompressed point with cardano-crypto-class blsDeserialize
    /// semantics (BLS12_381/Internal.hs:965-979): see the Serializable trait.
    #[classmethod]
    fn deserialize(_: &Bound<'_, PyType>, arg1: Bound<'_, PyBytes>) -> Result<Self, Error> {
        let out = <blst::blst_p1 as Serializable>::deserialize(&arg1.as_bytes())?;
        Ok(BlstP1Element { _val: out })
    }

    fn __add__(
        &self,
        arg2: BlstP1Element,
    ) -> PyResult<BlstP1Element> {
        let arg1 = self;
        let mut out = blst::blst_p1::default();

        unsafe {
            blst::blst_p1_add_or_double(
                &mut out as *mut _,
                &arg1._val as *const _,
                &arg2._val as *const _,
            );
        }
        return Ok(BlstP1Element { _val: out });
    }

    fn __neg__(&self) -> PyResult<BlstP1Element> {
        let mut out = self._val.clone();
        unsafe {
            blst::blst_p1_cneg(&mut out as *mut _, true);
        }
        return Ok(BlstP1Element { _val: out });
    }

    fn scalar_mul(
        &self,
        arg: BigInt,
    ) -> PyResult<BlstP1Element> {
        // Taken from aiken implementation, not clear if this is just mul or more operations
        let arg1 = arg;
        let arg2 = &self._val;
        let size_scalar = size_of::<blst::blst_scalar>();

        let arg1 = arg1.mod_floor(&SCALAR_PERIOD);

        let (_, mut arg1) = arg1.to_bytes_be();

        if size_scalar > arg1.len() {
            let diff = size_scalar - arg1.len();

            let mut new_vec = vec![0; diff];

            new_vec.append(&mut arg1);

            arg1 = new_vec;
        }

        let mut out = blst::blst_p1::default();
        let mut scalar = blst::blst_scalar::default();

        unsafe {
            blst::blst_scalar_from_bendian(
                &mut scalar as *mut _,
                arg1.as_ptr() as *const _,
            );

            blst::blst_p1_mult(
                &mut out as *mut _,
                arg2 as *const _,
                scalar.b.as_ptr() as *const _,
                size_scalar * 8,
            );
        }
        Ok(BlstP1Element { _val: out })
    }

    fn __eq__(&self, other: &BlstP1Element) -> PyResult<bool> {
        let arg1 = &self._val;
        let arg2 = &other._val;
        let is_equal = unsafe { blst::blst_p1_is_equal(arg1, arg2) };
        Ok(is_equal)
    }

    #[classmethod]
    fn hash_to_group(
        _: &Bound<'_, PyType>,
        arg1: Bound<'_, PyBytes>,
        arg2: Bound<'_, PyBytes>,
    ) -> PyResult<BlstP1Element> {
        let dst = arg1.as_bytes();
        let msg = arg2.as_bytes();

        if msg.len() > 255 {
            return Err(Error::HashToCurveDstTooBig.into());
        }

        let mut out = blst::blst_p1::default();
        let aug = [];

        unsafe {
            blst::blst_hash_to_g1(
                &mut out as *mut _,
                dst.as_ptr(),
                dst.len(),
                msg.as_ptr(),
                msg.len(),
                aug.as_ptr(),
                0,
            );
        };

        Ok(BlstP1Element { _val: out} )
    }
    
}

#[pymethods]
impl BlstP2Element {
    #[new]
    fn new() -> Self {
        BlstP2Element {
            _val: blst::blst_p2::default(),
        }
    }

    fn compress(&self) -> Vec<u8> {
        self._val.compress()
    }

    #[classmethod]
    fn uncompress(_: &Bound<'_, PyType>, arg1: Bound<'_, PyBytes>) -> Result<Self, Error> {
        let out = blst::blst_p2::uncompress(&arg1.as_bytes())?;
        Ok(BlstP2Element { _val: out })
    }

    /// The uncompressed encoding (192 bytes), as blst_p2_serialize
    /// (cardano-crypto-class blsSerialize).
    fn serialize(&self) -> Vec<u8> {
        Serializable::serialize(&self._val)
    }

    /// Decode an uncompressed point with cardano-crypto-class blsDeserialize
    /// semantics (BLS12_381/Internal.hs:965-979): see the Serializable trait.
    #[classmethod]
    fn deserialize(_: &Bound<'_, PyType>, arg1: Bound<'_, PyBytes>) -> Result<Self, Error> {
        let out = <blst::blst_p2 as Serializable>::deserialize(&arg1.as_bytes())?;
        Ok(BlstP2Element { _val: out })
    }

    fn __add__(
        &self,
        arg2: BlstP2Element,
    ) -> PyResult<BlstP2Element> {
        let arg1 = self;
        let mut out = blst::blst_p2::default();

        unsafe {
            blst::blst_p2_add_or_double(
                &mut out as *mut _,
                &arg1._val as *const _,
                &arg2._val as *const _,
            );
        }
        return Ok(BlstP2Element { _val: out });
    }

    fn __neg__(&self) -> PyResult<BlstP2Element> {
        let mut out = self._val.clone();
        unsafe {
            blst::blst_p2_cneg(&mut out as *mut _, true);
        }
        return Ok(BlstP2Element { _val: out });
    }

    fn scalar_mul(
        &self,
        arg: BigInt,
    ) -> PyResult<BlstP2Element> {
        // Taken from aiken implementation, not clear if this is just mul or more operations
        let arg1 = arg;
        let arg2 = &self._val;
        let size_scalar = size_of::<blst::blst_scalar>();

        let arg1 = arg1.mod_floor(&SCALAR_PERIOD);

        let (_, mut arg1) = arg1.to_bytes_be();

        if size_scalar > arg1.len() {
            let diff = size_scalar - arg1.len();

            let mut new_vec = vec![0; diff];

            new_vec.append(&mut arg1);

            arg1 = new_vec;
        }

        let mut out = blst::blst_p2::default();
        let mut scalar = blst::blst_scalar::default();

        unsafe {
            blst::blst_scalar_from_bendian(
                &mut scalar as *mut _,
                arg1.as_ptr() as *const _,
            );

            blst::blst_p2_mult(
                &mut out as *mut _,
                arg2 as *const _,
                scalar.b.as_ptr() as *const _,
                size_scalar * 8,
            );
        }
        Ok(BlstP2Element { _val: out })
    }

    fn __eq__(&self, other: &BlstP2Element) -> PyResult<bool> {
        let arg1 = &self._val;
        let arg2 = &other._val;
        let is_equal = unsafe { blst::blst_p2_is_equal(arg1, arg2) };
        Ok(is_equal)
    }

    #[classmethod]
    fn hash_to_group(
        _: &Bound<'_, PyType>,
        arg1: Bound<'_, PyBytes>,
        arg2: Bound<'_, PyBytes>,
    ) -> PyResult<BlstP2Element> {
        let dst = arg1.as_bytes();
        let msg = arg2.as_bytes();

        if msg.len() > 255 {
            return Err(Error::HashToCurveDstTooBig.into());
        }

        let mut out = blst::blst_p2::default();
        let aug = [];

        unsafe {
            blst::blst_hash_to_g2(
                &mut out as *mut _,
                dst.as_ptr(),
                dst.len(),
                msg.as_ptr(),
                msg.len(),
                aug.as_ptr(),
                0,
            );
        };

        Ok(BlstP2Element { _val: out} )
    }
    
}

#[pyfunction]
pub fn miller_loop(
    arg1: BlstP1Element,
    arg2: BlstP2Element,
) -> PyResult<BlstFP12Element> {
    let mut out = blst::blst_fp12::default();

    let mut affine1 = blst::blst_p1_affine::default();
    let mut affine2 = blst::blst_p2_affine::default();

    unsafe {
        blst::blst_p1_to_affine(&mut affine1 as *mut _, &arg1._val);
        blst::blst_p2_to_affine(&mut affine2 as *mut _, &arg2._val);

        blst::blst_miller_loop(&mut out as *mut _, &affine2, &affine1);
    }

    Ok(BlstFP12Element { _val: out })
}

#[pymethods]
impl BlstFP12Element {
    #[new]
    fn new() -> Self {
        BlstFP12Element {
            _val: blst::blst_fp12::default(),
        }
    }

    fn __mul__(&self, arg: Self) -> PyResult<Self> {
        let arg1 = &self._val;
        let arg2 = &arg._val;

        let mut out = blst::blst_fp12::default();

        unsafe {
            blst::blst_fp12_mul(&mut out as *mut _, arg1, arg2);
        }
        Ok(BlstFP12Element { _val: out })
    }
}

#[pyfunction]
pub fn final_verify(
    arg1: BlstFP12Element,
    arg2: BlstFP12Element,
) -> PyResult<bool> {
    let verified = unsafe { blst::blst_fp12_finalverify(&arg1._val, &arg2._val) };

    Ok(verified)
}

/// A Python module implemented in Rust.
#[pymodule]
fn pyblst(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<BlstP1Element>()?;
    m.add_class::<BlstP2Element>()?;
    m.add_class::<BlstFP12Element>()?;
    m.add_function(wrap_pyfunction!(miller_loop, m)?)?;
    m.add_function(wrap_pyfunction!(final_verify, m)?)?;
    m.add("BLST_VERSION", BLST_VERSION)?;
    m.add("BLST_COMMIT", BLST_COMMIT)?;
    Ok(())
}
