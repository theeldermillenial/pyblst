pyblst
=======
[![CI](https://github.com/OpShin/pyblst/actions/workflows/CI.yml/badge.svg)](https://github.com/OpShin/pyblst/actions/workflows/CI.yml)
[![PyPI version](https://badge.fury.io/py/pyblst.svg)](https://pypi.org/project/pyblst/)
[![PyPI - Status](https://img.shields.io/pypi/status/pyblst.svg)](https://pypi.org/project/pyblst/)

This package supplies python bindings for the library [blst](https://github.com/supranational/blst).
The bindings are added on a per-need basis, currently only serving the development of [OpShin](https://github.com/opshin)


### This fork

This fork builds against blst **v0.3.15**, pinned by the commit of its tag
(`6d960cd05d6fe2b5bc9ba161edf0c1a131b87c4c`), the blst that cardano-node 11.2.4
links through cardano-crypto-class, and in portable mode as iohk-nix builds it.
`pyblst.BLST_VERSION` and `pyblst.BLST_COMMIT` report the pin.

It also binds the uncompressed encodings: `BlstP1Element.serialize()` /
`BlstP1Element.deserialize(bytes)` (96 bytes) and the `BlstP2Element`
counterparts (192 bytes), with cardano-crypto-class `blsDeserialize`
semantics: a wrong length is `BLST_BAD_ENCODING`, a blst decode error is
returned as is, and a point outside the prime-order subgroup is
`BLST_POINT_NOT_IN_GROUP`. `test/test_serialize.py` runs cardano-base's serde
test vectors.

### Installation

Install python3. Then run the following command.

```bash
python3 -m pip install pyblst
```

### Usage


```python


```

### Building

In case you need to build this package from source, install Python3 and Rust and proceed as follows.

```bash
git clone https://github.com/OpShin/pyblst
cd pyblst
python3 -m venv .env
source .env/bin/activate  # or in whichever environment you want to have it installed
pip install maturin
maturin build
```

The package will be installed in the active python environment.
