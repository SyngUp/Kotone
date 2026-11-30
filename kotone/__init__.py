"""kotone - offline SPC v2 key-request container toolkit.

Builds and parses the SPC v2 container (a 304-byte header plus an AES-128-CBC
TLLV payload) and can fully reconstruct the plaintext TLLV stream, including the
session-key block (R2 / SessionKeyR1 / SessionKeyR1Integrity) derived by a
pure-Python D function, the encrypted ExtDeviceAuthBlock, OfflineSync and the
padding/decoy layout - with zero native dependencies.

It also reproduces the device GUID offline: F1 = G(android_id) is derived in pure
Python and assembled with the remaining segments by the guid module.
"""

from __future__ import annotations

from .container import (
    SPC_V2_HEADER_LEN,
    aes128_cbc_decrypt_nopad,
    aes128_cbc_encrypt_nopad,
    build_spc,
    cert_sha1,
    parse_spc,
    rsa_oaep_sha256_decrypt,
    rsa_oaep_sha256_encrypt,
    select_leaf_cert,
    split_der_certs,
)
from .session_key import (
    build_session_key_r1,
    derive_hu_from_config,
    dfunc,
    stage1,
    stage3,
    stage5_aes3,
    verify_session_key_r1,
)
from .fields import (
    build_ext_device_auth_body,
    build_offline_sync_value,
    decrypt_ext_device_auth_body,
    sample_gap_decoys,
    sample_semantic_pad_len,
    sample_default_layout,
)
from .generator import (
    SpcRequest,
    SpcResult,
    generate,
    generate_to_file,
    inspect_spc,
)
from .movieid import (
    MovieIdGenerator,
    generate_movie_id,
    is_valid_movie_id,
    mt_init_state,
    mt_temper,
    mt_twist,
)
from .tllv import (
    ALL_SEMANTIC_TAGS,
    TAG_NAMES,
    PaddingBlockSpec,
    StreamLayout,
    build_tllv_stream,
    parse_tllv_stream,
)
from .guid import (
    DEFAULT_F2,
    OBSERVED_F2,
    SEGMENT_LENGTHS,
    build_guid,
    f1,
    f1_digest20,
    f4,
    normalize_android_id,
    parse_guid,
    verify_guid,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "SPC_V2_HEADER_LEN",
    "build_spc",
    "parse_spc",
    "select_leaf_cert",
    "split_der_certs",
    "cert_sha1",
    "rsa_oaep_sha256_encrypt",
    "rsa_oaep_sha256_decrypt",
    "aes128_cbc_encrypt_nopad",
    "aes128_cbc_decrypt_nopad",
    "dfunc",
    "stage1",
    "stage3",
    "stage5_aes3",
    "build_session_key_r1",
    "verify_session_key_r1",
    "derive_hu_from_config",
    "build_ext_device_auth_body",
    "decrypt_ext_device_auth_body",
    "build_offline_sync_value",
    "sample_semantic_pad_len",
    "sample_gap_decoys",
    "sample_default_layout",
    "MovieIdGenerator",
    "generate_movie_id",
    "is_valid_movie_id",
    "mt_init_state",
    "mt_twist",
    "mt_temper",
    "build_tllv_stream",
    "parse_tllv_stream",
    "StreamLayout",
    "PaddingBlockSpec",
    "TAG_NAMES",
    "ALL_SEMANTIC_TAGS",
    "SpcRequest",
    "SpcResult",
    "generate",
    "generate_to_file",
    "inspect_spc",
    "DEFAULT_F2",
    "OBSERVED_F2",
    "SEGMENT_LENGTHS",
    "normalize_android_id",
    "f1",
    "f1_digest20",
    "f4",
    "build_guid",
    "parse_guid",
    "verify_guid",
]
