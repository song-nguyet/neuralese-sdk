"""Unified 10-Layer Post-Language AI Decalogy Python SDK (`neuralese_sdk`)."""
from .bridge import OllamaSafetensorsHeptalogyBridge
from .lens import decompose_concept_mixture, logit_lens_decode, rmsnorm_vec, trace_layer_trajectory
from .ntp02 import (
    DEFAULT_BASIS_DESCRIPTOR,
    DEFAULT_NTP02_KEY32,
    DEFAULT_NTP02_KEY_ID,
    NTP02_FRAME_LEN,
    NTP02_WIRE_VERSION,
    Ntp02ReplayWindow,
    Ntp02UnpackedFrame,
    compute_basis_id,
    hmac_sha256_128,
    ntp02_pack_frame,
    ntp02_verify_and_unpack,
)
from .ntp2 import (
    DEFAULT_NTP2_KEY,
    NTP2_FRAME_LEN,
    Ntp2ProxyClient,
    Ntp2UnpackedFrame,
    keyed_mac64,
    mera_isometric_compress_16x,
    ntp2_pack_holographic_frame,
    ntp2_verify_and_unpack,
    sspj_sanitize_vector,
)

__all__ = [
    "DEFAULT_BASIS_DESCRIPTOR",
    "DEFAULT_NTP02_KEY32",
    "DEFAULT_NTP02_KEY_ID",
    "DEFAULT_NTP2_KEY",
    "NTP02_FRAME_LEN",
    "NTP02_WIRE_VERSION",
    "NTP2_FRAME_LEN",
    "Ntp02ReplayWindow",
    "Ntp02UnpackedFrame",
    "Ntp2ProxyClient",
    "Ntp2UnpackedFrame",
    "OllamaSafetensorsHeptalogyBridge",
    "compute_basis_id",
    "decompose_concept_mixture",
    "hmac_sha256_128",
    "keyed_mac64",
    "logit_lens_decode",
    "mera_isometric_compress_16x",
    "ntp02_pack_frame",
    "ntp02_verify_and_unpack",
    "ntp2_pack_holographic_frame",
    "ntp2_verify_and_unpack",
    "rmsnorm_vec",
    "sspj_sanitize_vector",
    "trace_layer_trajectory",
]
__version__ = "4.0.0"
