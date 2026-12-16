"""Unified 10-Layer Post-Language AI Decalogy Python SDK (`neuralese_sdk`)."""
from .bridge import OllamaSafetensorsHeptalogyBridge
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
    "DEFAULT_NTP2_KEY",
    "NTP2_FRAME_LEN",
    "Ntp2ProxyClient",
    "Ntp2UnpackedFrame",
    "OllamaSafetensorsHeptalogyBridge",
    "keyed_mac64",
    "mera_isometric_compress_16x",
    "ntp2_pack_holographic_frame",
    "ntp2_verify_and_unpack",
    "sspj_sanitize_vector",
]
__version__ = "4.0.0"
