"""
Signatures package for Threshold Schnorr Signing.
"""

# Lazy imports to avoid circular dependencies
def __getattr__(name):
    if name == 'NonceGenerator':
        from nonce_generation import NonceGenerator
        return NonceGenerator
    elif name == 'Nonce':
        from nonce_generation import Nonce
        return Nonce
    elif name == 'ThresholdSchnorr':
        from threshold_signing import ThresholdSchnorr
        return ThresholdSchnorr
    elif name == 'PartialSignature':
        from threshold_signing import PartialSignature
        return PartialSignature
    elif name == 'Signature':
        from threshold_signing import Signature
        return Signature
    elif name == 'PartialSignatureVerifier':
        from partial_verification import PartialSignatureVerifier
        return PartialSignatureVerifier
    elif name == 'VerificationResult':
        from partial_verification import VerificationResult
        return VerificationResult
    elif name == 'SignatureAggregator':
        from aggregation import SignatureAggregator
        return SignatureAggregator
    elif name == 'AggregationResult':
        from aggregation import AggregationResult
        return AggregationResult
    elif name == 'SignatureVerifier':
        from final_verification import SignatureVerifier
        return SignatureVerifier
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

__all__ = [
    'NonceGenerator', 'Nonce',
    'ThresholdSchnorr', 'PartialSignature', 'Signature',
    'PartialSignatureVerifier', 'VerificationResult',
    'SignatureAggregator', 'AggregationResult',
    'SignatureVerifier'
]
