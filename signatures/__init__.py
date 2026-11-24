"""
Signatures package for Threshold Schnorr Signing.
"""

# Lazy imports to avoid circular dependencies
def __getattr__(name):
    if name == 'NonceGenerator':
        from signatures.nonce_generation import NonceGenerator
        return NonceGenerator
    elif name == 'Nonce':
        from signatures.nonce_generation import Nonce
        return Nonce
    elif name == 'ThresholdSchnorr':
        from signatures.threshold_signing import ThresholdSchnorr
        return ThresholdSchnorr
    elif name == 'PartialSignature':
        from signatures.threshold_signing import PartialSignature
        return PartialSignature
    elif name == 'Signature':
        from signatures.threshold_signing import Signature
        return Signature
    elif name == 'PartialSignatureVerifier':
        from signatures.partial_verification import PartialSignatureVerifier
        return PartialSignatureVerifier
    elif name == 'VerificationResult':
        from signatures.partial_verification import VerificationResult
        return VerificationResult
    elif name == 'SignatureAggregator':
        from signatures.aggregation import SignatureAggregator
        return SignatureAggregator
    elif name == 'AggregationResult':
        from signatures.aggregation import AggregationResult
        return AggregationResult
    elif name == 'SignatureVerifier':
        from signatures.final_verification import SignatureVerifier
        return SignatureVerifier
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

__all__ = [
    'NonceGenerator', 'Nonce',
    'ThresholdSchnorr', 'PartialSignature', 'Signature',
    'PartialSignatureVerifier', 'VerificationResult',
    'SignatureAggregator', 'AggregationResult',
    'SignatureVerifier'
]
