"""
DKG package for Distributed Key Generation.
"""

import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dkg.curve import ECPoint, G, INFINITY, SECP256K1_N, SECP256K1_P
from dkg.polynomial import ShamirSecretSharing, Polynomial
from dkg.key_generation import DistributedKeyGeneration, DKGShare, DKGCommitment, DKGResult

__all__ = [
    'ECPoint', 'G', 'INFINITY', 'SECP256K1_N', 'SECP256K1_P',
    'ShamirSecretSharing', 'Polynomial',
    'DistributedKeyGeneration', 'DKGShare', 'DKGCommitment', 'DKGResult',
]
