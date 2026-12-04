import keyword
import random
from typing import Optional

_ALPHABET = 'abcdefghijklmnopqrstuvwxyz'

def private_name(
    min_len: int = 11,
    max_len: int = 19,
    rng: Optional[random.Random] = None,
) -> str:

    if min_len < 1:
        raise ValueError('min_len must be positive')
    if max_len < min_len:
        raise ValueError('max_len must be at least min_len')
    chooser = rng if rng is not None else random
    while True:
        name = '_' + ''.join(
            chooser.choice(_ALPHABET)
            for _ in range(chooser.randint(min_len, max_len))
        )
        if not keyword.iskeyword(name):
            return name

def mixed_name(min_len: int = 4, max_len: int = 15) -> str:
    return private_name(min_len, max_len)

def arabic_short(min_len: int = 4, max_len: int = 8) -> str:
    return private_name(min_len, max_len)

def arabic_name(min_len: int = 8, max_len: int = 20) -> str:
    return private_name(min_len, max_len)
