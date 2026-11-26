"""Logika inti ElGamal dengan trace langkah demi langkah."""

import random
from dataclasses import dataclass
from typing import Optional

from dh import (
    DEFAULT_GENERATOR,
    DEFAULT_PRIME,
    choose_secret,
    is_prime,
    validate_parameters,
)

RNG = random.SystemRandom()


@dataclass(frozen=True)
class KeyPair:
    prime: int
    generator: int
    private_key: int
    public_key: int


def modular_inverse(value: int, modulus: int) -> int:
    """Menghitung value^(-1) mod modulus dengan Extended Euclidean Algorithm."""
    old_r, r = value, modulus
    old_s, s = 1, 0
    while r:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
    if old_r != 1:
        raise ValueError("Invers modular tidak tersedia untuk nilai tersebut.")
    return old_s % modulus


def _secret_or_random(value: Optional[int], prime: int, name: str) -> int:
    if value is None:
        return choose_secret(prime)
    if not 1 <= value <= prime - 2:
        raise ValueError(f"{name} harus berada pada rentang 1 sampai p - 2.")
    return value


def generate_keys(
    prime: int = DEFAULT_PRIME,
    generator: int = DEFAULT_GENERATOR,
    private_key: Optional[int] = None,
) -> tuple[KeyPair, list[str]]:
    """Membuat pasangan kunci dengan y = g^x mod p."""
    validate_parameters(prime, generator)
    private_key = _secret_or_random(private_key, prime, "Private key x")
    # y = g^x mod p adalah public key yang diturunkan dari private key x.
    public_key = pow(generator, private_key, prime)
    trace = [
        f"Parameter publik: p = {prime}, g = {generator}.",
        f"Private key: x = {private_key}.",
        f"Public key: y = g^x mod p = {generator}^{private_key} mod {prime} = {public_key}.",
    ]
    return KeyPair(prime, generator, private_key, public_key), trace


def encrypt(
    message: int, key_pair: KeyPair, ephemeral_key: Optional[int] = None
) -> tuple[tuple[int, int], list[str]]:
    """Mengenkripsi m menjadi ciphertext (c1, c2)."""
    prime = key_pair.prime
    if not 0 <= message < prime:
        raise ValueError(f"Pesan m harus berada pada rentang 0 sampai p - 1 ({prime}).")
    k = _secret_or_random(ephemeral_key, prime, "Ephemeral key k")
    # c1 = g^k mod p dan c2 = m * y^k mod p.
    c1 = pow(key_pair.generator, k, prime)
    shared = pow(key_pair.public_key, k, prime)
    c2 = (message * shared) % prime
    trace = [
        f"Plaintext: m = {message}.",
        f"Ephemeral key: k = {k}.",
        f"c1 = g^k mod p = {key_pair.generator}^{k} mod {prime} = {c1}.",
        f"y^k mod p = {key_pair.public_key}^{k} mod {prime} = {shared}.",
        f"c2 = m * y^k mod p = {message} * {shared} mod {prime} = {c2}.",
        f"Ciphertext: (c1, c2) = ({c1}, {c2}).",
    ]
    return (c1, c2), trace


def decrypt(ciphertext: tuple[int, int], key_pair: KeyPair) -> tuple[int, list[str]]:
    """Mendekripsi (c1, c2) menggunakan private key x."""
    c1, c2 = ciphertext
    prime = key_pair.prime
    if not all(0 <= component < prime for component in (c1, c2)):
        raise ValueError("Komponen ciphertext harus berada pada rentang 0 sampai p - 1.")
    # shared = c1^x = (g^k)^x = y^k mod p.
    shared = pow(c1, key_pair.private_key, prime)
    shared_inverse = modular_inverse(shared, prime)
    # m = c2 * (shared)^(-1) mod p.
    message = (c2 * shared_inverse) % prime
    trace = [
        f"shared = c1^x mod p = {c1}^{key_pair.private_key} mod {prime} = {shared}.",
        f"shared^(-1) mod p = {shared_inverse}.",
        f"m = c2 * shared^(-1) mod p = {c2} * {shared_inverse} mod {prime} = {message}.",
    ]
    return message, trace
