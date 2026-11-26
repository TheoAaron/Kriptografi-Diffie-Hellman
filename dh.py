"""Logika inti Diffie-Hellman dengan trace langkah demi langkah."""

import random
from typing import Optional

RNG = random.SystemRandom()
DEFAULT_PRIME = 467
DEFAULT_GENERATOR = 2


def is_prime(value: int) -> bool:
    """Menguji apakah value prima dengan trial division."""
    if value < 2:
        return False
    if value in (2, 3):
        return True
    if value % 2 == 0:
        return False
    divisor = 3
    while divisor * divisor <= value:
        if value % divisor == 0:
            return False
        divisor += 2
    return True


def validate_parameters(prime: int, generator: int) -> None:
    """Memvalidasi p dan g sebelum dipakai dalam grup modulo p."""
    if not is_prime(prime):
        raise ValueError("p harus berupa bilangan prima.")
    if not 1 < generator < prime:
        raise ValueError("g harus memenuhi 1 < g < p.")


def choose_secret(prime: int) -> int:
    """Memilih eksponen rahasia dalam rentang 1 sampai p - 2."""
    return RNG.randrange(1, prime - 1)


def _secret_or_random(value: Optional[int], prime: int, name: str) -> int:
    if value is None:
        return choose_secret(prime)
    if not 1 <= value <= prime - 2:
        raise ValueError(f"{name} harus berada pada rentang 1 sampai p - 2.")
    return value


def exchange(
    prime: int = DEFAULT_PRIME,
    generator: int = DEFAULT_GENERATOR,
    alice_private: Optional[int] = None,
    bob_private: Optional[int] = None,
) -> dict:
    """Menjalankan pertukaran kunci dan mengembalikan hasil beserta trace."""
    validate_parameters(prime, generator)
    alice_private = _secret_or_random(alice_private, prime, "Private key Alice")
    bob_private = _secret_or_random(bob_private, prime, "Private key Bob")
    trace = [
        f"Parameter publik: p = {prime}, g = {generator}.",
        f"Alice memilih private key a = {alice_private}.",
        f"Bob memilih private key b = {bob_private}.",
    ]

    # A = g^a mod p adalah public key Alice.
    alice_public = pow(generator, alice_private, prime)
    # B = g^b mod p adalah public key Bob.
    bob_public = pow(generator, bob_private, prime)
    trace.extend(
        [
            f"Alice: A = g^a mod p = {generator}^{alice_private} mod {prime} = {alice_public}.",
            f"Bob: B = g^b mod p = {generator}^{bob_private} mod {prime} = {bob_public}.",
            f"Public key dipertukarkan: Alice menerima B = {bob_public}, Bob menerima A = {alice_public}.",
        ]
    )

    # Kedua pihak menghitung g^(ab) mod p melalui public key pihak lain.
    alice_shared = pow(bob_public, alice_private, prime)
    bob_shared = pow(alice_public, bob_private, prime)
    trace.extend(
        [
            f"Alice: s_A = B^a mod p = {bob_public}^{alice_private} mod {prime} = {alice_shared}.",
            f"Bob: s_B = A^b mod p = {alice_public}^{bob_private} mod {prime} = {bob_shared}.",
            f"Verifikasi shared secret sama: {alice_shared == bob_shared}.",
        ]
    )
    return {
        "parameters": {"p": prime, "g": generator},
        "private": {"alice": alice_private, "bob": bob_private},
        "public": {"alice": alice_public, "bob": bob_public},
        "shared_secret": alice_shared,
        "trace": trace,
    }
