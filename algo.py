from __future__ import annotations

import random
from dataclasses import dataclass

# SystemRandom tetap berasal dari built-in library random, tetapi mengambil
# sumber keacakan sistem operasi sehingga lebih baik daripada random biasa.
RNG = random.SystemRandom()

# 467 adalah bilangan prima kecil; 2 merupakan generator untuk grup modulo 467.
DEFAULT_PRIME = 467
DEFAULT_GENERATOR = 2


def choose_secret(prime: int) -> int:
    """Memilih eksponen rahasia dalam rentang 1 sampai p - 2."""
    if prime <= 3:
        raise ValueError("Bilangan prima harus lebih besar dari 3.")
    return RNG.randrange(1, prime - 1)


def validate_parameters(prime: int, generator: int) -> None:
    """Memastikan parameter berada dalam domain aritmetika modulo p."""
    if prime <= 3:
        raise ValueError("p harus merupakan bilangan prima kecil yang lebih besar dari 3.")
    if not 1 < generator < prime:
        raise ValueError("g harus memenuhi 1 < g < p.")


def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    """Mengembalikan (gcd, x, y) dengan identitas a*x + b*y = gcd."""
    if b == 0:
        return a, 1, 0
    gcd, x1, y1 = extended_gcd(b, a % b)
    return gcd, y1, x1 - (a // b) * y1


def modular_inverse(value: int, modulus: int) -> int:
    """Menghitung invers modular value^(-1) mod modulus tanpa library kripto."""
    gcd, coefficient, _ = extended_gcd(value, modulus)
    if gcd != 1:
        raise ValueError("Invers modular tidak ada karena gcd(value, modulus) bukan 1.")
    return coefficient % modulus


def diffie_hellman(
    prime: int = DEFAULT_PRIME, generator: int = DEFAULT_GENERATOR
) -> tuple[int, int]:
    """Mensimulasikan pertukaran kunci antara Alice dan Bob."""
    validate_parameters(prime, generator)
    print("\n" + "=" * 68)
    print("MODUL 1 - DIFFIE-HELLMAN KEY EXCHANGE")
    print("=" * 68)
    print(f"[DH] Parameter publik: p = {prime}, g = {generator}")

    alice_private = choose_secret(prime)
    bob_private = choose_secret(prime)
    print(f"[DH] Alice memilih private key a = {alice_private} (rahasia).")
    print(f"[DH] Bob memilih private key b = {bob_private} (rahasia).")

    # A = g^a mod p adalah public key Alice.
    alice_public = pow(generator, alice_private, prime)
    # B = g^b mod p adalah public key Bob.
    bob_public = pow(generator, bob_private, prime)
    print(
        f"[DH] Public key Alice: A = g^a mod p = "
        f"{generator}^{alice_private} mod {prime} = {alice_public}"
    )
    print(
        f"[DH] Public key Bob:   B = g^b mod p = "
        f"{generator}^{bob_private} mod {prime} = {bob_public}"
    )

    print(f"[DH] Alice mengirim A = {alice_public} kepada Bob.")
    print(f"[DH] Bob mengirim B = {bob_public} kepada Alice.")

    # Alice menghitung s = B^a mod p = (g^b)^a mod p = g^(ab) mod p.
    alice_shared = pow(bob_public, alice_private, prime)
    # Bob menghitung s = A^b mod p = (g^a)^b mod p = g^(ab) mod p.
    bob_shared = pow(alice_public, bob_private, prime)
    print(
        f"[DH] Shared secret Alice: s_A = B^a mod p = "
        f"{bob_public}^{alice_private} mod {prime} = {alice_shared}"
    )
    print(
        f"[DH] Shared secret Bob:   s_B = A^b mod p = "
        f"{alice_public}^{bob_private} mod {prime} = {bob_shared}"
    )
    print(f"[DH] Verifikasi: s_A == s_B -> {alice_shared == bob_shared}")

    if alice_shared != bob_shared:
        raise RuntimeError("Shared secret Alice dan Bob tidak sama.")
    return alice_shared, bob_shared


@dataclass(frozen=True)
class ElGamalKeyPair:
    """Pasangan kunci ElGamal: private key x dan public key (p, g, y)."""

    prime: int
    generator: int
    private_key: int
    public_key: int


def generate_elgamal_keys(
    prime: int = DEFAULT_PRIME, generator: int = DEFAULT_GENERATOR
) -> ElGamalKeyPair:
    """Membuat kunci ElGamal dengan y = g^x mod p."""
    validate_parameters(prime, generator)
    private_key = choose_secret(prime)
    # y = g^x mod p adalah komponen public key yang diturunkan dari x.
    public_key = pow(generator, private_key, prime)
    print("\n[ElGamal] Pembentukan kunci:")
    print(f"[ElGamal] Parameter publik: p = {prime}, g = {generator}")
    print(f"[ElGamal] Private key: x = {private_key} (rahasia)")
    print(
        f"[ElGamal] Public key: y = g^x mod p = "
        f"{generator}^{private_key} mod {prime} = {public_key}"
    )
    return ElGamalKeyPair(prime, generator, private_key, public_key)


def elgamal_encrypt(message: int, key_pair: ElGamalKeyPair) -> tuple[int, int, int]:
    """Mengenkripsi m menjadi (c1, c2), sekaligus mengembalikan k untuk logging."""
    prime = key_pair.prime
    if not 0 <= message < prime:
        raise ValueError(f"Pesan m harus berada pada rentang 0 <= m < p ({prime}).")

    # k adalah ephemeral private key; k harus nonzero agar invers tersedia saat
    # dekripsi dan dipilih ulang jika secara acak berada di luar domain.
    k = choose_secret(prime)
    # c1 = g^k mod p membawa komponen ephemeral key ke ciphertext.
    c1 = pow(key_pair.generator, k, prime)
    # shared = y^k mod p = (g^x)^k mod p adalah faktor penyamaran pesan.
    shared = pow(key_pair.public_key, k, prime)
    # c2 = m * y^k mod p menyembunyikan m di dalam ciphertext.
    c2 = (message * shared) % prime
    print("\n[ElGamal] Proses enkripsi:")
    print(f"[ElGamal] Plaintext: m = {message}")
    print(f"[ElGamal] Ephemeral key: k = {k} (rahasia dan hanya dipakai sekali)")
    print(f"[ElGamal] c1 = g^k mod p = {key_pair.generator}^{k} mod {prime} = {c1}")
    print(f"[ElGamal] y^k mod p = {key_pair.public_key}^{k} mod {prime} = {shared}")
    print(f"[ElGamal] c2 = m * y^k mod p = {message} * {shared} mod {prime} = {c2}")
    print(f"[ElGamal] Ciphertext: (c1, c2) = ({c1}, {c2})")
    return c1, c2, k


def elgamal_decrypt(
    ciphertext: tuple[int, int], key_pair: ElGamalKeyPair
) -> int:
    """Mengembalikan plaintext dari ciphertext menggunakan private key x."""
    c1, c2 = ciphertext
    prime = key_pair.prime
    if not 0 <= c1 < prime or not 0 <= c2 < prime:
        raise ValueError("Komponen ciphertext harus berada pada rentang modulo p.")

    # shared = c1^x mod p = (g^k)^x mod p = g^(kx) mod p.
    shared = pow(c1, key_pair.private_key, prime)
    # shared_inverse = (g^(kx))^(-1) mod p untuk membatalkan faktor penyamaran.
    shared_inverse = modular_inverse(shared, prime)
    # m = c2 * shared^(-1) mod p = m*y^k*(y^k)^(-1) mod p.
    message = (c2 * shared_inverse) % prime
    print("\n[ElGamal] Proses dekripsi:")
    print(f"[ElGamal] shared = c1^x mod p = {c1}^{key_pair.private_key} mod {prime} = {shared}")
    print(f"[ElGamal] shared^(-1) mod p = {shared_inverse}")
    print(f"[ElGamal] m = c2 * shared^(-1) mod p = {c2} * {shared_inverse} mod {prime} = {message}")
    return message


def main() -> None:
    """Menjalankan demonstrasi lengkap dengan plaintext integer yang mudah dicek."""
    diffie_hellman()

    key_pair = generate_elgamal_keys()
    plaintext = 123
    ciphertext = elgamal_encrypt(plaintext, key_pair)[:2]
    recovered = elgamal_decrypt(ciphertext, key_pair)
    print(f"[ElGamal] Verifikasi: plaintext == hasil dekripsi -> {plaintext == recovered}")
    if recovered != plaintext:
        raise RuntimeError("Hasil dekripsi tidak sama dengan plaintext.")


if __name__ == "__main__":
    main()
