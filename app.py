"""Web dashboard untuk demonstrasi Diffie-Hellman dan ElGamal."""

from flask import Flask, jsonify, render_template, request
from typing import Optional

from dh import DEFAULT_GENERATOR, DEFAULT_PRIME, exchange
from elgamal import decrypt, encrypt, generate_keys

app = Flask(__name__)


def optional_int(form, field_name: str) -> Optional[int]:
    value = form.get(field_name, "").strip()
    return None if value == "" else int(value)


@app.get("/")
def index():
    return render_template(
        "index.html",
        default_prime=DEFAULT_PRIME,
        default_generator=DEFAULT_GENERATOR,
    )


@app.post("/api/run")
def run_operation():
    try:
        form = request.form
        operation = form.get("operation", "")
        prime = optional_int(form, "prime")
        generator = optional_int(form, "generator")
        if prime is None:
            prime = DEFAULT_PRIME
        if generator is None:
            generator = DEFAULT_GENERATOR

        if operation == "dh":
            result = exchange(
                prime,
                generator,
                optional_int(form, "alice_private"),
                optional_int(form, "bob_private"),
            )
            return jsonify({"ok": True, "title": "Diffie-Hellman", "result": result})

        if operation == "elgamal":
            message = optional_int(form, "message")
            if message is None:
                raise ValueError("Plaintext wajib diisi.")
            key_pair, key_trace = generate_keys(
                prime, generator, optional_int(form, "private_key")
            )
            ciphertext, encryption_trace = encrypt(
                message, key_pair, optional_int(form, "ephemeral_key")
            )
            recovered, decryption_trace = decrypt(ciphertext, key_pair)
            return jsonify(
                {
                    "ok": True,
                    "title": "ElGamal",
                    "result": {
                        "parameters": {"p": prime, "g": generator},
                        "private_key": key_pair.private_key,
                        "public_key": key_pair.public_key,
                        "ciphertext": {"c1": ciphertext[0], "c2": ciphertext[1]},
                        "recovered_message": recovered,
                        "trace": key_trace + encryption_trace + decryption_trace,
                    },
                }
            )
        raise ValueError("Operasi tidak dikenali.")
    except (TypeError, ValueError) as error:
        return jsonify({"ok": False, "error": str(error)}), 400


if __name__ == "__main__":
    app.run(debug=True)
