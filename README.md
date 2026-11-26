# Crypto Lab

Dashboard web sederhana untuk mempelajari Diffie-Hellman Key Exchange dan
ElGamal Encryption/Decryption dari nol. Tidak ada library kriptografi
eksternal; operasi inti menggunakan integer Python dan `pow(..., ..., ...)`.

## Menjalankan

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```

Buka `http://127.0.0.1:5000` di browser. Isi p, g, dan private key secara
manual, atau kosongkan field tersebut untuk memakai nilai default/random.
Plaintext ElGamal adalah integer dalam rentang `0 <= m < p`.

Parameter yang digunakan hanya berukuran kecil agar mudah diverifikasi dan
tidak boleh dipakai untuk data nyata.
