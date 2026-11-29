# 🗡️ CTF Crypto Toolkit

This repository contains my personal collection of Python exploits and scripts developed to solve Cryptography and Hardware challenges during Capture The Flag (CTF) competitions.

The toolkit covers a variety of attack vectors, from breaking classic algorithms (RSA, AES, ..) to exploiting hardware vulnerabilities (LFSR) and side-channel data.

> **Highlight:** Looking for something more advanced? Check out my standalone exploits: [https://github.com/Vashak/ChaCha20-Linear-Exploit]
[https://github.com/Vashak/Triwizard-Maze-Exploit]

## 🧰 The Arsenal

Below is an index of the exploits available in this toolkit. Files are organized into specific directories based on their cryptographic domain.

| Script | Category | Vulnerability | Description |
| :--- | :--- | :--- | :--- |
| **`rng_time_seed_exploit.py`** | PRNG | State Recovery & Time Seed | Extracts a custom RNG internal state via modular inverse and brute-forces the server's timestamp seed. |
| **`mt19937_state_clone.py`** | PRNG | MT19937 State Recovery | Collects 624 consecutive outputs to reconstruct the internal state of Python's Mersenne Twister. |
| **`aes_ctr_recycle.py`** | Block Ciphers | Counter Sync & Keystream | Exploits nonce length manipulation to sync the AES-CTR counter and extract the exact keystream. |
| **`des_ecb_oracle_bypass.py`**| Block Ciphers | ECB Determinism | Exploits DES-ECB mode by forcing a known padding block to leak a hidden OTP layer. |
| **`cbc_padding_oracle.py`** | Block Ciphers | CBC Padding Oracle | Exploits verbose PKCS#7 padding errors to perform a byte-by-byte decryption. |
| **`cbc_bit_flipping.py`** | Block Ciphers | CBC Bit-Flipping | Alters the IV of a CBC token via XOR to manipulate the decrypted plaintext, bypassing authentication. |
| **`chacha20_null_leak.py`** | Stream Ciphers| Null-Byte Injection | Leaks the raw ChaCha20 keystream by injecting null bytes, enabling full decryption. |
| **`stream_kpa_sliding.py`** | Stream Ciphers| Known Plaintext (KPA) | Extracts a keystream segment using a known plaintext-ciphertext pair and slides it across the target. |
| **`xor_stream_collapse.py`** | Stream Ciphers| Known Plaintext (1 Byte) | Uses a single known plaintext byte to collapse an XOR equation and recover the static secret key. |
| **`dsa_linear_nonce.py`** | Asymmetric | Linear Nonce (*k*) | Recovers the DSA private key *x* by solving a modular linear system built from related nonces. |
| **`rsa_common_factor_gcd.py`**| RSA | Prime Reuse (GCD) | Exploits poor prime generation by calculating the GCD of multiple RSA moduli to extract shared factors. |
| **`timing_side_channel.py`** | Side-Channel | Timing Leak | Exploits an insecure string comparison by measuring server response latency to leak the flag. |
| **`elf_error_oracle.py`** | Side-Channel | Error-Based Oracle | Brute-forces a local ELF binary by monitoring stdout/stderr for specific error strings. |
| **`lfsr_bruteforce.py`** | Hardware/LFSR | State Space Exhaustion | Performs an offline brute-force of a 6-bit LFSR's seed, tap mask, and endianness. |
| **`rsa_key_selection.py`** | RSA | Signature Forgery (Smooth Primes) | Exploits insecure RSA factor input by generating smooth primes to solve the Discrete Logarithm Problem (DLP) using Pohlig-Hellman and CRT. |
| **`sha1_length_extension.py`** | Hashes & MACs | Length Extension & Truncation | Exploits a SHA1 length extension attack on a Base64 MAC, chained with an insecure `split()` logic to truncate original parameters and inject malicious ones. |
| **`aes_hash_collision.py`** | Hashes & MACs | Padding-as-Key Collision | Exploits a custom AES-based hash function by using predictable PKCS#7 padding as a decryption key to forge a 16-byte collision against a 32-byte target. |
| **`des_whitening_bypass.py`** | Block Ciphers | ECB Determinism & Whitening | Exploits 3DES-ECB block alignment and predictable padding to bypass a custom XOR whitening layer and extract the hidden OTP. |
| **`rsa_negative_modulo_bypass.py`** | RSA | Negative Modulo & Divisor Trap Bypass | Exploits an RSA decryption oracle by sending a negative ciphertext to extract -m mod n. Bypasses the divisor firewall and avoids the universal -1 divisibility trap through strict operation ordering. |
| **`dh_small_exponent.py`** | Asymmetric | Weak DH Exponent | Exploits a drastically reduced exponent search space (1024) to recover DH private keys and decrypt AES-ECB payloads. |
| **`dh_oracle_impersonation.py`** | Asymmetric | Oracle / Key Reuse | Exploits a DH oracle by feeding it specific public parameters to force the calculation and leakage of a past shared secret. |
| **`dh_smooth_prime_injection.py`** | Asymmetric | Smooth Prime Injection | Exploits a smooth prime modulus to solve the Discrete Logarithm Problem (DLP) using the Pohlig-Hellman algorithm. |
| **`rsa_square_modulus.py`** | Asymmetric | Square Modulus ($n = p^2$) | Exploits an RSA implementation where the modulus $N$ is a perfect square, allowing for immediate factorization and private key recovery. |
| **`multi_prime_rsa_factordb.py`** | RSA | Multi-Prime Factorization | Exploits a Multi-Prime RSA implementation where $n$ is composed of 16 small 64-bit primes. Utilizes `factordb-pycli` to instantly fetch prime factors via API, bypassing local CPU constraints, and reconstructs the Euler's totient to decrypt the ciphertext and retrieve the flag. |
| **`rsa_birthday_paradox.py`** | RSA | Common Factor Extraction | Exploits a small prime pool in RSA key generation. Collects multiple moduli via pwntools, finds a shared prime using GCD (Birthday Paradox), and decrypts the targeted ciphertext. |
| **`hastads_broadcast.py`** | RSA | Low Exponent & CRT | Exploits RSA with e=5 by collecting 5 ciphertexts of the same message and fusing them via the Chinese Remainder Theorem to compute the exact integer root. |
| **`rsa_flawed_keygen.py`** | RSA | Flawed Keygen & Quadratic Equation | Exploits an improper generation of q where q = inverse(e, p), allowing a brute-force of a small parameter k to solve a quadratic equation for the prime factor p. |
| **`rsa_repeated_squaring.py`** | RSA | Non-invertible `e` ($$2^{16}$$) | Exploits $$2^{16}$$ by extracting 16 consecutive modular square roots through a quadratic residue expansion tree, operating entirely within $\mathbb{Z}_p$. |
| **`rsa_lsb_oracle.py`** | RSA | LSB Oracle & Modulus Extraction | Extracts a hidden RSA modulus using chosen plaintexts, then exploits a 3-bit LSB decryption oracle by iteratively multiplying the ciphertext by the encrypted modular inverse of 8, algebraically purifying the output to recover the flag. |

---

## ⚠️ Disclaimer

*All scripts were developed for educational purposes and authorized CTF competitions. Do not use them against real systems without explicit permission.*
