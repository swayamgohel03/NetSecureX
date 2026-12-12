import hashlib

class HashGenerator:
    """
    Cryptographic hash generator and educational digest analyzer.
    Computes MD5, SHA-1, SHA-256, and SHA-512 digests using Python hashlib.
    """

    EDUCATIONAL_NOTES = {
        "MD5": {
            "name": "MD5 (Message Digest 5)",
            "digest_bits": 128,
            "security_status": "DEPRECATED / INSECURE",
            "description": "Legacy hash algorithm. Not recommended for security-sensitive integrity or password storage. Highly susceptible to collision attacks.",
            "use_case": "Non-cryptographic checksums and legacy file verification only."
        },
        "SHA-1": {
            "name": "SHA-1 (Secure Hash Algorithm 1)",
            "digest_bits": 160,
            "security_status": "DEPRECATED / INSECURE",
            "description": "Legacy algorithm. Not recommended for modern security applications. Collision attacks demonstrated practically (SHAttered, 2017).",
            "use_case": "Git commit object identification (historical) and legacy checksums."
        },
        "SHA-256": {
            "name": "SHA-256 (Secure Hash Algorithm 256-bit)",
            "digest_bits": 256,
            "security_status": "SECURE / RECOMMENDED",
            "description": "Modern cryptographic hash from the SHA-2 family. Widely standardized across TLS certificates, digital signatures, and blockchain.",
            "use_case": "Software integrity verification, digital signatures, HMAC, and message authentication."
        },
        "SHA-512": {
            "name": "SHA-512 (Secure Hash Algorithm 512-bit)",
            "digest_bits": 512,
            "security_status": "SECURE / HIGH-STRENGTH",
            "description": "Modern cryptographic hash from the SHA-2 family with a 512-bit state. Highly resilient against cryptanalytic attacks.",
            "use_case": "High-assurance data verification, cryptographic key derivation primitives, and forensic evidence sealing."
        }
    }

    THEORY_NOTE = (
        "Hashing is a one-way mathematical transformation that produces a fixed-length digest from variable-length input. "
        "Hashing is fundamentally different from encryption because a cryptographic hash cannot be decrypted or reversed. "
        "IMPORTANT: Standard fast hashing (like raw SHA-256) is NOT suitable on its own for password storage; "
        "password storage requires salted, computationally expensive key derivation functions like Argon2, bcrypt, or PBKDF2."
    )

    @classmethod
    def generate(cls, text: str) -> dict:
        text_bytes = (text or "").encode('utf-8')
        
        md5_digest = hashlib.md5(text_bytes).hexdigest()
        sha1_digest = hashlib.sha1(text_bytes).hexdigest()
        sha256_digest = hashlib.sha256(text_bytes).hexdigest()
        sha512_digest = hashlib.sha512(text_bytes).hexdigest()

        return {
            "input_length": len(text or ""),
            "theory_note": cls.THEORY_NOTE,
            "results": [
                {
                    "algorithm": "MD5",
                    "hash": md5_digest,
                    "length": len(md5_digest),
                    "bits": 128,
                    "status": "LEGACY",
                    "badge_color": "danger",
                    "info": cls.EDUCATIONAL_NOTES["MD5"]["description"],
                    "use_case": cls.EDUCATIONAL_NOTES["MD5"]["use_case"]
                },
                {
                    "algorithm": "SHA-1",
                    "hash": sha1_digest,
                    "length": len(sha1_digest),
                    "bits": 160,
                    "status": "LEGACY",
                    "badge_color": "warning",
                    "info": cls.EDUCATIONAL_NOTES["SHA-1"]["description"],
                    "use_case": cls.EDUCATIONAL_NOTES["SHA-1"]["use_case"]
                },
                {
                    "algorithm": "SHA-256",
                    "hash": sha256_digest,
                    "length": len(sha256_digest),
                    "bits": 256,
                    "status": "SECURE",
                    "badge_color": "success",
                    "info": cls.EDUCATIONAL_NOTES["SHA-256"]["description"],
                    "use_case": cls.EDUCATIONAL_NOTES["SHA-256"]["use_case"]
                },
                {
                    "algorithm": "SHA-512",
                    "hash": sha512_digest,
                    "length": len(sha512_digest),
                    "bits": 512,
                    "status": "SECURE",
                    "badge_color": "success",
                    "info": cls.EDUCATIONAL_NOTES["SHA-512"]["description"],
                    "use_case": cls.EDUCATIONAL_NOTES["SHA-512"]["use_case"]
                }
            ]
        }
