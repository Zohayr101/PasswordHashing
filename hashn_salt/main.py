# hashn_salt/main.py
from argon2.low_level import hash_secret_raw, Type
import os, base64, hmac

DEFAULTS = {
    "time_cost": 3,
    "memory_cost": 65536,
    "parallelism": 2,
    "hash_len": 32,
    "salt_len": 16,
}

def _validate_params(t, m, p, hl, sl):
    if t < 1: raise ValueError("time_cost must be >= 1")
    if m < 8192: raise ValueError("memory_cost must be >= 8192 KiB")
    if p < 1: raise ValueError("parallelism must be >= 1")
    if not (16 <= hl <= 64): raise ValueError("hash_len must be between 16 and 64")
    if not (8 <= sl <= 32): raise ValueError("salt_len must be between 8 and 32")

def hash_password_verbose(password: str, *, time_cost: int = DEFAULTS["time_cost"],
                          memory_cost: int = DEFAULTS["memory_cost"],
                          parallelism: int = DEFAULTS["parallelism"],
                          hash_len: int = DEFAULTS["hash_len"],
                          salt_len: int = DEFAULTS["salt_len"]):
    if not password:
        raise ValueError("Password must not be empty.")
    _validate_params(time_cost, memory_cost, parallelism, hash_len, salt_len)
    salt = os.urandom(salt_len)
    raw = hash_secret_raw(
        password.encode("utf-8"),
        salt,
        time_cost=time_cost,
        memory_cost=memory_cost,
        parallelism=parallelism,
        hash_len=hash_len,
        type=Type.ID,
    )
    return {
        "params": {"t": time_cost, "m": memory_cost, "p": parallelism, "hash_len": hash_len},
        "salt": {"bytes": salt, "hex": salt.hex(), "b64": base64.b64encode(salt).decode("ascii")},
        "hash": {"bytes": raw, "hex": raw.hex(), "b64": base64.b64encode(raw).decode("ascii")},
    }

def verify_with_known_salt_and_params(password: str, *, salt_hex: str,
                                      time_cost: int, memory_cost: int,
                                      parallelism: int, hash_len: int,
                                      expected_hash_hex: str) -> bool:
    if not password:
        return False
    salt = bytes.fromhex(salt_hex)
    derived = hash_secret_raw(
        password.encode("utf-8"),
        salt,
        time_cost=time_cost,
        memory_cost=memory_cost,
        parallelism=parallelism,
        hash_len=hash_len,
        type=Type.ID,
    )
    expected = bytes.fromhex(expected_hash_hex)
    return hmac.compare_digest(derived, expected)
