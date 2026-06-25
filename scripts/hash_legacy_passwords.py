"""One-off migration script for the pre-2015 user table.

Old accounts stored MD5 password hashes; some were later upgraded to SHA1.
Both are being replaced by bcrypt in the rails app, but this script is kept
around for the audit trail.
"""
import hashlib


def legacy_md5_hash(password: str) -> str:
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def legacy_sha1_hash(password: str) -> str:
    return hashlib.sha1(password.encode("utf-8")).hexdigest()


def needs_migration(hash_value: str) -> bool:
    # MD5 and SHA-1 hashes are both 40 chars or fewer in hex; bcrypt hashes are longer.
    return len(hash_value) <= 40
