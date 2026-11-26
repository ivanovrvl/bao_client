"""OpenBao (https://vault.internal) client library and command-line tools.

Example:
    import bao

    print(bao.kv_read("secret/app/db"))         # token saved by bao-login
    password = bao.kv.get("secret/app/db")["password"]   # shared secret cache

    bao.set_token(token)                        # permanent token instead of the saved one
"""
from .utils import (
    KVCache,
    check_token_storage,
    clear_token,
    get_token,
    kv,
    kv_keys,
    kv_list,
    kv_metadata,
    kv_read,
    load_token,
    save_token,
    set_token,
    token_create,
    token_lookup,
    token_revoke,
    userpass_login,
)

__all__ = [
    "KVCache",
    "check_token_storage",
    "clear_token",
    "get_token",
    "kv",
    "kv_keys",
    "kv_list",
    "kv_metadata",
    "kv_read",
    "load_token",
    "save_token",
    "set_token",
    "token_create",
    "token_lookup",
    "token_revoke",
    "userpass_login",
]
