import requests
import os
import sys
import subprocess
import threading
import copy
import time

from . import keyring as bao_keyring

CA_BUNDLE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'internal.root.crt')

bao_url = "https://vault.internal/v1"

_last_token = None
_last_token_time = None
_token_lock = threading.Lock()

KEY_NAME = "bao:token"

TOKEN_RELOAD_TIME = 10 # 10s

def check_token_storage():
    """Error if there is nowhere to save the token (on Linux - no SSH session keyring)."""
    if sys.platform.startswith("linux"):
        bao_keyring.session_keyring()

def save_token(token: str, ttl: int = 0):
    """Linux - session keyring (with a lifetime of ttl seconds); Windows - BAO_TOKEN in the user environment."""
    if sys.platform.startswith("linux"):
        bao_keyring.store(KEY_NAME, token, timeout=ttl)
        print(f"Token saved in the session keyring ({KEY_NAME}"
              + (f", expires in {ttl} s" if ttl else "") + ").")
    elif sys.platform == "win32":
        os.environ["BAO_TOKEN"] = token
        # save in the user environment: available in new consoles
        subprocess.run(["setx", "BAO_TOKEN", token], check=True, stdout=subprocess.DEVNULL)
        print("BAO_TOKEN saved in the user environment (available in new consoles).")
    else:
        raise Exception(f"Saving the token is not supported on {sys.platform}")

def load_token() -> str:
    """Saved token: Linux - session keyring, then BAO_TOKEN;
    Windows - process BAO_TOKEN, then the user environment."""
    if sys.platform.startswith("linux"):
        token = bao_keyring.load(KEY_NAME)
        if token:
            return token
    token = os.environ.get("BAO_TOKEN", "")
    if not token and sys.platform == "win32":
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as key:
                token = winreg.QueryValueEx(key, "BAO_TOKEN")[0]
        except FileNotFoundError:
            pass
    return token

def clear_token():
    """Deletes the saved token."""
    if sys.platform.startswith("linux"):
        if bao_keyring.remove(KEY_NAME):
            print("Token removed from the session keyring.")
        return
    os.environ.pop("BAO_TOKEN", None)
    if sys.platform != "win32":
        return
    import ctypes
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, "BAO_TOKEN")
    except FileNotFoundError:
        return
    # notify the system so that new consoles do not get the old value
    HWND_BROADCAST, WM_SETTINGCHANGE, SMTO_ABORTIFHUNG = 0xFFFF, 0x001A, 0x0002
    ctypes.windll.user32.SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, "Environment",
                                             SMTO_ABORTIFHUNG, 5000, None)
    print("BAO_TOKEN removed from the user environment.")

def _token_stale() -> bool:
    # token not loaded, or loaded from storage and older than TOKEN_RELOAD_TIME (a set_token token never expires)
    return _last_token is None or (_last_token_time is not None and _last_token_time + TOKEN_RELOAD_TIME < time.time())

def get_token() -> str:
    """Token for requests: the one set by set_token, otherwise the one saved by bao-login
    (reloaded at most once every TOKEN_RELOAD_TIME seconds). Thread-safe."""
    global _last_token_time, _last_token
    if _token_stale():
        with _token_lock:
            if _token_stale():   # check again: another thread may have updated the token
                token = load_token()
                if not token:
                    raise Exception("Token not found: run bao-login")
                _last_token, _last_token_time = token, time.time()
    return _last_token

def set_token(bao_token:str):
    """Sets a permanent token for all requests (instead of the one saved by bao-login)."""
    global _last_token_time, _last_token
    if not bao_token:
        raise Exception("Token not specified")
    with _token_lock:
        _last_token, _last_token_time = bao_token, None

def get_headers(token:str=None) -> dict:
    return {"X-Vault-Token": token or get_token()}

def api_errors(r: requests.Response) -> str:
    """Error text from an API response (or the HTTP code)."""
    try:
        errs = r.json().get("errors")
    except ValueError:
        errs = None
    return "; ".join(errs) if errs else f"HTTP {r.status_code}"

def token_lookup(token:str=None) -> dict:
    """Token information (auth/token/lookup-self); defaults to get_token()."""
    r = requests.get(f"{bao_url}/auth/token/lookup-self", headers=get_headers(token), verify=CA_BUNDLE)
    if r.status_code != 200:
        raise Exception(f"Invalid token: {api_errors(r)}")
    return r.json()["data"]

def token_revoke(token:str=None):
    """Revokes the token (auth/token/revoke-self); defaults to get_token()."""
    r = requests.post(f"{bao_url}/auth/token/revoke-self", headers=get_headers(token), verify=CA_BUNDLE)
    if r.status_code not in (200, 204):
        raise Exception(f"Failed to revoke the token: {api_errors(r)}")

def print_token_info(info: dict):
    """Prints token information (except the secret 'id' itself)."""
    print("\nToken information:")
    keys = [k for k in sorted(info) if k != "id"]
    width = max(map(len, keys), default=0)
    for k in keys:
        v = info[k]
        if isinstance(v, list):
            v = ", ".join(map(str, v)) if v else "-"
        elif isinstance(v, dict):
            v = ", ".join(f"{dk}={dv}" for dk, dv in v.items()) if v else "-"
        elif v is None or v == "":
            v = "-"
        print(f"  {k:<{width}} : {v}")
    print()

def userpass_login(username:str, password:str, mount:str="userpass", totp=None) -> str:
    """Logs in with username/password and returns the token (does not save or set it).
    totp(name) -> TOTP code is called if the server requires MFA; without it - error."""
    r = requests.post(f"{bao_url}/auth/{mount}/login/{username}", json={"password": password}, verify=CA_BUNDLE)
    if r.status_code != 200:
        raise Exception(f"Login failed: {api_errors(r)}")
    auth = r.json().get("auth") or {}
    if auth.get("mfa_requirement"):
        if totp is None:
            raise Exception("TOTP required")
        auth = mfa_validate(auth["mfa_requirement"], totp)
    token = auth.get("client_token")
    if not token:
        raise Exception("The server did not return a token")
    return token

def mfa_validate(mfa_req:dict, totp) -> dict:
    """Completes MFA (TOTP) and returns the auth block with the token; totp(name) -> code."""
    payload = {}
    for name, constraint in (mfa_req.get("mfa_constraints") or {}).items():
        # one method from the 'any' list is enough for each constraint
        methods = constraint.get("any") or []
        method = next((m for m in methods if m.get("type") == "totp"), methods[0] if methods else None)
        if method is None:
            continue
        payload[method["id"]] = [totp(name)] if method.get("uses_passcode", True) else []
    r = requests.post(f"{bao_url}/sys/mfa/validate", verify=CA_BUNDLE,
                      json={"mfa_request_id": mfa_req["mfa_request_id"], "mfa_payload": payload})
    if r.status_code != 200:
        raise Exception(f"MFA failed: {api_errors(r)}")
    return r.json()["auth"]

def check_result(r):
    e = r.json().get('errors')
    if e:
        raise Exception(str(e))
    w = r.json().get('warnings')
    if w:
        raise Exception(str(w))
    if r.status_code == 200:
        return
    if r.status_code == 204:
        raise Exception("Entity not found")

def entity_lookup(alias_mount_accessor:str=None, alias_name:str=None, name:str=None):
    data = {}
    if name:
        data['name'] = name
    if alias_name:
        data['alias_name'] = alias_name
    if alias_mount_accessor:
        data['alias_mount_accessor'] = alias_mount_accessor
    r = requests.post(f"{bao_url}/identity/lookup/entity", json=data, headers=get_headers(), verify=CA_BUNDLE)
    r.raise_for_status()
    if r.status_code != 200:
        raise Exception(f"Entity not found {data}")
    return r.json()

# builds the key for an MFA token
def get_totp_key(alias_mount_accessor:str=None, alias_name:str=None, method_id:str="2dfc6966-0afe-be1e-5d54-bedff511cb00"):
    entity_id = entity_lookup(alias_mount_accessor=alias_mount_accessor, alias_name=alias_name)['data']['id']
    return {"method_id": method_id, "entity_id": entity_id}

# creates an MFA token
def totp_token_create(mfa_key:dict, account_name:str=None):
    import pyqrcode
    r = requests.post(f"{bao_url}/identity/mfa/method/totp/admin-generate", json=mfa_key, headers=get_headers(), verify=CA_BUNDLE)
    r.raise_for_status()
    check_result(r)
    data = r.json()['data']
    token_url = data['url']
    if account_name:
        token_url = token_url.replace(f":{mfa_key['entity_id']}", f":{account_name}")
    return pyqrcode.create(token_url)

# destroys the MFA token (if any)
def totp_token_destroy(mfa_key:dict):
    r = requests.post(f"{bao_url}/identity/mfa/method/totp/admin-destroy", json=mfa_key, headers=get_headers(), verify=CA_BUNDLE)
    r.raise_for_status()

def token_create(request:dict):
    r = requests.post(f"{bao_url}/auth/token/create", json=request, headers=get_headers(), verify=CA_BUNDLE)
    check_result(r)
    r.raise_for_status()
    return r.json()['auth']['client_token']

def issue_totp_creator(ttl='10m', max_ttl=None, renewable=False, display_name='totp creator', meta=[]):
    req = {
        "policies": ['totp creator'],
        "ttl": ttl,
        "renewable": renewable,
        "display_name": display_name,
        "meta": meta,
    }
    if max_ttl is not None:
        req['explicit_max_ttl'] = max_ttl
        req['ttl'] = max_ttl
    return token_create(req)

# splits a KV store path "<mount>/<path>": (mount point, KV version '1'/'2', path inside)
def kv_mount(path:str) -> tuple:
    path = path.strip('/')
    r = requests.get(f"{bao_url}/sys/internal/ui/mounts/{path}", headers=get_headers(), verify=CA_BUNDLE)
    r.raise_for_status()
    mount_info = r.json()['data']
    mount_path = mount_info['path'].strip('/')
    kv_version = str((mount_info.get('options') or {}).get('version', '1'))
    return mount_path, kv_version, path[len(mount_path):].strip('/')

# reads a secret from the KV store by a "<mount>/<path>" path, e.g. "secret/app/db";
# the KV version (1 or 2) is detected automatically, version - secret version (KV v2 only)
def kv_read(path:str, version:int=None) -> dict:
    mount_path, kv_version, secret_path = kv_mount(path)
    params = None
    if kv_version == '2':
        url = f"{bao_url}/{mount_path}/data/{secret_path}"
        if version is not None:
            params = {'version': version}
    else:
        if version is not None:
            raise Exception("Secret versions are supported only in KV v2")
        url = f"{bao_url}/{mount_path}/{secret_path}"

    r = requests.get(url, params=params, headers=get_headers(), verify=CA_BUNDLE)
    if r.status_code == 404:
        raise Exception(f"Secret not found: {path}")
    r.raise_for_status()
    data = r.json()['data']
    return data['data'] if kv_version == '2' else data

# list of keys in a KV store directory; subdirectories end with '/'; empty directory - []
def kv_keys(path:str) -> list:
    return _kv_keys(*kv_mount(path))

def _kv_keys(mount_path:str, kv_version:str, dir_path:str) -> list:
    prefix = f"{mount_path}/metadata" if kv_version == '2' else mount_path
    url = f"{bao_url}/{prefix}/{dir_path}".rstrip('/') + '/'
    r = requests.get(url, params={'list': 'true'}, headers=get_headers(), verify=CA_BUNDLE)
    if r.status_code == 404:
        return []
    r.raise_for_status()
    return r.json()['data']['keys']

# KV v2 secret metadata: current_version, created_time, updated_time, versions{...} etc.
def kv_metadata(path:str) -> dict:
    mount_path, kv_version, secret_path = kv_mount(path)
    if kv_version != '2':
        raise Exception("Metadata is supported only in KV v2")
    return _kv_metadata(mount_path, secret_path)

def _kv_metadata(mount_path:str, secret_path:str) -> dict:
    r = requests.get(f"{bao_url}/{mount_path}/metadata/{secret_path}", headers=get_headers(), verify=CA_BUNDLE)
    if r.status_code == 404:
        raise Exception(f"Secret not found: {mount_path}/{secret_path}")
    r.raise_for_status()
    return r.json()['data']

# KV store directory contents with metadata:
# [{'key': name, 'dir': True/False, 'metadata': dict or None (subdirectory or KV v1)}]
def kv_list(path:str) -> list:
    mount_path, kv_version, dir_path = kv_mount(path)
    result = []
    for key in _kv_keys(mount_path, kv_version, dir_path):
        item = {'key': key, 'dir': key.endswith('/'), 'metadata': None}
        if kv_version == '2' and not item['dir']:
            item['metadata'] = _kv_metadata(mount_path, f"{dir_path}/{key}".lstrip('/'))
        result.append(item)
    return result

# thread-safe in-memory cache of KV store secrets: get(path) reads the secret with kv_read
# on first access and returns the stored value afterwards; clear() invalidates the cache
class KVCache:
    def __init__(self, reader=None):
        self._reader = reader or kv_read
        self._lock = threading.Lock()   # guards _values, _loading, _generation
        self._values = {}               # path -> secret read
        self._loading = {}              # path -> read lock (one request per path)
        self._generation = 0            # incremented in clear() so a stale read is not stored

    def get(self, path:str) -> dict:
        key = path.strip('/')
        with self._lock:
            if key in self._values:
                return self._values[key]
            load_lock = self._loading.setdefault(key, threading.Lock())
        # concurrent requests for the same path wait for the first one instead of reading again
        with load_lock:
            with self._lock:
                if key in self._values:
                    return copy.deepcopy(self._values[key])
                generation = self._generation
            value = self._reader(key)   # exceptions are not cached
            with self._lock:
                if generation == self._generation:
                    self._values[key] = value
            return copy.deepcopy(value)

    def clear(self):
        with self._lock:
            self._values.clear()
            self._loading.clear()
            self._generation += 1

kv = KVCache()

def run(main):
    """Runs a CLI tool: errors go to stderr without a traceback, Ctrl+C - exit code 130."""
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)
