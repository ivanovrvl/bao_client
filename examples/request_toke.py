import bao

bao.utils.load_token = bao.utils.userpass_login('admin', 'password')

print(bao.kv.get("secrets/admin"))