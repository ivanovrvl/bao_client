# Утилиты OpenBao

Пакет `bao` для работы с OpenBao (`https://vault.internal`): библиотека для своих скриптов и утилиты командной строки (вход и выход, токены, KV store, управление TOTP (MFA) для пользователей `userpass`).

## Установка

```sh
pip install .              # из каталога проекта
pip install .[totp]        # с pyqrcode для bao-totp-qrcode
pip install -e .           # для разработки: изменения в коде видны без переустановки
```

Сертификат CA `internal.root.crt` входит в пакет и передаётся в каждый запрос (`verify`). Глобальные настройки `requests` пакет не меняет.

Утилиты устанавливаются как команды `bao-login`, `bao-kv-read` и т. д. Без установки их можно запустить из каталога проекта: `python -m bao <команда>`, например `python -m bao kv-read secret/app/db`.

## Использование в своём коде

```python
import bao

secret = bao.kv_read("secret/app/db")    # dict полей секрета; токен, сохранённый bao-login
bao.kv_list("secret/app")                # содержимое каталога с метаданными

password = bao.kv.get("secret/app/db")["password"]   # общий потокобезопасный кеш секретов
bao.kv.clear()                           # сбросить кеш

bao.set_token(token)                     # постоянный токен для всех запросов вместо сохранённого
```

Сохранённый токен перечитывается не чаще раза в `TOKEN_RELOAD_TIME` секунд (10), поэтому новый вход через `bao-login` подхватывается работающим процессом без перезапуска.

Вход из кода (токен возвращается, но не сохраняется):

```python
token = bao.userpass_login("admin", password, totp=lambda name: input("TOTP: "))
bao.token_lookup(token)     # информация о токене
bao.token_revoke(token)     # отзыв
```

## Хранение токена

`bao-login` сохраняет токен, остальные скрипты берут его оттуда же.

| ОС | Где хранится |
|----|--------------|
| Linux | Сессионный keyring ядра (`keyctl`), ключ `bao:token`. Ключ доступен только процессам текущей SSH-сессии, удаляется по истечении TTL токена и при выходе из сессии. Если в keyring токена нет, используется переменная `BAO_TOKEN`. |
| Windows | Переменная `BAO_TOKEN` в окружении пользователя (`setx`). |

Если в Linux нет отдельного сессионного keyring, создайте его:

```sh
keyctl new_session      # оболочка с новым keyring (пакет keyutils)
```

Чтобы keyring создавался автоматически при каждом входе по SSH, добавьте в `/etc/pam.d/sshd`:

```
session    optional     pam_keyinit.so force revoke
```

## Утилиты

### bao-login

Вход. Способы аутентификации:

- `token` (`0`) — проверка существующего токена;
- `userpass` (`1`) — имя и пароль, при необходимости код TOTP.

Выводит информацию о токене и сохраняет его. Если способ не указан, спрашивает его.

| Параметр | Описание |
|----------|----------|
| `-m`, `--method` | `token`, `userpass` (или `0`, `1`) |
| `-u`, `--user` | имя пользователя для userpass; сам по себе означает `-m userpass` |
| `--mount` | путь монтирования userpass (по умолчанию `userpass`) |

Пароль и токен всегда вводятся интерактивно: в командной строке их видно в списке процессов.

```sh
bao-login
bao-login -m token
bao-login -u admin
```

### bao-logout

Отзывает сохранённый токен на сервере (`revoke-self`) и удаляет его из хранилища. Если сохранённого токена нет, спрашивает его.

```sh
bao-logout
```

### bao-token

Создаёт новый (дочерний) токен на основе сохранённого и выводит его. Параметры, которые не указаны, наследуются от текущего токена.

| Параметр | Описание |
|----------|----------|
| `--ttl` | время жизни, например `30m`, `1h` |
| `--max-ttl` | предельное время жизни с учётом продлений |
| `--renewable` / `--no-renewable` | можно ли продлевать токен |
| `-p`, `--policy` | политика нового токена, можно указать несколько раз |
| `-n`, `--display-name` | отображаемое имя |

```sh
bao-token --ttl 30m --max-ttl 2h --renewable -p my-policy
```

### bao-totp-token

Выпускает токен с политикой `totp creator` для создания TOTP-секретов. Принимает те же `--ttl`, `--max-ttl`, `--renewable`, что и `bao-token`. По умолчанию токен живёт 10 минут и не продлевается. Нужен сохранённый токен.

```sh
bao-totp-token
bao-totp-token --ttl 30m --max-ttl 30m
```

### bao-totp-qrcode

Создаёт TOTP-секрет для пользователя `userpass` и выводит в консоль QR-код для приложения-аутентификатора. Нужен сохранённый токен. В консоли Windows QR-код не отображается.

```sh
bao-totp-qrcode <username>
```

### bao-totp-delete

Удаляет TOTP-секрет пользователя `userpass`. Токен передаётся аргументом.

```sh
bao-totp-delete <token> <username>
```

### bao-kv-read

Читает секрет из KV store и выводит его. Путь указывается вместе с точкой монтирования: `<mount>/<path>`. Версия KV (1 или 2) определяется автоматически. Нужен сохранённый токен.

| Параметр | Описание |
|----------|----------|
| `-v`, `--version` | версия секрета (только KV v2); по умолчанию текущая |
| `-f`, `--field` | вывести только значение поля (удобно в скриптах) |
| `-j`, `--json` | вывести в формате JSON |

```sh
bao-kv-read secret/app/db
bao-kv-read secret/app/db -f password
bao-kv-read secret/app/db -v 3 -j
```

### bao-kv-list

Показывает содержимое каталога KV store. Для секретов KV v2 выводит текущую версию, число версий, состояние (`active`, `deleted`, `destroyed`) и время изменения. Если путь указывает на секрет KV v2, выводит его метаданные и список всех версий. `-j` выводит JSON. Нужен сохранённый токен.

```sh
bao-kv-list secret
bao-kv-list secret/app
bao-kv-list secret/app/db
```

## Модули

- `bao/utils.py` — токен (`get_token`, `set_token`, `save_token`, `load_token`, `clear_token`), вход (`userpass_login`, `token_lookup`, `token_revoke`), TOTP, KV store (`kv_read`, `kv_keys`, `kv_list`, `kv_metadata`), кеш `KVCache` и общий `kv`. Основное доступно прямо из `bao`.
- `bao/keyring.py` — доступ к keyring ядра Linux через `ctypes` (`add_key`, `keyctl`).
- `bao/cli/` — утилиты командной строки (`login.py`, `logout.py`, `token.py`, `kv_read.py`, `kv_list.py`, `totp_*.py`).
