# auth

**[English](README.md)** · **[Русский](README.ru.md)**

Сессионной авторизации нет: проверка идёт асимметричной подписью.

```console
tests/test_auth.py::test_register_success PASSED                                   [ 20%]
tests/test_auth.py::test_register_ec_key_rejected PASSED                           [ 40%]
tests/test_auth.py::test_protected_route_success PASSED                            [ 60%]
tests/test_auth.py::test_replay_attack_atomic_block PASSED                         [ 80%]
tests/test_auth.py::test_invalid_base64_signature PASSED                           [100%]
```
