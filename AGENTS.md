<!-- Копия. Источник: agent-rules/profiles/nergan/tree/auth/AGENTS.md. Правь источник, затем запусти `ws sync`. -->
# auth — инструкции для AI-агентов

Сессия без пароля: запрос подписывается ключом, сервер проверяет подпись и анти-replay. Каноническая строка собирается в `app/domain/crypto_core.py`. Тесты — `pytest tests/test_auth.py`.

Это не клиент Netlazy и не его хранилище профилей. Туда не переноси правила ML-DSA и `user_id` из cutaway.

## Опыт

Новые уроки — `agent-rules/profiles/nergan/lessons/inbox/`; постоянные AGENTS свободно не переписывай.

## Скиллы

Перед багфиксом открой https://github.com/DietrichGebert/ponytail/blob/main/skills/ponytail/SKILL.md. Короткий diff не отменяет проверку подписи и анти-replay.

## Правила

- Формат канонической строки и нормализация host, path, query и content-type — контракт клиентов. Менять их только вместе с тестами и `client_example.py`.
- Секреты, ключи и `.env` не печатать и не коммитить.
- Коммит и пуш — только когда владелец прямо просит.
- EC-ключ регистрация отвергает. Не ослабляй это, чтобы «прошёл новый алгоритм», пока задача этого не просит.

## Craft Anything

См. `agent-rules/profiles/nergan/skills/craft-anything/SKILL.md`.

Каноническая строка подписи живёт в `app/domain/crypto_core.py` и в `tests/test_auth.py`. Чужую схему входа не вскрывать и этой строкой не подменять. Deep выключен. Менять host, path, query и content-type только вместе с тестами и `client_example.py`.
