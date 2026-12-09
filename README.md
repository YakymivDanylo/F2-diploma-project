# Децентралізована система верифікації документів на основі власної реалізації блокчейн-технології

> Дипломна робота

## Актуальність

Підробка дипломів, сертифікатів та інших офіційних документів залишається поширеною проблемою, а традиційна верифікація (запити до установи, що видала документ) є повільною та незручною. Блокчейн дозволяє створити прозорий, незмінний реєстр, де автентичність документа перевіряється миттєво без посередників.

## Мета роботи

Розробити та дослідити спрощену блокчейн-систему для видачі та верифікації цифрових документів, включно з реалізацією та порівняльним аналізом алгоритмів консенсусу.

## Завдання

1. Дослідити принципи побудови блокчейн-систем та існуючі рішення (Blockcerts та ін.)
2. Реалізувати власний блокчейн на Python (структура блоків, хешування SHA-256, ланцюжок цілісності)
3. Реалізувати та порівняти алгоритми консенсусу (наприклад, Proof of Work та PBFT) за швидкістю, стійкістю до атак
4. Розробити веб-інтерфейс на React для видачі документів, їх верифікації за хешем та візуалізації блокчейну
5. Провести тестування системи на стійкість до типових атак (Sybil-атака, підробка задніх записів)

## Пояснювальна записка

- Зведений моноліт Розділів 1–2: [docs/export/F2_Diploma_Chapters_1-2_Yakymiv.docx](docs/export/F2_Diploma_Chapters_1-2_Yakymiv.docx); Google Docs — посилання буде додано після завантаження.
- Розділ 2 у Markdown: [docs/2_design.md](docs/2_design.md); навігація — [docs/README.md](docs/README.md).

## Технологічний стек

| Шар | Технології |
|---|---|
| Backend / блокчейн-вузол | Python, FastAPI, asyncio |
| Мережева взаємодія вузлів | REST, WebSocket |
| Хешування та структури даних | SHA-256, Merkle-дерева |
| Криптографічні підписи | ECDSA/RSA (бібліотека `cryptography`) |
| Frontend | React |
| Розгортання та мережа вузлів | Docker, docker-compose |
| Аналіз та візуалізація результатів дослідження | matplotlib, plotly |
| Децентралізоване зберігання документів (опційно) | IPFS |


## Запуск мережі вузлів (Docker)

Демо-мережа: чотири установи, по одному валідатору на установу (`node1…node4` ↔ `issuer1…issuer4`, `n = 4`, `f = 1`). Потрібні Docker з `docker compose` та Python-середовище проєкту (`pip install -e ".[dev]"`).

### Перший запуск

```bash
python docker/gen_demo_keys.py                    # ключі вузлів та установ + config/validators.json, config/issuers.json
docker compose build
docker compose --profile init run --rm init       # один раз на чисті томи: записує genesis-блок
docker compose up -d                              # PBFT; для PoW: CONSENSUS_MODE=pow docker compose up -d
```

Вузли доступні лише на `127.0.0.1`: `node1` — порт 8001, `node2` — 8002, `node3` — 8003, `node4` — 8004. Контейнер вважається готовим (`healthy`), коли `GET /node/info` повертає `serving = true`, тобто початкова синхронізація завершена. CORS дозволено лише для `http://localhost:5173` (змінна `CORS_ORIGINS`, без `*`).

Зупинка й повне скидання: `docker compose down -v`. **Зміна режиму консенсусу або складності PoW (`EXPECTED_DIFFICULTY`, за замовчуванням 16 бітів) вимагає `down -v` і нового `init`**, бо ланцюжки двох режимів несумісні.

Ключі кожного вузла лежать у `data/keys/<node_id>/` (у git не потрапляють); вузол монтує лише власний каталог, а entrypoint копіює ключі в tmpfs з правами `0600` і скидає права root (на Windows bind-mount показує права `0777`, які вузол відхилив би, тому ключі ніколи не читаються з нього напряму). Крок `init` відмовляється працювати, якщо ланцюжок або `.pbft-state.json` уже існують, — тоді скиньте мережу `docker compose down -v`. Кількість вузлів фіксована (4); масштабування понад 4 заплановано в Slice 35b.

### Демонстраційний сценарій

**Крок 1. Підняти мережу й показати установу кожного вузла.**

```bash
for p in 8001 8002 8003 8004; do curl -s http://127.0.0.1:$p/node/info; echo; done
```

У відповіді `GET /node/info` — `issuer_id` та `issuer_name` (Institution A–D), `n = 4`, `f = 1`, `peer_health` з трьома іншими вузлами, `chain_valid = true`.

**Крок 2. Видати документ в установі B (`node2`).**

```bash
HASH=$(printf 'diploma-demo' | sha256sum | cut -d' ' -f1)
curl -s -X POST http://127.0.0.1:8002/documents -H 'content-type: application/json' \
  -d "{\"hash\":\"$HASH\",\"metadata\":{\"title\":\"Diploma\"}}"
```

Відповідь `202`; якщо прийшла `503` (`no_primary` — первинний вузол ще узгоджується), повторіть за секунду.

**Крок 3. Перевірити документ в установі C (`node3`).**

```bash
curl -s http://127.0.0.1:8003/documents/$HASH
```

Відповідь містить `issuer_id = "issuer2"`, `issuer_name = "Institution B"`, `block_index` та Merkle-доказ; `chain_valid = true`.

**Крок 4. Зупинити `node4` (не первинний вузол у view 0) — мережа продовжує фіналізувати блоки.**

```bash
docker compose stop node4
# видайте ще один документ на node2 (як у кроці 2) — він з'явиться на node1–node3
docker compose start node4
curl -s http://127.0.0.1:8004/node/info    # дочекайтеся serving = true і tip_index, як у решти вузлів
```

**Крок 5. Зупинити `node3`, пошкодити його ланцюжок, запустити знову — самолікування.**

```bash
docker compose stop node3
docker run --rm --entrypoint python -v diploma_node3-data:/data diploma-node:latest -c "
import json
d = json.load(open('/data/chain.json'))
d['blocks'][1]['document_records'][0]['metadata'] = {'title': 'FORGED'}
json.dump(d, open('/data/chain.json', 'w'))"
docker compose start node3
docker compose logs node3 | grep first_invalid_index     # persisted chain is INVALID: first_invalid_index=1 ...
curl -s http://127.0.0.1:8003/node/info                  # згодом chain_valid = true
```

Вузол помічає пошкодження під час завантаження (у журналі `first_invalid_index`), синхронізується з валідним ланцюжком інших вузлів і відновлює `chain_valid = true`.

**Крок 6. Потік підроблених вузлів (Sybil).**

```bash
docker compose --profile flood run --rm flood
```

Скрипт реєструє 100 підписаних фіктивних пирів зсередини мережі (з хоста всі запити мали б одну IP-адресу й швидко вперлися б у ліміт 100 на 60 с). Вузол приймає їх лише як звичайних пирів: `n` і `f` у `GET /node/info` не змінюються, голосувати в PBFT вони не можуть, бо складу `ValidatorSet` задано статично.

### Перевірка

```bash
python -m pytest tests/node/test_compose_smoke.py tests/node/test_mixed_mode.py tests/node/test_init_chain.py tests/node/test_gen_demo_keys.py -v
python -m pytest tests/node/test_compose_failures.py -v    # потрібна зупинена демо-мережа (docker compose down)
```

Живі перевірки в `test_compose_smoke.py` пропускаються, якщо мережа не запущена; вони працюють в обох режимах. Щоб пропуск не маскувався зеленим результатом, задайте `REQUIRE_LIVE=1` (наприклад, `REQUIRE_LIVE=1 python -m pytest tests/node/test_compose_smoke.py -v`): тоді відсутня або не готова мережа дає помилку, а не пропуск.

### Запуск окремого вузла без Docker

```bash
python -m uvicorn node.main:app_from_env --factory --host 127.0.0.1 --port 8001 --workers 1 --no-proxy-headers
```

`--workers 1` обов'язковий: сесії та лічильники невдалих входів живуть у пам'яті одного процесу. `--no-proxy-headers` обов'язковий: інакше uvicorn довіряє заголовку `X-Forwarded-For` від `127.0.0.1`, і клієнт може підмінити свою IP-адресу в журналі аудиту та обійти блокування входу за IP. Облікові дані та токени передаються відкритим HTTP, тому до появи TLS 1.3 (Епік 6) підтримується лише демо-розгортання на `127.0.0.1`.
