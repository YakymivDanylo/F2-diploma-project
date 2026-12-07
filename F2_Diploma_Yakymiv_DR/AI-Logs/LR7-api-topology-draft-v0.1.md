# ЛР №7, Завдання 3 — чернетка v0.1 (до аудиту)

> Первинна карта маршрутів і опис потоку даних до краш-тесту. Зафіксовано без змін для протоколу AI Insights. Фінальна версія — `docs/2_design.md`, п. 2.5.6–2.5.7.

## Карта інтерфейсних маршрутів системи

| ID | Метод | URI | Вхідні параметри | Призначення / контейнер |
|---|---|---|---|---|
| API-REQ-01 | POST | /api/v1/documents | hash, metadata, issuer_id | Видача документа / Вузол |
| API-REQ-02 | GET | /api/v1/documents/{hash} | hash | Перевірка документа / Вузол |
| API-REQ-03 | GET | /api/v1/chain | — | Отримати весь ланцюг / Вузол |
| API-REQ-04 | GET | /api/v1/node/info | — | Стан вузла / Вузол |
| API-REQ-05 | GET | /api/v1/peers | — | Список пірів / Вузол |
| API-REQ-06 | POST | /api/v1/peers/register | node_id, host, port, public_key | Реєстрація піра / Вузол |
| API-REQ-07 | GET | /metrics | — | Метрики для Prometheus / Вузол |
| API-REQ-08 | WS | /ws/pbft | повідомлення PBFT | Консенсус / Вузол |
| API-REQ-09 | WS | /ws/blocks | блоки | Розсилка блоків / Вузол |

## Data Flow: видача документа

1. SPA рахує хеш файлу і надсилає POST /api/v1/documents з JSON `{hash, metadata, issuer_id}`.
2. Вузол перевіряє JSON, перевіряє чи немає дубліката.
3. Вузол підписує запис і кладе його в mempool.
4. Вузол повертає 200 OK.
5. Коли блок сформовано, вузол розсилає його іншим вузлам через /ws/blocks.

## Data Flow: верифікація

1. SPA рахує хеш і надсилає GET /api/v1/documents/{hash}.
2. Вузол шукає хеш і повертає запис та Merkle proof.
3. SPA показує результат.
