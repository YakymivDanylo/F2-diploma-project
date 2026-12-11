# РОЗДІЛ 2. ОБҐРУНТУВАННЯ АРХІТЕКТУРНИХ РІШЕНЬ ТА ПРОЄКТУВАННЯ СИСТЕМИ

Розділ обґрунтовує архітектурний стиль і патерни проєктування (п. 2.1), описує архітектуру за моделлю C4 у форматі Diagrams-as-Code (Mermaid): контекст і контейнери (п. 2.2), компоненти серверного ядра (п. 2.3); специфікує контур безпеки (п. 2.4), міжсервісні контракти й топологію маршрутів ([openapi.yaml](api/openapi.yaml), п. 2.5), сценарії використання (п. 2.6), моделі даних і алгоритми критичних вузлів (п. 2.7) та їх інтеграційну верифікацію (п. 2.8). Усі елементи трасуються до вимог [SRS](srs.md) та рішення [ADR-0001](adr/0001-choice-of-technology.md). Посилання виду `SRS-FUN-NN` ведуть до відповідної вимоги у `srs.md`.

> Нумерацію підрозділів змінено в ЛР №7 під структуру пояснювальної записки: колишні пп. 2.1, 2.2, 2.4, 2.6, 2.7 тепер пп. 2.2, 2.3, 2.7.1–2.7.5, 2.7.6–2.7.8, 2.8; колишній п. 2.3 (ADR) — п. 2.1.5. Посилання на номери підрозділів у логах ЛР №5–6 в AI Insights відповідають старій нумерації.

## 2.1 Обґрунтування архітектурного стилю та патернів проєктування

Підрозділ обґрунтовує макростиль системи та патерни рівня коду, спираючись на діаграми C4 ([п. 2.2](#22-контекстне-та-контейнерне-моделювання-системи-c4-model), [п. 2.3](#23-компонентне-моделювання-та-опис-серверного-ядра)), рішення [ADR-0001](adr/0001-choice-of-technology.md) і цільові метрики [SRS](srs.md). Там, де цільова архітектура відрізняється від реалізованої в Епіках 1–3, це зазначено явно; повна відповідність наведена в [п. 2.3.1](#231-реалізація-як-побудовано-епіки-13-станом-на-2026-11-20).

### 2.1.1 Макростиль: реплікований модульний моноліт у P2P-мережі валідаторів

Система є мережею з n ідентичних вузлів (n ∈ {4, 7, 10}, [SRS-NFR-SCAL-02](srs.md#srs-nfr-scal-02)), де кожен заклад освіти керує рівно одним вузлом-валідатором. Кожен вузол — один процес Python (FastAPI, asyncio), який містить REST API, WebSocket-канали, консенсус, валідацію та сховище ланцюга. Усередині процесу код поділено на модулі з направленими залежностями (п. 2.1.2). Отже, на рівні контейнера вузол є **модульним монолітом**, а на рівні системи — **реплікованим автоматом станів** (replicated state machine): усі вузли застосовують ту саму послідовність блоків, порядок якої узгоджує консенсус PBFT (або PoW).

Мікросервісну декомпозицію (окремі сервіси видачі, консенсусу, сховища) відхилено з трьох причин:

1. **Критичний шлях консенсусу.** Раунд PBFT містить три фази обміну повідомленнями. Кожен додатковий мережевий перехід між сервісами одного вузла додається до кожної фази й зменшує запас до межі [SRS-NFR-PERF-03](srs.md#srs-nfr-perf-03) (p95 ≤ 2 с при n = 4).
2. **Атомарність запису.** Додавання блоку змінює ланцюг, mempool, кеш валідності та стан PBFT. В одному процесі це один критичний розділ під `asyncio.Lock`; у мікросервісах потрібна була б розподілена транзакція (Saga або 2PC) всередині кожного вузла.
3. **Ресурсний ліміт.** [SRS-NFR-INF-04](srs.md#srs-nfr-inf-04) обмежує вузол 1 vCPU та 512 МіБ ОЗП. Кілька процесів, кожен із власним інтерпретатором Python, власним TLS і власним healthcheck, витрачали б цей бюджет на інфраструктуру.

Масштабування в цій системі не означає збільшення пропускної здатності додаванням вузлів. Додавання вузла збільшує допустиму кількість збійних вузлів f = ⌊(n − 1)/3⌋, але й кількість повідомлень консенсусу. Для одного блоку PBFT (повідомлення `PrePrepare` первинного вузла зараховується як його `Prepare`) вузли надсилають n − 1 повідомлень `PrePrepare`, (n − 1)² повідомлень `Prepare` і n(n − 1) повідомлень `Commit`: 24 повідомлення при n = 4 і 180 при n = 10. Збільшення n у 2,5 раза збільшує трафік консенсусу в 7,5 раза (O(n²)), тому розмір мережі обмежено n ≤ 10, а пропускна здатність досягається пакетуванням записів у блоці.

**Відповідність стилю нефункціональним вимогам.**

| Вимога SRS | Цільове значення | Архітектурний механізм |
| --- | --- | --- |
| [PERF-01](srs.md#srs-nfr-perf-01) | `GET /documents/{hash}`: p95 ≤ 200 мс при 200 RPS на вузол | Шлях читання не торкається консенсусу й мережі: пошук за індексом у пам'яті `by_document_hash` за O(1); відповідає будь-який вузол; Merkle proof перевіряє браузер, а не вузол |
| [PERF-02](srs.md#srs-nfr-perf-02) | `POST /documents`: p95 ≤ 300 мс при 50 RPS | Відповідь 202 повертається до фіналізації блоку; пересилання первинному вузлу обмежене `FORWARD_ACK_TIMEOUT_MS` = 2000 мс |
| [PERF-03](srs.md#srs-nfr-perf-03) | Фіналізація блоку PBFT: p95 ≤ 2 с при n = 4 | Пряма повнозв'язна сітка WebSocket без брокера ([ADR-0001](adr/0001-choice-of-technology.md)); 24 повідомлення на блок при n = 4 |
| [SCAL-01](srs.md#srs-nfr-scal-01) | ≥ 50 записів/с | Один раунд консенсусу обробляє пакет до `MAX_BLOCK_RECORDS` = 500 записів; за 2 с на блок достатньо 100 записів у блоці |
| [REL-01](srs.md#srs-nfr-rel-01) | Зупинка f вузлів не зупиняє фіналізацію | PBFT з кворумом q = ⌊(n + f)/2⌋ + 1 (3 з 4); заміна первинного вузла (view-change) після `PBFT_ROUND_TIMEOUT_S` = 5 с |
| [REL-02](srs.md#srs-nfr-rel-02) | Перезапущений вузол наздоганяє мережу ≤ 30 с | Синхронізація лише розбіжного суфікса: бінарний пошук спільного предка, сторінки `GET /chain` до `MAX_PAGE_SIZE` = 100 блоків |

### 2.1.2 Внутрішня структура вузла: шари та порти

Усередині вузла застосовано шарову архітектуру з елементами Ports & Adapters: Presentation (маршрути FastAPI, middleware, WebSocket-приймачі) → Application (стан ланцюга, консенсус, mempool, синхронізація) → бібліотека ядра `src/blockchain_core` (валідація, дерево Меркла, підписи, формат сховища). Головне правило: бібліотека ядра не імпортує код вузла, а параметри консенсусу (`ValidatorSet`, `expected_difficulty`, resolver ключів) отримує як аргументи. Завдяки цьому одна й та сама функція валідації перевіряє блок під час консенсусу, розсилки, синхронізації та завантаження з диска, і її можна тестувати без мережі.

Цільова діаграма компонентів показує повний набір портів (`ChainRepository`, `PeerGateway`, `MetricsPort`, `KeyProvider`) та `EventBus`. У реалізації Епіків 1–3 порт сховища представлено контрактом `ChainStore` із двома бекендами, порт консенсусу — протоколом `ConsensusEngine`, порт пересилання — `RecordForwarder`; `EventBus` замінено прямими слухачами `ChainState` ([п. 2.3.1](#231-реалізація-як-побудовано-епіки-13-станом-на-2026-11-20)). Обмін між вузлами є обміном повідомленнями, а не подієво-керованою архітектурою з брокером: подій із гарантією доставки немає, а пропущений блок вузол отримує синхронізацією.

### 2.1.3 Патерни мікрорівня

| Патерн | Де застосовано | Яку зв'язність усуває | Чому не альтернатива |
| --- | --- | --- | --- |
| Strategy | Протокол `ConsensusEngine`; реалізації `PowEngine`, `PbftEngine`; вибір за `CONSENSUS_MODE` під час старту | Обробники API, синхронізація та валідація не містять розгалужень за режимом консенсусу; третій алгоритм додається новою реалізацією протоколу | Перемикання режиму під час роботи заборонене: ланцюги PoW і PBFT несумісні, блок чужого режиму відхиляється ([SRS-FUN-29](srs.md#srs-fun-29)) |
| Repository (порт сховища) | Контракт `ChainStore` із бекендами JSON і SQLite | `ChainState` не залежить від формату файлу; обидва бекенди зберігають однакове канонічне кодування блоку | Зовнішня СУБД не потрібна: доступ лише за позицією блоку й хешем ([п. 2.7.4](#274-план-індексування-та-продуктивність)) |
| Single Writer з точкою фіксації | `ChainState`: один `asyncio.Lock`, стан у пам'яті підміняється лише після успішного `store.save` (запис у тимчасовий файл, `fsync`, `os.replace`) | Конкурентні шляхи запису (консенсус, розсилка, синхронізація) не можуть перемежовуватися; збій запису не залишає розбіжності між пам'яттю й диском | Unit of Work відхилено: є один агрегат (ланцюг) і одне сховище, тож координувати кілька репозиторіїв в одній транзакції не потрібно |
| Validation Gateway (єдина точка входу) | `ValidationGateway.screen`, `screen_candidate` перед `ChainState.append/replace` | Жоден шлях запису не обходить перевірку ланцюга; правила перевірки зосереджено в одному місці | Перевірка в кожному обробнику дублювала б правила й дозволила б пропустити одне з них |
| Composition Root і впровадження через конструктор | `build_node_context` створює `NodeContext` один раз під час старту; обробники отримують його через `app.state` | Компоненти не створюють власних залежностей; тести запускають кілька вузлів в одному процесі | Singleton для `NodeConfig` відхилено: глобальний стан не дає запустити чотири вузли з різною конфігурацією в одному тестовому процесі |
| Observer | Слухачі `ChainState` на append/replace: `ValidityCache`, розсилка блоку, пробудження майнера PoW | Ланцюг не знає про кеш, мережу й метрики; новий споживач додається підпискою | Повноцінний `EventBus` не потрібен, поки всі слухачі в одному процесі |
| Bulkhead, timeout, обмежений повтор | `ForwardChannel` (до 4 запитів у роботі на піра), квота mempool на відправника, `MAX_CONCURRENT_HANDSHAKES` = 8, окремі пули DNS, backoff піра під час синхронізації (5…300 с) | Повільний або ворожий пір не вичерпує спільних ресурсів вузла | Circuit Breaker у класичному вигляді не застосовано: для первинного вузла його роль виконує view-change, для синхронізації — backoff на пір |

Повний CQRS (окрема модель і сховище для читання) відхилено. Читання й запис використовують одну модель і одні індекси в пам'яті; розділення виконано лише на рівні інтерфейсів сервісів (читальні маршрути не змінюють стан). Окрема модель читання з асинхронним оновленням могла б повернути знайдений запис у той момент, коли кеш валідності вже позначив ланцюг недійсним, тобто відповідь `chain_valid` втратила б сенс.

### 2.1.4 Архітектурні ризики та прийняті компроміси

| Ризик | Де виникає | Рішення та залишковий ризик |
| --- | --- | --- |
| Єдина точка відмови: первинний вузол PBFT | Лише первинний вузол пропонує блоки | Недоступність або цензура первинного вузла запускає view-change через `PBFT_ROUND_TIMEOUT_S` = 5 с; запис, не фіналізований за три таймаути раунду, також запускає view-change. На час зміни виду `POST /documents` повертає 503 `no_primary` із `Retry-After` |
| Єдина точка відмови: хост демонстрації | Усі 4 вузли розгорнуто на одному хості docker compose | Прийнято для демонстрації ([SRS п. 6.3](srs.md#63-конфігурація-вимірювань)); у цільовому розгортанні кожен вузол працює в мережі свого закладу |
| Каскадні збої синхронного виклику | `POST /documents` на непервинному вузлі чекає відповіді первинного (`forward_record`) | Очікування обмежене 2000 мс; блокування `submission_lock` знімається до очікування; до 4 запитів у роботі на один канал; сервер не повторює запит сам, а повертає 503 із `Retry-After`, тому повтори не множаться між вузлами |
| Узгодженість даних | PoW допускає тимчасові розгалуження; відповідь 202 надходить до фіналізації | PBFT дає остаточну фіналізацію (розгалужень після кворуму `Commit` немає при f ≤ 1). PoW має імовірнісну фіналізацію: перемагає найдовший валідний ланцюг, а записи з відкинутої гілки повертаються в mempool. Джерело істини про фіналізацію — `GET /documents/{hash}` (200) |
| CPU-навантаження в циклі подій asyncio | Перевірка підписів і майнінг PoW | Перевірка підписів і валідація ланцюга винесені в потоки (`asyncio.to_thread`). Майнінг PoW виконується в циклі подій порціями по 2000 nonce з поверненням керування між ними, тому в режимі PoW він конкурує з API за 1 vCPU; PERF-01 вимірюється окремо для кожного режиму |
| Вартість ресурсів (FinOps) | Кожен вузол зберігає повну копію ланцюга; PoW витрачає CPU на майнінг | Ресурси: n × (1 vCPU, 512 МіБ), тобто 4 vCPU при n = 4 і 10 vCPU при n = 10. PBFT не має витрат на майнінг; складність PoW (`EXPECTED_DIFFICULTY` = 16 біт) калібрується на середній інтервал блоку 10 с ([SRS-NFR-PERF-04](srs.md#srs-nfr-perf-04)) |
| Захоплення хеша закладом-інсайдером | Політика дублікатів глобальна для мережі | Заклад, що отримав файл іншого закладу, може першим зареєструвати його хеш. Це задокументоване обмеження ([SRS п. 6.2](srs.md#62-припущення-та-рішення-щодо-обсягу)): заклад-власник виявляє його за відповіддю 409 і полем `issuer_name` |

### 2.1.5 Реєстр архітектурних рішень (ADR)

| ADR | Назва | Статус |
| --- | --- | --- |
| [ADR-0001](adr/0001-choice-of-technology.md) | Вибір транспорту між вузлами: REST + WebSocket замість брокера повідомлень і gRPC | Approved |

Каталог: [adr/](adr/).

## 2.2 Контекстне та контейнерне моделювання системи (C4 Model)

### 2.2.1 Рівень 1 — System Context

<a id="diagram-level1"></a>

```mermaid
flowchart LR
    issuer(["<b>Емітент</b><br/>Person<br/>Заклад освіти; подає хеш документа"])
    verifier(["<b>Верифікатор</b><br/>Person<br/>Перевіряє автентичність документа"])
    operator(["<b>Оператор вузла</b><br/>Person<br/>Розгортає вузол, моніторить мережу"])
    attacker(["<b>Зловмисник</b><br/>Person_Ext<br/>Модель загроз: Sybil, backdating"])

    sys["<b>Блокчейн-система верифікації документів</b><br/>System<br/>P2P-мережа вузлів-валідаторів (по одному на заклад),<br/>SPA, контур спостережуваності, компонент симуляції атак"]

    issuer -->|"Подає хеш документа<br/>HTTPS / REST, TLS 1.3"| sys
    verifier -->|"Перевіряє документ за хешем і Merkle proof<br/>HTTPS / REST, TLS 1.3"| sys
    operator -->|"Розгортає (docker compose), дивиться дашборд Grafana<br/>docker compose CLI; HTTPS"| sys
    attacker -.->|"Підключає сторонні вузли, підробляє блоки<br/>REST / HTTPS; WebSocket / wss"| sys

    classDef person fill:#dbeafe,stroke:#1d4ed8,color:#0f172a;
    classDef ext fill:#fee2e2,stroke:#b91c1c,color:#0f172a;
    classDef system fill:#d1fae5,stroke:#047857,color:#0f172a;
    class issuer,verifier,operator person;
    class attacker ext;
    class sys system;
```

**Опис елементів.**

| Елемент | Тип | Роль | Вимоги |
| --- | --- | --- | --- |
| Емітент | Person | Подає хеш документа та метадані; підпис формує вузол закладу | [SRS-FUN-08](srs.md#srs-fun-08), [SRS-FUN-32](srs.md#srs-fun-32) |
| Верифікатор | Person | Перевіряє документ за хешем; доказ Merkle перевіряється локально в браузері | [SRS-FUN-38](srs.md#srs-fun-38), [SRS-FUN-52](srs.md#srs-fun-52) |
| Оператор вузла | Person | Запускає `docker compose up`, переглядає метрики | [SRS-FUN-56](srs.md#srs-fun-56), [SRS-FUN-59](srs.md#srs-fun-59) |
| Зловмисник | Person_Ext | Джерело загроз, які імітує компонент атак | [SRS-FUN-61](srs.md#srs-fun-61), [SRS-FUN-62](srs.md#srs-fun-62) |
| Блокчейн-система | System | Єдина система; зовнішніх програмних систем немає (Prometheus і Grafana входять до складу, [SRS п. 1.2](srs.md#12-зовнішнє-середовище)) | [SRS п. 1.1](srs.md#11-призначення-та-межі-scope) |

### 2.2.2 Рівень 2 — Container

<a id="diagram-level2"></a>

```mermaid
flowchart TB
    issuer(["<b>Емітент</b><br/>Person"])
    verifier(["<b>Верифікатор</b><br/>Person"])
    operator(["<b>Оператор вузла</b><br/>Person"])
    attacker_actor(["<b>Зловмисник</b><br/>Person_Ext"])

    subgraph compose["docker compose, один хост"]
        direction TB
        spa_host["<b>SPA Host</b><br/>nginx<br/>Статика SPA; CSP"]
        spa["<b>SPA</b><br/>React, TypeScript (браузер)<br/>Хешування, видача, верифікація,<br/>візуалізація, підписка на блоки"]

        subgraph p2p["P2P-мережа валідаторів: по одному вузлу на заклад"]
            direction TB
            mesh(("<b>Повнозв'язна сітка</b><br/>6 пар вузлів<br/>/ws/pbft, /ws/blocks, GET /chain<br/>wss + HTTPS, TLS 1.3"))
            node1["<b>Вузол 1</b> (заклад A)<br/>Python 3, FastAPI, asyncio<br/>REST + WebSocket; PoW або PBFT"]
            node2["<b>Вузол 2</b> (заклад B)<br/>Python 3, FastAPI, asyncio"]
            node3["<b>Вузол 3</b> (заклад C)<br/>Python 3, FastAPI, asyncio"]
            node4["<b>Вузол 4</b> (заклад D)<br/>Python 3, FastAPI, asyncio"]
            vol1[("<b>Том вузла 1</b><br/>ChainStore JSON/SQLite, v2<br/>ключі 0600, знімки")]
            vol2[("<b>Том вузла 2</b>")]
            vol3[("<b>Том вузла 3</b>")]
            vol4[("<b>Том вузла 4</b>")]
            mesh <--> node1
            mesh <--> node2
            mesh <--> node3
            mesh <--> node4
            node1 -->|"Файловий I/O"| vol1
            node2 -->|"Файловий I/O"| vol2
            node3 -->|"Файловий I/O"| vol3
            node4 -->|"Файловий I/O"| vol4
        end

        prometheus["<b>Prometheus</b><br/>Збирає метрики вузлів"]
        grafana["<b>Grafana</b><br/>Провізований дашборд"]
        attacker["<b>Компонент атак</b><br/>Python 3, окремий образ<br/>Sybil та backdating"]
        results[("<b>Результати атак</b><br/>results/attack_runs.csv")]
    end

    issuer -->|"Подає хеш<br/>HTTPS, браузер"| spa
    verifier -->|"Перевіряє документ<br/>HTTPS, браузер"| spa
    spa_host -->|"Віддає статику<br/>HTTPS, TLS 1.3"| spa
    spa -->|"REST/JSON, HTTPS; /ws/blocks, wss<br/>TLS 1.3; вузол обирає користувач"| p2p
    prometheus -->|"GET /metrics<br/>HTTPS, TLS 1.3"| p2p
    grafana -->|"PromQL / HTTPS"| prometheus
    operator -->|"Дашборд<br/>HTTPS"| grafana
    attacker_actor -.->|"Запускає сценарій<br/>docker compose run"| attacker
    attacker -.->|"Sybil; блок із підробленою міткою часу<br/>wss; REST / HTTPS; backdating через спільний том"| p2p
    attacker -->|"Записує результати<br/>файловий I/O"| results

    classDef person fill:#dbeafe,stroke:#1d4ed8,color:#0f172a;
    classDef ext fill:#fee2e2,stroke:#b91c1c,color:#0f172a;
    classDef cont fill:#d1fae5,stroke:#047857,color:#0f172a;
    classDef db fill:#fef3c7,stroke:#b45309,color:#0f172a;
    classDef bus fill:#f3f4f6,stroke:#4b5563,color:#0f172a;
    class issuer,verifier,operator person;
    class attacker_actor,attacker ext;
    class spa_host,spa,node1,node2,node3,node4,prometheus,grafana cont;
    class vol1,vol2,vol3,vol4,results db;
    class mesh bus;
```

**Опис контейнерів.**

| Контейнер | Технологія | Призначення | Вимоги |
| --- | --- | --- | --- |
| SPA Host | nginx | Віддає статику SPA, виставляє CSP та `X-Content-Type-Options`; єдиний носій вимоги захисту SPA | [SRS-NFR-SEC-09](srs.md#srs-nfr-sec-09) |
| SPA | React, TypeScript (браузер) | SHA-256 файлу в браузері, видача, верифікація, локальна перевірка Merkle proof, візуалізація, вибір вузла; отримує події про нові блоки каналом `/ws/blocks` (лише читання) і може опитувати `GET /documents/{hash}` | [SRS-FUN-49…55](srs.md#srs-fun-49) |
| Вузол 1…4 | Python 3, FastAPI, asyncio | REST API, WebSocket, консенсус PoW/PBFT, mempool, валідація та зберігання ланцюга, експорт метрик. Один вузол — один заклад (`issuer_id` і `node_id` парні); TLS 1.3 завершується в процесі вузла (uvicorn); rate limiter — ASGI-middleware вузла. Кількість вузлів задається конфігурацією (n ∈ {4, 7, 10}) | [SRS-FUN-21…48](srs.md#srs-fun-21), [SRS-FUN-57](srs.md#srs-fun-57) |
| Том вузла | `ChainStore` (бекенди JSON і SQLite, формат версії 2, блокування single-writer) | Приватне сховище вузла: повна копія ланцюга, ключі `IssuerKeyPair` і `NodeKeyPair` (права 0600), знімки в окремому каталозі. Спільного сховища немає: репліка кожного вузла незалежна | [SRS-FUN-19](srs.md#srs-fun-19), [SRS-FUN-60](srs.md#srs-fun-60), [SRS-NFR-SEC-07](srs.md#srs-nfr-sec-07), [SRS-NFR-INF-03](srs.md#srs-nfr-inf-03) |
| Prometheus | Prometheus | Опитує `GET /metrics` усіх вузлів | [SRS-FUN-47](srs.md#srs-fun-47), [SRS-FUN-59](srs.md#srs-fun-59) |
| Grafana | Grafana | Провізований дашборд без ручного налаштування | [SRS-FUN-59](srs.md#srs-fun-59) |
| Компонент атак | Python 3, окремий образ | Сценарії Sybil та backdating (а, б); не входить до образу вузла | [SRS-FUN-61…64](srs.md#srs-fun-61) |
| Результати атак | CSV у томі | `results/attack_runs.csv` | [SRS-FUN-63](srs.md#srs-fun-63) |

**Міжвузлові канали** (на діаграмі повнозв'язна сітка з 6 пар вузлів показана одним вузлом-шиною; кожна пара використовує всі три канали):

| Канал | Протокол | Призначення | Вимоги |
| --- | --- | --- | --- |
| `/ws/pbft` | WebSocket, wss, TLS 1.3 | `pre-prepare`, `prepare`, `commit`, view-change, `forward_record`; повідомлення підписані `NodeKeyPair` | [SRS-FUN-24…27](srs.md#srs-fun-24), [SRS-FUN-37](srs.md#srs-fun-37), [SRS-NFR-SEC-08](srs.md#srs-nfr-sec-08) |
| `/ws/blocks` | WebSocket, wss, TLS 1.3 | Розсилка фіналізованих блоків піру та підписка SPA (лише читання; перевірка `Origin`) | [SRS-FUN-43](srs.md#srs-fun-43) |
| `GET /chain`, `POST /peers/register`, `GET /peers` | REST, HTTPS, TLS 1.3 | Синхронізація ланцюга, реєстр `PeerInfo` | [SRS-FUN-40](srs.md#srs-fun-40), [SRS-FUN-42](srs.md#srs-fun-42), [SRS-FUN-44](srs.md#srs-fun-44) |

**Прийняті архітектурні рішення рівня 2:**

- Централізованого API Gateway, брокера повідомлень, Identity Provider і HSM немає: вони суперечать децентралізації та рішенням [SRS п. 6](srs.md#6-обмеження-припущення-середовище). Транспортне рішення обґрунтовано в [ADR-0001](adr/0001-choice-of-technology.md).
- SPA отримує блоки каналом `WS /ws/blocks` (хук `useBlockStream`), тому вузол перевіряє `Origin` рукостискання та застосовує rate limit до сфери `websocket`; SPA нічого не надсилає каналом, окрім підписки.
- Окремого reverse proxy перед вузлом немає: TLS 1.3, rate limiting і журналювання виконуються в процесі вузла, що узгоджується з відсутністю довіреної сторони між клієнтом і вузлом.
- Джерело сертифікатів — розробницький центр сертифікації, який генерує одноразова службова задача перед стартом (compose init); приватний ключ центру не потрапляє в томи вузлів.
- Генератор навантаження k6 і CI (GitHub Actions) є інструментами верифікації, а не контейнерами системи, і на рівні 2 не показані.

## 2.3 Компонентне моделювання та опис серверного ядра

Для декомпозиції обрано контейнер **«Вузол»**: він містить консенсус, валідацію ланцюга, мережеву взаємодію та API, тобто основне обчислювальне навантаження системи.

<a id="diagram-level3"></a>

```mermaid
flowchart TB
    spa(["<b>SPA</b><br/>браузер"])
    peers(["<b>Вузли-піри, компонент атак</b>"])
    prom(["<b>Prometheus</b>"])

    subgraph node["Контейнер «Вузол» (Python 3, FastAPI, asyncio)"]
        direction TB

        subgraph pres["Шар Presentation"]
            direction LR
            mw["<b>Middleware</b><br/>RateLimitMiddleware, GlobalErrorHandler"]
            ctrl["<b>Контролери</b><br/>Documents, Chain, NodeInfo, Peers, Metrics"]
            auth["<b>PeerAuthenticator</b><br/>Guard: підпис NodeKeyPair"]
            og["<b>OriginGuard</b><br/>Guard: Origin"]
            wsb["<b>WsBlocksEndpoint</b><br/>/ws/blocks"]
            wsp["<b>WsPbftEndpoint</b><br/>/ws/pbft"]
        end

        subgraph app["Шар Application"]
            direction TB
            iss["<b>IssuanceService</b>"]
            cq["<b>ChainQueryService</b><br/>лише читання"]
            ing["<b>BlockIngestionService</b><br/>єдина точка входу блоків"]
            cs["<b>ChainState</b><br/>asyncio.Lock"]
            coord["<b>ConsensusCoordinator</b><br/>Strategy"]
            strat["<b>PowStrategy, PbftStrategy</b>"]
            mpf["<b>Mempool, RecordForwarder</b>"]
            syn["<b>SyncService, PeerRegistry</b>"]
            boot["<b>StartupCoordinator</b>"]
            bus["<b>EventBus</b><br/>Observer"]
            snap["<b>SnapshotTask</b>"]
            pRepo{{"<b>ChainRepository</b><br/>порт"}}
            pGw{{"<b>PeerGateway</b><br/>порт"}}
            pMet{{"<b>MetricsPort</b><br/>порт"}}
            pKey{{"<b>KeyProvider</b><br/>порт"}}
        end

        subgraph core["src/blockchain_core: бібліотека без залежності від вузла"]
            lib["<b>ChainValidator, MerkleTree, SignatureService</b>"]
        end

        subgraph infra["Шар Infrastructure"]
            direction LR
            cfg["<b>NodeConfig, KeyResolver</b>"]
            repo["<b>ChainStoreAdapter</b>"]
            gw["<b>PeerGatewayAdapter</b>"]
            metx["<b>PrometheusMetrics</b>"]
            keyst["<b>KeyStore</b>"]
        end
    end

    vol[("<b>Том вузла</b><br/>ланцюг, ключі, знімки")]
    peersOut(["<b>Вузли-піри</b><br/>вихідні з'єднання"])

    spa -->|"REST; /ws/blocks<br/>HTTPS, wss, TLS 1.3"| mw
    peers -->|"REST; WebSocket<br/>HTTPS, wss, TLS 1.3"| mw
    prom -->|"GET /metrics<br/>HTTPS, TLS 1.3"| mw
    mw -->|"ASGI"| ctrl
    mw -->|"ASGI: піри"| auth
    mw -->|"ASGI: браузер"| og
    auth -->|"виклик"| wsb
    auth -->|"виклик"| wsp
    og -->|"лише читання"| wsb

    ctrl -->|"submit_document"| iss
    ctrl -->|"get_document, get_range"| cq
    ctrl -->|"register, list"| syn
    iss -->|"has_hash"| cq
    iss -->|"черга або forward_record"| mpf
    iss -->|"підпис ECDSA"| lib
    iss -->|"ключ емітента"| pKey
    cq -->|"читає"| cs
    cq -->|"Merkle proof"| lib

    wsb -->|"submit_block"| ing
    wsp -->|"asyncio.Queue"| coord
    coord -->|"делегує"| strat
    coord -->|"take_batch"| mpf
    strat -->|"submit_block"| ing
    strat -->|"PBFT-повідомлення"| pGw
    mpf -->|"forward_record"| pGw
    syn -->|"submit_chain"| ing
    syn -->|"fetch_chain"| pGw
    boot -->|"sync"| syn
    boot -->|"load; INIT_CHAIN"| pRepo
    boot -->|"перевірка ключів"| cfg

    ing -->|"ValidatorSet, ключі"| cfg
    ing -->|"validate"| lib
    ing -->|"append"| cs
    ing -->|"BlockAppended"| bus
    bus -->|"метрики"| pMet
    bus -->|"розсилка блоку"| pGw
    cs -->|"persist, load"| pRepo
    snap -->|"копія"| cs
    snap -->|"write_snapshot"| pRepo

    pRepo -.-|"реалізує адаптер"| repo
    pGw -.-|"реалізує адаптер"| gw
    pMet -.-|"реалізує адаптер"| metx
    pKey -.-|"реалізує адаптер"| keyst
    repo -->|"файловий I/O"| vol
    keyst -->|"файловий I/O"| vol
    gw -->|"wss; HTTPS, TLS 1.3"| peersOut

    pRepo ~~~ lib
    pGw ~~~ lib
    pMet ~~~ lib
    pKey ~~~ lib
    lib ~~~ cfg
    lib ~~~ repo
    lib ~~~ gw
    lib ~~~ metx
    lib ~~~ keyst

    classDef ext fill:#e5e7eb,stroke:#374151,color:#0f172a;
    classDef comp fill:#d1fae5,stroke:#047857,color:#0f172a;
    classDef port fill:#ede9fe,stroke:#6d28d9,color:#0f172a;
    classDef lib fill:#fef3c7,stroke:#b45309,color:#0f172a;
    class spa,peers,prom,vol,peersOut ext;
    class pRepo,pGw,pMet,pKey port;
    class lib lib;
```

На діаграмі для читабельності поруч показано близькі за роллю компоненти одним блоком (наприклад, `Middleware` = `RateLimitMiddleware` + `GlobalErrorHandler`, `Контролери` = п'ять роутерів); повний перелік і відповідальності наведено в таблиці нижче. Пунктирна лінія «реалізує адаптер» з'єднує порт шару Application з адаптером шару Infrastructure.

**Опис компонентів.**

| Шар | Компонент | Роль, взаємодія, патерн | Вимоги |
| --- | --- | --- | --- |
| Presentation | RateLimitMiddleware | Перший елемент конвеєра; ASGI-middleware для `http` і `websocket`; 429 з `Retry-After` | [SRS-NFR-SEC-05](srs.md#srs-nfr-sec-05) |
| Presentation | GlobalErrorHandler | Перетворює доменні виключення на єдиний формат `{"error": {...}}`; журнали JSON без секретів і IP | [SRS-FUN-46](srs.md#srs-fun-46), [SRS-NFR-OBS-01](srs.md#srs-nfr-obs-01), [SRS-NFR-COMP-02](srs.md#srs-nfr-comp-02) |
| Presentation | Контролери (Documents, Chain, NodeInfo, Peers, Metrics) | Лише перетворюють HTTP у виклик сервісу; DTO Pydantic відхиляють зайві поля та надто великі тіла | [SRS-FUN-32…42](srs.md#srs-fun-32), [SRS-NFR-SEC-04](srs.md#srs-nfr-sec-04) |
| Presentation | PeerAuthenticator | Guard перед WebSocket-обробниками піра: підпис `NodeKeyPair` з domain tag, членство у `ValidatorSet` | [SRS-FUN-25](srs.md#srs-fun-25), [SRS-NFR-SEC-08](srs.md#srs-nfr-sec-08) |
| Presentation | OriginGuard | Guard перед `/ws/blocks` для браузерних клієнтів: перевірка `Origin` (CORS не діє на WebSocket); канал для SPA лише для читання | [SRS-FUN-50](srs.md#srs-fun-50) |
| Presentation | WsBlocksEndpoint, WsPbftEndpoint | Приймають автентифіковані повідомлення; не змінюють стан напряму | [SRS-FUN-43](srs.md#srs-fun-43), [SRS-FUN-24](srs.md#srs-fun-24) |
| Application | IssuanceService | Оркестрація видачі: перевірка емітента, підпис, дублікати, mempool або `forward_record` | [SRS-FUN-08](srs.md#srs-fun-08), [SRS-FUN-33](srs.md#srs-fun-33), [SRS-FUN-37](srs.md#srs-fun-37) |
| Application | ChainQueryService | Читальний інтерфейс (ISP): пошук документа, proof, діапазони, стан | [SRS-FUN-38](srs.md#srs-fun-38), [SRS-FUN-40](srs.md#srs-fun-40), [SRS-FUN-41](srs.md#srs-fun-41) |
| Application | BlockIngestionService | Єдиний шлях запису в ланцюг для консенсусу, розсилки та синхронізації; викликає `ChainValidator` до додавання; відхиляє нові блоки з надто далекою майбутньою міткою часу (не застосовується до вже фіналізованих ланцюгів) | [SRS-FUN-45](srs.md#srs-fun-45), [SRS-FUN-44](srs.md#srs-fun-44), [SRS-FUN-65](srs.md#srs-fun-65) |
| Application | ChainState | Єдиний власник ланцюга; запис лише під `asyncio.Lock` (single-writer) | [SRS-FUN-20](srs.md#srs-fun-20) |
| Application | ConsensusCoordinator, PowStrategy, PbftStrategy | Патерн Strategy: третій алгоритм додається без зміни координатора | [SRS-FUN-21…31](srs.md#srs-fun-21) |
| Application | Mempool, RecordForwarder | Черга очікування з відхиленням дублікатів; пересилання primary з відповіддю за `request_id` | [SRS-FUN-33](srs.md#srs-fun-33), [SRS-FUN-37](srs.md#srs-fun-37) |
| Application | StartupCoordinator | Явна ініціалізація (`INIT_CHAIN`; genesis-блок записує одноразовий крок `node.init_chain`), перехресна перевірка ключів, синхронізація з піра перед обслуговуванням | [SRS-FUN-66…68](srs.md#srs-fun-66) |
| Application | SyncService, PeerRegistry | Синхронізація та розв'язання розгалужень; `PeerInfo` не впливає на кворум | [SRS-FUN-44](srs.md#srs-fun-44), [SRS-FUN-26](srs.md#srs-fun-26) |
| Application | EventBus | Observer: подія `BlockAppended` для метрик і розсилки; домен не залежить від Prometheus | [SRS-FUN-43](srs.md#srs-fun-43), [SRS-FUN-47](srs.md#srs-fun-47) |
| Application | SnapshotTask | Копія стану під блокуванням, запис знімка через порт | [SRS-FUN-60](srs.md#srs-fun-60) |
| Application | Порти: ChainRepository, PeerGateway, MetricsPort, KeyProvider | Інверсія залежностей (DIP): сервіси залежать від протоколів, реалізації — в Infrastructure | — |
| Core | ChainValidator, MerkleTree, SignatureService | Бібліотека без імпорту вузла; `ValidatorSet`, `expected_difficulty`, resolver ключів передаються параметрами | [SRS п. 6.1](srs.md#61-обмеження-проєктування), [SRS-FUN-12…18](srs.md#srs-fun-12) |
| Infrastructure | NodeConfig, KeyResolver | Єдине джерело реєстрів; перевірка конфігурації при старті; час-залежний resolver | [SRS-NFR-REL-04](srs.md#srs-nfr-rel-04), [SRS-FUN-10](srs.md#srs-fun-10) |
| Infrastructure | ChainStoreAdapter, KeyStore | `ChainStore` (JSON, SQLite), перевірка форми при завантаженні, ключі з тому з правами 0600 | [SRS-FUN-19](srs.md#srs-fun-19), [SRS-NFR-SEC-07](srs.md#srs-nfr-sec-07) |
| Infrastructure | PeerGatewayAdapter, PrometheusMetrics | Вихідні wss/HTTPS з перепідключенням; реєстр метрик без PII | [SRS-FUN-47](srs.md#srs-fun-47), [SRS-FUN-48](srs.md#srs-fun-48) |

**Інваріанти схеми.**

1. Блок потрапляє в `ChainState` лише через `BlockIngestionService` після `ChainValidator` (три шляхи: консенсус, розсилка, синхронізація).
2. Контролери не мають залежності від сховища; читання проходить через `ChainQueryService`.
3. Залежності спрямовані до портів та до бібліотеки `blockchain_core`; бібліотека не імпортує код вузла.
4. Голоси `commit` підписуються над доменним payload `COMMIT_DOMAIN`, кожен тип повідомлення має власний domain tag; поріг кворуму береться з `ValidatorSet.quorum`.
5. Точки зупинки атак: `RateLimitMiddleware` (флуд), `PeerAuthenticator` (Sybil, підроблені повідомлення), `ChainValidator` (backdating, ін'єкція блоку).

### 2.3.1 Реалізація «як побудовано» (Епіки 1–3, станом на 2026-11-20)

Діаграма та таблиця вище описують **цільову** архітектуру (її не змінено). Нижче наведено відповідність цільових компонентів фактичним модулям `src/`, збудованим в Епіках 1–3, і перелік того, що ще заплановано. Назви класів цільової архітектури, яких у коді немає, є логічними ролями, а не іменами типів.

| Цільовий компонент | Фактична реалізація | Примітка |
| --- | --- | --- |
| ConsensusCoordinator, PowStrategy, PbftStrategy | протокол `ConsensusEngine` (`node/consensus/base.py`); `PowEngine` (`consensus/pow.py`); `PbftEngine` (`consensus/pbft/engine.py`) + `view_change.py`, `rounds.py`, `state_store.py`, `forward.py`, `messages.py` | Окремого координатора немає: `CONSENSUS_MODE` обирає один рушій при старті (`node/context.py`). Патерн Strategy зберігається через спільний протокол. |
| BlockIngestionService | `ValidationGateway` (`node/validation_gateway.py`) + `ChainState.append/replace` | Єдина точка перевірки (`screen`, `screen_candidate`) викликає `ChainValidator` ядра; шляхи запису — консенсус, розсилка, синхронізація. |
| ChainState | `ChainState` (`node/chain_state.py`) | Один `asyncio.Lock`; `replace` перевіряє кандидата поза блокуванням, а під блокуванням повторно застосовує правило вибору (`prefer`) до поточного ланцюга: кандидат, який і далі виграє й чий спільний предок ще довіряється, встановлюється попри додавання блоків за цей час (без `prefer` застарілого кандидата відхиляють за лічильником покоління); збереження виконується через `to_thread`. |
| ChainValidator, MerkleTree, SignatureService | `src/blockchain_core` (`validation.py`, `merkle.py`, `signing.py`, `block.py`, `chain.py`, `genesis.py`, `storage/`) | Без змін; бібліотека не імпортує вузол. |
| KeyResolver, NodeConfig | `node/key_resolver.py`, `node/registries.py` (`valid_from`), `node/config.py` | Часозалежний resolver; реєстри статичні. |
| Кеш стану для `GET /node/info` | `ValidityCache` (`node/validity_cache.py`) | Оновлюється лише подіями append/replace. |
| SyncService | `ChainSync` (`node/sync.py`) | Спільний предок + попередня перевірка першого блоку; опитування валідаторів і до 8 інших пірів; backoff на пір (невалідатори 5…300 с, валідатори ≤ 30 с і без backoff за збоїв зв'язку чи узгодженості). Перед запитом ім'я хоста розв'язується й відхиляється, якщо веде на loopback/link-local/unspecified/multicast (`node/netguard.py`). |
| PeerGatewayAdapter | `PeerConnectionManager` (`network/connection_manager.py`) | Одне автентифіковане з'єднання на пір; ліміти рукостискань і не більше 8 одночасних каналів невалідаторів (`MAX_NON_VALIDATOR_LINKS`); цикли набору закриваються для невідомих id, валідатори не рахуються в `max_dialed`. |
| WsBlocksEndpoint, WsPbftEndpoint | `network/ws_blocks.py`, `network/ws_pbft.py` (приймач) | **Окремого ендпоінту `/ws/pbft` немає:** повідомлення PBFT (`pbft_pre_prepare`, `pbft_prepare`, `pbft_commit`, `pbft_view_change`, `pbft_new_view`) і `forward_record`/`forward_record_reply` мультиплексуються за полем `type` на тому самому автентифікованому з'єднанні `/ws/blocks`. |
| PeerAuthenticator | `peers/attestation.py` (підпис реєстрації, domain `node/peer-register/v1`), автентифікація рукостискання в `connection_manager.py`; `node/admission.py` | Підписана реєстрація з доказом володіння ключем для **кожного** піра. |
| PeerRegistry | `peers/registry.py`, `peers/seed_registration.py`, `api/peers.py` | Ліміт 256, TTL невалідаторів, правила адрес, пагінація. |
| IssuanceService | `api/documents.py` (`POST/GET /documents`) + `Mempool` (`node/mempool.py`) | Окремого сервісу немає; оркестрація в обробнику. |
| Mempool, RecordForwarder | `node/mempool.py`; `ForwardService`, `RecordForwarder` (`node/forwarding.py`); `WsRecordForwarder`, `RecordIntake`, `ForwardChannel` (`consensus/pbft/forward.py`) | Виявлення цензури: запис, не фіналізований за три таймаути раунду, ініціює зміну виду. |
| ChainQueryService | `api/chain.py`, `api/documents.py`, `api/node_info.py` (читання через `ChainState`) | Окремого сервісу немає. |
| GlobalErrorHandler | `node/errors.py`; `node/body_limit.py` (413 `payload_too_large`) | Єдиний формат помилок. |
| StartupCoordinator | `node/context.py` (`build_node_context`, `BootError`) і фонове завдання «go-live» у `node/main.py` | Завантаження, перевірка, обмежена початкова синхронізація, потім `serving = true`. |
| EventBus | відсутній | Оновлення `ValidityCache` і розсилка блоків викликаються безпосередньо з `ChainState`/рушіїв. |
| Метрики консенсусу | `node/metrics.py`, `api/metrics.py` (`GET /metrics/consensus`) | JSON-ендпоінт Епіку 3; не Prometheus. |
| Облікові записи персоналу (Епік 3b, 2026-12-09; на цільовій діаграмі рівня 3 відсутні) | пакет `node/accounts/` (`model.py`, `store.py`, `fileio.py`, `passwords.py`, `rate_limit.py`, `sessions.py`, `audit.py`, `service.py`, `cli.py`, `__main__.py`); `node/api/security.py` (`require_role`, розбір `Authorization`, `parse_strict`), `node/api/auth.py`, `node/api/admin.py` | Пакет не імпортує FastAPI, Starlette, `node.api`, `node.consensus`, `node.network` (перевіряє AST-тест), тому CLI працює офлайн; із `blockchain_core` використовує лише `canonicalize` і `sha256_hex`. `AccountService` відкривається в `node/context.py` після сховища ланцюга, ніколи не зупиняє запуск через проблеми сховища (деградований режим), закривається при зупинці. |

**Ще не реалізовано (заплановано на пізніші епіки):** підписка SPA на `/ws/blocks` з перевіркою `Origin` (`OriginGuard`; Епік 4), `RateLimitMiddleware` (Слайс 31a), експорт Prometheus `GET /metrics` і `PrometheusMetrics` (Слайс 30), TLS 1.3 (Слайси 32a/32b), `SnapshotTask` і знімки ланцюга (Слайс 33b). Docker-образ і compose-мережу з 4 вузлів реалізовано в Слайсі 19 (2026-12-01). Ці компоненти лишаються в цільовій діаграмі вище.

**Зміни, внесені аудитом перед Слайсом 19 (hardening pass H1):** підписана реєстрація пірів з доказом володіння ключем; перевірка спільного предка при розгалуженні замість повної валідації з генезису; ліміти тіл запитів, рукостискань і кадрів; обмеження `MAX_BLOCK_RECORDS = 500`; відмова при старті PBFT без файлу стану; стійкий (sticky) статус Byzantine переживає перезапуск. **Хвиля D (підсумковий перегляд безпеки):** `ChainState.replace` повторно застосовує правило вибору під блокуванням (збіжність PoW-вузла на меншій гілці); повторна реєстрація id з `ValidatorSet` після ротації ключа замінює збережений ключ, `stale_registration` за відставання понад `MAX_FUTURE_SKEW_MS`, а старіша реєстрація в межах цього допуску приймається лише як продовження TTL з тією самою адресою (хвиля E); Byzantine-події дедуплікуються за `(reason, offender)`, а `BYZANTINE_RESET_ON_BOOT=<токен>` (одноразовий дайджест: скидання лише якщо значення дорівнює токену, який вузол пише в WARNING на запуску) — єдиний спосіб зняти липкий статус; backoff валідатора ≤ 30 с; захист вихідних адрес `netguard` (залишковий ризик DNS rebinding — у фабриці TLS-клієнта Епіку 6); `MAX_NON_VALIDATOR_LINKS` = 8; необов'язковий `revoked` у реєстрах (ключ не розв'язується в жодний момент часу, власний відкликаний ключ блокує запуск); WARNING на кожному запуску з `PBFT_ALLOW_MISSING_STATE`; запуск застосовує верхню межу часу до збереженого ланцюга (`timestamp_in_future`). **Хвиля E:** порядок реєстрацій піра (`issued_at` не зменшується); перевірка підписів gossip поза циклом подій; окремі обмежені пули DNS (2 для валідаторів, 4 для інших, таймаут 5 с, кеш 30 с) і для завантаження ланцюга; обмежені лічильники прапорців (LRU 1024) і журнал Byzantine-подій (перша подія порушника, ≤ 4 на порушника, ≤ 32 порушників, ≤ 128 подій); `netguard` відхиляє також 0.0.0.0/8, `::/96` і `fd00:ec2::254`; `MAX_CONCURRENT_HANDSHAKES` = 8; посторінкова перевірка зв'язку/часу суфікса під час завантаження та backoff валідатора 5 с з ескалацією до 30 с після 3 збоїв поспіль; ERROR при запуску з вказівкою на регламент відкликання ключів (`docs/README.md`). Прийнято без змін коду: перший ключ з `valid_from = null` чинний з початку (для ідентичностей, доданих після genesis, задавати `valid_from`); перевірка власної адреси — порівняння рядків (аліас не ловиться, безпечно); на Windows bind-mount показує права 0777, тож Slice 19 має використати іменовані томи або копіювати ключі з `chmod 0600`. Свідомо не змінено: підписи пропозиції блоку та записів не мають domain tag (інакше змінилися б хеші); інші підписані повідомлення мають власні domain tag.

### 2.3.2 Опис серверного ядра: шлях запиту через шари

Опис іде за компонентами діаграми рівня 3 і їх реалізацією в `src/node`. Кожен запит проходить три шари; доменна логіка (правила валідності ланцюга, підписи, дерево Меркла) зосереджена в бібліотеці `blockchain_core`, яка не має доступу ні до мережі, ні до файлової системи вузла, окрім контракту `ChainStore`.

**Inbound Layer (вхідний шар: middleware, маршрути, WebSocket-приймачі).**

1. `CORSMiddleware` дозволяє браузерні запити лише з origin зі змінної `CORS_ORIGINS` (за замовчуванням `http://localhost:5173`, без `*`) і лише методи `GET`, `POST`.
2. `BodyLimitMiddleware` обмежує тіло HTTP-запиту до розбору JSON: `POST /documents` — 4 × `METADATA_MAX_BYTES` + 1024 = 5120 байт, `POST /peers/register` — 8 КіБ, решта — 16 КіБ. Тіло без `Content-Length` рахується під час читання й обривається на межі; відповідь — 413 `payload_too_large`.
3. Маршрути (`api/documents.py`, `chain.py`, `node_info.py`, `peers.py`, `metrics.py`) розбирають запит у DTO Pydantic (для `POST /documents` — з `extra="forbid"`) і викликають Application-шар. Тіло `POST /documents` розбирається строгим парсером: повторений ключ JSON, надмірна вкладеність, поля `signature` або `issuer_id` дають 422 до будь-якої бізнес-логіки.
4. `install_error_handlers` (`node/errors.py`) перетворює всі винятки на оболонку `{"error": {"code", "message", "details"}}`; текст необробленого винятку клієнту не повертається (500 `internal_error`).
5. `/ws/blocks` приймає з'єднання піра лише після взаємного рукостискання `hello` (домен підпису `node/ws-hello/v2`, nonce обох сторін, ліміт 1 КіБ на повідомлення рукостискання); після нього кадри повідомлень PBFT, `forward_record` і блоків розбираються за полем `type`.

**Core Layer (ядро: стан, консенсус, правила домену).**

1. `ValidationGateway` — єдина точка перевірки блоку перед записом: форма → хеш → зв'язок із попереднім блоком → складність або кворум → корінь Меркла → підписи → структурні правила ([п. 2.7.6](#276-алгоритм-a--валідація-й-додавання-блоку-validationgateway--chainstateappend)).
2. `ChainState` — єдиний власник ланцюга: запис лише під `asyncio.Lock`, стан у пам'яті підміняється лише після успішного збереження.
3. `PowEngine` / `PbftEngine` (Strategy) формують і фіналізують блоки; `Mempool` з квотою на відправника; `ChainSync` — синхронізація й розв'язання розгалужень; `ValidityCache` — вердикт `chain_valid` для `GET /node/info` і `GET /documents/{hash}`.
4. Підпис запису `DocumentRecord` виконує Application-шар ключем `IssuerKeyPair` власного закладу; клієнт не передає підпис і не обирає `issuer_id`.

**Outbound Layer (вихідний шар: сховище, клієнти пірів).**

1. `ChainStore` (JSON або SQLite, формат версії 2): атомарний запис через тимчасовий файл, `fsync`, `os.replace`; файлове блокування `<path>.lock` (один записувач); завантаження перевіряє форму, а зміст — повна валідація.
2. `KeyStore` створює файли ключів з правами 0600 і відмовляється читати ключ, доступний групі або іншим (`mode & 0o077`).
3. `PeerConnectionManager` і `HttpChainFetcher` — вихідні з'єднання до пірів: одне автентифіковане з'єднання на пір, таймаут 5 с на запит, перевірка адреси `netguard` до з'єднання (відхиляються loopback, link-local, multicast, адреси метаданих хмари).

**Ізоляція домену від інфраструктури.** Маршрути не звертаються до `ChainStore` напряму: читання йде через `ChainState` (знімок кортежу блоків), запис — лише через `ValidationGateway` і `ChainState`. Бібліотека `blockchain_core` отримує ключі, `ValidatorSet` і складність як параметри, тому той самий код перевіряє блок під час консенсусу, синхронізації та завантаження з диска.

## 2.4 Контур безпеки програмного рішення (Application Security)

Модель загроз визначено в [SRS п. 6.2](srs.md#62-припущення-та-рішення-щодо-обсягу) і [п. 2.2.1](#221-рівень-1--system-context): зловмисник підключає сторонні вузли (Sybil), підробляє блоки або мітки часу (backdating), перевантажує API запитами. У ланцюгу зберігаються лише хеш документа, підпис і ідентифікатор емітента ([SRS-NFR-COMP-01](srs.md#srs-nfr-comp-01)), тому основні активи — це **цілісність реєстру** та **приватні ключі закладів**, а не конфіденційність даних користувача. Для кожного контролю нижче вказано компонент діаграми рівня 3, у якому він реалізований, і стан реалізації.

### 2.4.1 Автентифікація та керування ідентичністю

| Суб'єкт | Механізм | Компонент | Стан |
| --- | --- | --- | --- |
| Заклад (емітент) | Підпис ECDSA P-256 (FIPS 186-5, крива secp256r1, хеш SHA-256, лише low-S) над канонічним JSON запису; перевірка за `IssuerRegistry` з урахуванням часу (`retired_at`, `revoked`) | Маршрут `POST /documents`, `blockchain_core.signing`, `KeyResolver` | Реалізовано |
| Вузол-пір | Підпис `NodeKeyPair` на рукостисканні (`node/ws-hello/v2`), на кожному повідомленні PBFT (окремий domain tag на кожен тип) і на реєстрації піра (`node/peer-register/v1`, мітка `issued_at`) | `PeerAuthenticator` (`connection_manager.py`, `peers/attestation.py`) | Реалізовано |
| Працівник закладу (ролі `issuer`, `operator`) | Ім'я та пароль (Argon2id, `argon2-cffi`, профіль RFC 9106 low-memory) на вузлі свого закладу; непрозорий Bearer-токен (32 випадкові байти, на сервері зберігається лише SHA-256) з абсолютним строком дії `SESSION_TTL_S`; перевірка ролі й обов'язкової зміни пароля до розбору тіла | `node.accounts` (`AccountService`, `SessionIndex`, `HashPool`), залежність `require_role` (`node/api/security.py`), маршрути `/auth/*`, `/admin/*` | Реалізовано (Епік 3b) |
| Верифікатор | Не автентифікується: читання публічне, а результат перевіряється локально (Merkle proof і підпис запису) | SPA | Цільовий (Епік 4) |

**Облікові записи персоналу, але без JWT і без облікових записів верифікаторів.** З Епіку 3b ([SRS п. 3.7](srs.md#37-облікові-записи-персоналу-та-журнал-аудиту-епік-3b-v14), [п. 6.2](srs.md#62-припущення-та-рішення-щодо-обсягу)) кожен вузол зберігає облікові записи працівників СВОГО закладу локально (`ACCOUNTS_DIR`: `accounts.json`, `sessions.json`, `audit.log`); вони не реплікуються, не потрапляють у ланцюг і знімки. Паролі хешуються Argon2id (t = 3, m = 64 МіБ, p = 4) у пулі потоків поза циклом подій, не більше двох одночасно. Токен навмисно непрозорий, а не JWT: його можна миттєво відкликати (вихід, зміна чи скидання пароля, вимкнення облікового запису), і він нічого не доводить верифікатору — довіра до запису, як і раніше, виникає з підпису закладу й кворуму валідаторів. Невдалий вхід завжди дає однакову відповідь `401 invalid_credentials` з однаковим часом (фіктивна перевірка хеша для невідомого імені). Першого оператора створює CLI `python -m node.accounts` офлайн; HTTP створює лише емітентів.

**Межа довіри видачі (ризик R-1 закрито, Епік 3b, 2026-12-09).** Раніше `POST /documents` не автентифікував людину, і будь-який клієнт, що досяг вузла закладу, отримував запис, підписаний ключем закладу. Тепер видача вимагає Bearer-сесії АКТИВНОГО облікового запису ролі `issuer` цього вузла; оператор отримує `403 forbidden`, сесія з обов'язковою зміною пароля — `403 password_change_required`. Кожна видача фіксується в локальному журналі аудиту парою `issue_requested`/`issue_result` (хто, коли, з якої IP, який хеш), причому `issue_requested` пишеться ДО підписання і за неможливості запису видача відхиляється (`503 audit_unavailable`). Залишкові обмеження (L1–L11 PRD Епіку 3b): зловмисник із доступом на запис до хоста може змінити файли облікових записів або журнал; відсічення хвоста журналу, поки вузол зупинено, не виявляється; до впровадження TLS 1.3 (Епік 6) підтримується лише демонстраційна мережа на `127.0.0.1`.

### 2.4.2 Авторизація та контроль доступу до об'єктів (BOLA, BFLA)

- **BOLA/IDOR не застосовні до ланцюга за моделлю даних.** Ресурсів ланцюга, що належать користувачу, немає: кожен запис ланцюга публічний за призначенням; ідентифікатор працівника в запис не потрапляє. Облікові записи персоналу є ресурсами лише свого вузла: `/auth/*` діє тільки над власною сесією, а `/admin/accounts/{account_id}` доступний лише оператору цього ж закладу. Ідентифікатор ресурсу `GET /documents/{hash}` — SHA-256 файлу (простір 2²⁵⁶), тому перебір ідентифікаторів не дає доступу до документа, якого перевіряючий не має.
- **Розмежування функцій (BFLA).** Мутуючі маршрути: `POST /documents` (лише роль `issuer`), `/admin/*` (лише роль `operator`; HTTP створює тільки емітентів, поле `role` у тілі дає 422, дії над обліковим записом оператора — `403 operator_account_protected`, оператори змінюються лише через CLI), `/auth/*` (власна сесія) і `POST /peers/register` (підпис ключем, який `ValidatorSet` тримає для цього `node_id`, або ключем, що реєструється, для невалідатора). Реєстрація піра не змінює `ValidatorSet` і кворум ([SRS-FUN-26](srs.md#srs-fun-26)), тому Sybil-вузол не отримує права голосу.
- **Права в консенсусі** (RBAC на рівні протоколу): роль «валідатор» визначає лише статичний `ValidatorSet`, роль «первинний вузол» — номер view. Голос від вузла поза `ValidatorSet` або `PrePrepare` не від первинного вузла відхиляється до обробки.

### 2.4.3 Валідація вхідних даних і захист від Mass Assignment

1. Тіло `POST /documents` розбирає DTO Pydantic з `extra="forbid"`: поля поза контрактом дають 422. Це блокує Mass Assignment: клієнт не може передати `signature`, `issuer_id` чи `issued_at` і вплинути на підписаний запис ([SRS-FUN-32](srs.md#srs-fun-32)). DTO `RegisterRequest` (`POST /peers/register`) зайві поля зараз ігнорує, хоча контракт оголошує `additionalProperties: false`; поля, що впливають на результат, у ньому всі перевіряються, тож це розбіжність контракту й коду, а не вразливість (M8, [п. 2.8.6](#286-аудит-артефактів-лр-7-та-контроль-якості-документації)).
2. Шаблони: хеш `^[0-9a-f]{64}$`, ідентифікатор `^[A-Za-z0-9._-]{1,64}$`, хост `^[A-Za-z0-9.-]{1,253}$`, порт 1…65535, PEM ≤ 2048 символів ([SRS-NFR-SEC-04](srs.md#srs-nfr-sec-04)).
3. `metadata`: канонічне кодування ≤ `METADATA_MAX_BYTES` (1024 байти), дробові числа заборонені, повторені ключі JSON і надмірна вкладеність дають 422 (а не 500).
4. **Ін'єкції.** SQL-ін'єкція неможлива за конструкцією: бекенд SQLite звертається до таблиць `meta` і `blocks` лише параметризованими запитами за позицією, а значення від клієнта в запит не потрапляють. NoSQL- і командних інтерпретаторів у вузлі немає. XSS у SPA обмежує CSP від `SPA Host` ([SRS-NFR-SEC-09](srs.md#srs-nfr-sec-09)) і рендеринг React без `dangerouslySetInnerHTML` (Епік 4).
5. **SSRF.** Адреса піра з `POST /peers/register` використовується для вихідних з'єднань, тому перед з'єднанням ім'я хоста розв'язується, а адреси loopback, link-local, unspecified, multicast, `0.0.0.0/8`, `::/96` і метаданих хмари (`169.254.169.254`, `fd00:ec2::254`) відхиляються (`netguard`).

### 2.4.4 Захист від зловживання ресурсами (DoS, Brute-Force)

| Контроль | Значення | Стан |
| --- | --- | --- |
| Ліміт тіла HTTP | 5120 байт / 8 КіБ / 16 КіБ за маршрутом; 413 | Реалізовано |
| Ліміт кадру WebSocket | рукостискання 1 КіБ; невалідатор 64 КіБ; валідатор 8 МіБ | Реалізовано |
| Одночасні рукостискання | `MAX_CONCURRENT_HANDSHAKES` = 8; не більше 8 каналів невалідаторів | Реалізовано |
| Розмір реєстру пірів | 256 записів, TTL невалідаторів; 503 `peer_registry_full` | Реалізовано |
| Mempool | `MEMPOOL_MAX_SIZE` = 10 000, квота на відправника пересилання (частка 1/n); 503 `mempool_full` | Реалізовано |
| Пересилання первинному вузлу | до 4 запитів у роботі на канал, таймаут 2000 мс | Реалізовано |
| Обмеження частоти | 100 запитів / 60 с на IP, 429 із `Retry-After`, сфери `http` і `websocket` ([SRS-NFR-SEC-05](srs.md#srs-nfr-sec-05)) | Не реалізовано (Слайс 31a, розбіжність M6) |
| Ліміт тіла `/auth/*`, `/admin/*` | 4 КіБ за префіксом шляху; 413 із `Cache-Control: no-store` | Реалізовано (Епік 3b) |
| Блокування входу | ковзне вікно 300 с: 5 невдач на ім'я або 20 на транспортну IP → блокування 900 с, `429 login_rate_limited`; LRU 10 000 ключів, витісняється найстаріший незаблокований | Реалізовано (Епік 3b) |
| Обчислення Argon2id | пул на `LOGIN_MAX_CONCURRENT_HASHES` = 2 потоки, очікування слота ≤ 2 с, інакше `503 login_busy`; пам'ять ≤ 2 × 64 МіБ | Реалізовано (Епік 3b) |

**Brute-Force на облікові дані** обмежують блокування входу за іменем і за IP (заголовки проксі ігноруються, `--no-proxy-headers`), однакова відповідь і однаковий час для будь-якої невдачі та дорогий хеш Argon2id. Прийнятий компроміс: зловмисник, що знає ім'я працівника, може заблокувати його вхід на 15 хв (CLI оператора і верифікація при цьому працюють). Перебір хешів документів не має сенсу (п. 2.4.2). Залишкова поверхня DoS до впровадження обмеження частоти — `GET /chain` і `GET /documents/{hash}`; її обмежують розмір сторінки (`MAX_PAGE_SIZE` = 100) і прив'язка портів до `127.0.0.1` у демонстрації.

### 2.4.5 Цілісність реєстру (захист від підробки та backdating)

- Кожен блок перевіряється повністю до запису: хеш, `previous_hash`, корінь Меркла (RFC 6962, домени листка `0x00` і вузла `0x01`), підписи пропозера й записів, кворум `Commit` (PBFT) або складність (PoW), неспадання мітки часу і межа майбутнього зсуву `MAX_FUTURE_SKEW_MS` ([SRS-FUN-12…18](srs.md#srs-fun-12), [SRS-FUN-65](srs.md#srs-fun-65)).
- Зміна одного байта в будь-якому записі змінює корінь Меркла, хеш блоку й ланцюжок посилань, тому backdating виявляється валідацією в 100 % тестових випадків ([SRS-NFR-REL-03](srs.md#srs-nfr-rel-03)); пошкоджений локальний ланцюг вузол відновлює синхронізацією з пірами.
- Byzantine-поведінка (подвійне голосування, конфліктні блоки) фіксується в журналі `byzantine_events` і зберігається між перезапусками; зняти статус може лише оператор одноразовим токеном `BYZANTINE_RESET_ON_BOOT`.

### 2.4.6 Секрети та ключі

- Приватні ключі `IssuerKeyPair` і `NodeKeyPair` — PEM-файли з правами 0600; `KeyStore` відмовляється читати ключ з ширшими правами. У контейнері ключі монтуються лише для читання і копіюються entrypoint у `tmpfs` з правами 0600 від користувача без привілеїв (UID 10001) ([SRS-NFR-SEC-07](srs.md#srs-nfr-sec-07)).
- Ключі, реєстри `config/validators.json`, `config/issuers.json`, `.env`, `*.pem`, `*.key` і каталог `data/` виключено з git (`.gitignore`); у журнали ключі, підписи та вміст документів не записуються ([SRS-NFR-OBS-01](srs.md#srs-nfr-obs-01)).
- Контейнер: `cap_drop: [ALL]` з мінімальним набором повернених можливостей для entrypoint, `no-new-privileges`, процес вузла працює без root.
- **Сховище облікових записів (Епік 3b):** каталог `0700`, файли `0600`, власник — ефективний uid вузла, символічні посилання відхиляються (на POSIX); інакше вузол не зупиняється, а переходить у деградований режим автентифікації (вхід, видача, `/admin/*` — 503), а CLI завершується з кодом 2. Запис — атомарний (тимчасовий файл, `fsync`, `os.replace`) під блокуванням `auth.lock`; `node.lock` не дає двом вузлам ділити один каталог. На Windows права не перевіряються (WARNING, інструкція `icacls` у README). Паролі, хеші й токени не потрапляють у журнали, відповіді (крім одноразової відповіді входу) і журнал аудиту ([SRS-NFR-SEC-12](srs.md#srs-nfr-sec-12), [SRS-NFR-SEC-13](srs.md#srs-nfr-sec-13)).

### 2.4.7 Транспорт, CORS і журналювання

- **TLS 1.3** для HTTPS і `wss` завершується в процесі вузла ([SRS-NFR-SEC-02](srs.md#srs-nfr-sec-02)); стан: не реалізовано (Слайси 32a/32b). До того моменту канали в демонстрації працюють у мережі docker compose і на `127.0.0.1`.
- **CORS**: список origin із конфігурації, без `*`, методи `GET` і `POST`, дозволені заголовки лише `Authorization` і `Content-Type` (Епік 3b звузив `["*"]`), без cookie та передавання облікових даних браузером (токен — лише в заголовку, тому CSRF на основі cookie не застосовний). Відповіді `/auth/*` і `/admin/*` мають `Cache-Control: no-store`. CORS не захищає WebSocket, тому для `/ws/blocks` браузерних клієнтів запланований `OriginGuard` (Епік 4).
- **Журналювання безпеки (Audit Logging):** відхилення реєстрації піра, невдалі рукостискання, Byzantine-події, відхилені блоки з причиною (`reason`) записуються в журнал вузла без IP, ключів і вмісту записів; Byzantine-події доступні через `GET /node/info`. Структурований формат JSON із полями `timestamp`, `level`, `node_id`, `event` ([SRS-NFR-OBS-01](srs.md#srs-nfr-obs-01)) запланований разом із контуром спостережуваності (Слайс 30).
- **Журнал аудиту дій персоналу (Епік 3b):** окремий файл `audit.log` (JSON Lines, `fsync` на кожен запис) з хеш-ланцюжком `seq`/`prev_hash`/`entry_hash`, 13 типів подій (вхід, невдача, блокування, вихід, зміна пароля, `issue_requested`, `issue_result`, `authz_denied`, дії оператора, `audit_tail_repaired`). Журнал виявляє редагування, вставлення, перестановку й видалення рядків, крім відсічення хвоста, поки вузол зупинено (L6); регресія номера голови під час роботи переводить вузол у деградований режим аудиту до перезапуску. Перевірка — `python -m node.accounts audit-verify`, читання — `GET /admin/audit` (лише оператор). Журнал містить `source_ip` працівника — задокументований виняток [SRS-NFR-COMP-02](srs.md#srs-nfr-comp-02).

### 2.4.8 Безпека ланцюга постачання та CI

| Контроль | Інструмент | Стан |
| --- | --- | --- |
| Сканування образу | `trivy image`: 0 CRITICAL; базовий образ за digest ([SRS-NFR-INF-02](srs.md#srs-nfr-inf-02)) | Заплановано (Епік 6) |
| Пошук секретів | `trivy fs --scanners secret`: 0 знахідок | Заплановано (Епік 6) |
| Вразливі залежності | `pip-audit` для Python, `npm audit` для SPA у CI | Заплановано (Епік 6) |
| Якість документації | `markdownlint-cli2` у GitHub Actions на кожен Pull Request ([п. 2.8.6](#286-аудит-артефактів-лр-7-та-контроль-якості-документації)) | Реалізовано (ЛР №7) |

### 2.4.9 Відповідність OWASP API Security Top 10 (2023)

| Ризик | Контроль у системі |
| --- | --- |
| API1 BOLA | Ланцюг: ресурсів користувача немає, ідентифікатор — SHA-256 (п. 2.4.2); облікові записи — лише на вузлі свого закладу, `/admin/accounts/{id}` лише для оператора, облікові записи операторів захищені (Епік 3b) |
| API2 Broken Authentication | Персонал: Argon2id, однакова відповідь на невдалий вхід, блокування за іменем і IP, непрозорі токени з відкликанням і абсолютним строком дії (Епік 3b, R-1 закрито); вузли: підписи ECDSA закладів і вузлів, domain tags, мітка `issued_at` на реєстрації (п. 2.4.1) |
| API3 Broken Object Property Level Authorization | `extra="forbid"` для `POST /documents` (M8 для `POST /peers/register`); заборона `signature`, `issuer_id`; `issuer_name` не підписується й підставляється сервером |
| API4 Unrestricted Resource Consumption | Ліміти тіл, кадрів, mempool, реєстру пірів, сторінок; rate limit — Слайс 31a |
| API5 Broken Function Level Authorization | Ролі `issuer` (`POST /documents`) і `operator` (`/admin/*`) перевіряються до розбору тіла, `403 forbidden`; оператори створюються лише CLI (Епік 3b); права в консенсусі визначає лише `ValidatorSet`; реєстрація піра не дає права голосу |
| API6 Unrestricted Access to Sensitive Business Flows | Глобальна заборона дублікатів хеша (409); захоплення хеша інсайдером — задокументоване обмеження |
| API7 SSRF | `netguard` для адрес пірів (п. 2.4.3) |
| API8 Security Misconfiguration | Перевірка конфігурації під час старту з відмовою ([SRS-NFR-REL-04](srs.md#srs-nfr-rel-04)); CORS без `*`; порти на `127.0.0.1` |
| API9 Improper Inventory Management | Єдиний контракт [openapi.yaml](api/openapi.yaml); маршрути поза контрактом (`/metrics/consensus`) перелічено в п. 2.5.6 |
| API10 Unsafe Consumption of APIs | Блоки й ланцюги від пірів проходять повну валідацію; розмір і час завантаження обмежені (`MAX_SYNC_BLOCKS`, 5 с на запит, 60 с на піра) |

## 2.5 Специфікація міжсервісних контрактів (API) та топологія маршрутів

Контракт зафіксовано за підходом API-First у форматі OpenAPI 3.0.3 (YAML): **[openapi.yaml](api/openapi.yaml)**. Формат REST/OpenAPI обрано, а gRPC Protobuf відхилено рішенням [ADR-0001](adr/0001-choice-of-technology.md): браузерна SPA не може викликати gRPC без додаткового проксі, а канонічне кодування підписів (JSON) не повинно дублюватися другим форматом серіалізації. Контракт можна використати для генерації клієнтського SDK SPA та для перевірки відповідностей вузла інструментом Schemathesis ([SRS п. 7](srs.md#7-verification-criteria-критерії-верифікації)).

### 2.5.1 Взаємодіючі контейнери

Інтерфейс реалізовано між контейнерами рівня 2 моделі C4 ([діаграма](#diagram-level2)):

| Клієнт | Сервер | Операції контракту | Призначення |
| --- | --- | --- | --- |
| SPA (React, TypeScript) | Вузол (FastAPI) | `POST /auth/login`, `POST /auth/logout`, `GET /auth/me`, `POST /auth/change-password`, `POST /documents`, `GET /documents/{hash}`, `GET /chain`, `GET /node/info` | Вхід працівника, видача, верифікація, візуалізація ланцюга |
| HTTP-клієнт оператора (SPA або `curl`) | Вузол | `POST /admin/accounts`, `GET /admin/accounts`, `POST /admin/accounts/{id}/disable`, `.../enable`, `.../reset-password`, `GET /admin/audit` | Керування обліковими записами емітентів і читання журналу аудиту (Епік 3b) |
| Вузол | Вузол | `GET /chain`, `POST /peers/register`, `GET /peers` | Синхронізація ланцюга та реєстр піров |
| Docker healthcheck, Prometheus | Вузол | `GET /node/info` (healthcheck); `GET /metrics/consensus` (метрики консенсусу, JSON, поза цим контрактом) | Контроль стану |

Канали `WS /ws/blocks` і `WS /ws/pbft` не описуються в OpenAPI (специфікація не охоплює WebSocket): склад повідомлень і підписи визначено в [SRS-FUN-24…27](srs.md#srs-fun-24), [SRS-FUN-43](srs.md#srs-fun-43) та [ADR-0001](adr/0001-choice-of-technology.md).

### 2.5.2 Операції контракту

| Операція | Успіх | Помилки | Вимоги |
| --- | --- | --- | --- |
| `POST /documents` | 202 `IssueAccepted` | 401, 403, 409, 413, 422, 429, 500, 502, 503 | [SRS-FUN-32…34](srs.md#srs-fun-32), [SRS-FUN-73](srs.md#srs-fun-73), [SRS-FUN-77](srs.md#srs-fun-77), [SRS-NFR-SEC-03](srs.md#srs-nfr-sec-03) |
| `GET /documents/{hash}` | 200 `DocumentVerification` | 404, 422, 429, 500 | [SRS-FUN-38, 39](srs.md#srs-fun-38) |
| `GET /chain?from&to` | 200 `ChainPage` | 422, 429, 500 | [SRS-FUN-40](srs.md#srs-fun-40), [SRS-FUN-44](srs.md#srs-fun-44) |
| `GET /node/info` | 200 `NodeInfo` | 429, 500 | [SRS-FUN-41](srs.md#srs-fun-41), [SRS-FUN-58](srs.md#srs-fun-58) |
| `GET /peers` | 200 `PeerList` | 429, 500 | [SRS-FUN-42](srs.md#srs-fun-42) |
| `POST /peers/register` | 200 `PeerList` | 403, 409, 422, 429, 500, 503 | [SRS-FUN-42](srs.md#srs-fun-42) |
| `POST /auth/login` | 200 `LoginResponse` | 401, 413, 422, 429, 503 | [SRS-FUN-73](srs.md#srs-fun-73), [SRS-NFR-SEC-11](srs.md#srs-nfr-sec-11) |
| `POST /auth/logout` | 204 | 401, 503 | [SRS-FUN-74](srs.md#srs-fun-74) |
| `GET /auth/me` | 200 `Me` | 401, 503 | [SRS-FUN-73](srs.md#srs-fun-73) |
| `POST /auth/change-password` | 204 | 401, 403, 413, 422, 429, 503 | [SRS-FUN-75](srs.md#srs-fun-75) |
| `POST /admin/accounts` | 201 `Account` | 401, 403, 409, 413, 422, 503 | [SRS-FUN-76](srs.md#srs-fun-76) |
| `GET /admin/accounts` | 200 `AccountList` | 401, 403, 422, 503 | [SRS-FUN-76](srs.md#srs-fun-76) |
| `POST /admin/accounts/{account_id}/disable`, `.../enable`, `.../reset-password` | 200 `Account` | 401, 403, 404, 413, 422, 503 | [SRS-FUN-76](srs.md#srs-fun-76) |
| `GET /admin/audit` | 200 `AuditPage` | 401, 403, 422, 503 | [SRS-FUN-78](srs.md#srs-fun-78) |

Основний сценарій (видача й верифікація) наведено на діаграмі послідовності.

<a id="diagram-api-sequence"></a>

```mermaid
sequenceDiagram
    autonumber
    participant SPA as SPA (браузер)
    participant N as Вузол закладу
    participant M as Mempool
    participant C as Консенсус PoW/PBFT
    participant V as Верифікатор (SPA)

    SPA->>N: POST /auth/login {username, password}
    N-->>SPA: 200 {token, expires_at, account}
    SPA->>SPA: hash := SHA-256(файл)
    SPA->>N: POST /documents {hash, metadata}, Authorization: Bearer token
    N->>N: сесія й роль issuer (401/403), схема й розмір metadata (422)
    N->>N: журнал аудиту: issue_requested (неможливо — 503 audit_unavailable)
    N->>N: готовність вузла й primary
    alt hash уже в ланцюгу, mempool або в дорозі до primary
        N-->>SPA: 409 duplicate_hash
    else запис прийнято
        N->>N: record := Sign(IssuerKeyPair, {hash, issuer_id, issued_at, metadata})
        N->>M: додати record (не-primary PBFT пересилає primary через forward_record)
        N-->>SPA: 202 {document_hash, issuer_id, issued_at, status: accepted}
    end
    N->>N: журнал аудиту: issue_result (статус відповіді)
    M->>C: take_batch (до 500 записів)
    C->>N: блок фіналізовано
    N-->>SPA: подія про блок (/ws/blocks)
    V->>N: GET /documents/{hash}
    N-->>V: 200 {document_hash, issuer_id, issuer_name, issued_at, block_index, chain_valid, merkle_root, merkle_proof, record}
    V->>V: leaf := H(0x00 ‖ Canon(record)), перевірка merkle_proof відносно merkle_root, перевірка підпису
```

### 2.5.3 Автентифікація та безпека

Модель автентифікації контракту відрізняється від типової для REST із JWT. У ЛР №5 облікових записів не було зовсім; рішенням автора від 2026-12-08 (Епік 3b, закриває R-1) їх введено лише для персоналу закладу ([SRS п. 3.7, 6.2](srs.md#62-припущення-та-рішення-щодо-обсягу)):

- **Bearer-сесії персоналу, без OAuth2/OIDC і JWT.** `components.securitySchemes.bearerAuth` (`type: http`, `scheme: bearer`) застосовано до `POST /documents` (роль `issuer`), `/admin/*` (роль `operator`) і `/auth/logout`, `/auth/me`, `/auth/change-password`; `POST /auth/login` і всі читання мають `security: []`. Токен непрозорий (43 символи), сервер зберігає лише його SHA-256, строк дії абсолютний. Заголовок `Authorization` перевіряється ДО розбору тіла: відсутній або хибний токен дає 401 навіть для невалідного тіла. Відповіді `/auth/*` і `/admin/*` мають `Cache-Control: no-store`.
- **Верифікація без облікових записів.** Токен користувача нічого б не доводив верифікатору: той не зобов'язаний довіряти вузлу, оскільки перевіряє Merkle proof і підпис запису локально. Тому `GET /documents/{hash}`, `GET /chain`, `GET /node/info`, `GET /peers` і `POST /peers/register` залишаються з `security: []`.
- **Автентичність емітента** забезпечує ECDSA P-256 підпис `DocumentRecord`: вузол підписує запис ключем `IssuerKeyPair` власного закладу (приватний ключ не залишає том вузла й не потрапляє в SPA), а перевірка виконується за `IssuerRegistry` ([SRS-FUN-08, 09](srs.md#srs-fun-08)). Тіло запиту `POST /documents` із полем `signature` відхиляється (422): клієнт не може подати вже підписаний запис.
- **Ідентичність вузла** підтверджується підписом `NodeKeyPair` над доменним payload на каналах WebSocket ([SRS-FUN-25](srs.md#srs-fun-25)); REST-реєстрація піра теж підписана (`issued_at`, `signature`, домен `node/peer-register/v1`): ідентичність валідатора підписується ключем, який `ValidatorSet` тримає для нього, інша ідентичність — ключем, що реєструється; реєстр піров не впливає на кворум.
- **Транспорт:** TLS 1.3 завершується в процесі вузла (HTTPS, `wss`), mTLS не вимагається ([SRS-NFR-SEC-08](srs.md#srs-nfr-sec-08)).
- **Обмеження частоти:** 100 запитів за 60 с на IP за замовчуванням; перевищення — 429 із заголовком `Retry-After` ([SRS-NFR-SEC-05](srs.md#srs-nfr-sec-05)); SPA повторює запит з урахуванням `Retry-After` ([SRS-FUN-55](srs.md#srs-fun-55)). Вимога специфікована, у вузлі ще не реалізована (п. 2.8.2, M6).
- **Коди 401 і 403 розмежовано:** 401 `unauthenticated` (із `WWW-Authenticate: Bearer`) — немає чинної сесії; 401 `invalid_credentials` — невдалий вхід; 403 `forbidden` / `password_change_required` — сесія є, але дія не дозволена. Підпис емітента, як і раніше, перевіряється на боці вузла: емітент, невідомий primary, отримує 403 `unregistered_issuer`.

### 2.5.4 Каталог помилок

Усі помилки мають єдину оболонку `{"error": {"code", "message", "details"}}` ([SRS-FUN-46](srs.md#srs-fun-46)); поле `code` — закритий перелік.

| HTTP | `code` | Умова | Операції |
| --- | --- | --- | --- |
| 401 | `unauthenticated` | Немає, хибний, прострочений або відкликаний токен, вимкнений обліковий запис; заголовок `WWW-Authenticate: Bearer` | `POST /documents`, `/auth/*` (крім входу), `/admin/*` |
| 401 | `invalid_credentials` | Невдалий вхід (однакова відповідь для будь-якої причини) | `POST /auth/login` |
| 403 | `forbidden` | Роль сесії не дозволяє дію | `POST /documents`, `/admin/*` |
| 403 | `password_change_required` | Сесія повинна спершу змінити пароль | `POST /documents`, `/admin/*` |
| 403 | `invalid_current_password` | Хибний поточний пароль | `POST /auth/change-password` |
| 403 | `operator_account_protected` | Цільовий обліковий запис — оператор (змінюється лише CLI) | `/admin/accounts/{id}/*` |
| 403 | `unregistered_issuer` | Primary не знає емітента пересланого запису | `POST /documents` |
| 403 | `registration_unauthenticated` | Реєстрацію не підписано, вона прострочена або підпис не збігається | `POST /peers/register` |
| 404 | `not_found` | Хеш відсутній у фіналізованих блоках (невідомий або ще в mempool); невідомий обліковий запис | `GET /documents/{hash}`, `/admin/accounts/{id}/*` |
| 405 | `method_not_allowed` | Недопустимий метод | усі |
| 409 | `duplicate_hash` | Хеш уже у фіналізованому блоці, у mempool або в дорозі до primary | `POST /documents` |
| 409 | `username_taken` | Ім'я користувача вже зайняте | `POST /admin/accounts` |
| 409 | `peer_key_mismatch` | `node_id` уже зареєстровано з іншим ключем | `POST /peers/register` |
| 409 | `stale_registration` | Для піра вже є новіша реєстрація | `POST /peers/register` |
| 413 | `payload_too_large` | Тіло перевищує ліміт шляху (`POST /documents` — 4 × `METADATA_MAX_BYTES` + 1024 байт, `POST /peers/register` — 8 КіБ, префікси `/auth/` і `/admin/` — 4 КіБ, решта — 16 КіБ) | `POST /documents`, `POST /peers/register`, `/auth/*`, `/admin/*` |
| 422 | `validation_error` | Хеш поза шаблоном `^[0-9a-f]{64}$`, зайві поля (у т. ч. `signature`), повторений ключ JSON, надто глибока вкладеність, неприйнятний ключ | усі з параметрами |
| 422 | `invalid_metadata`, `metadata_too_large` | `metadata` не кодується канонічно або перевищує `METADATA_MAX_BYTES` | `POST /documents` |
| 422 | `invalid_record` | Primary відхилив пересланий запис | `POST /documents` |
| 422 | `invalid_range` | `to` менше за `from` | `GET /chain` |
| 422 | `invalid_peer_address` | Адреса не маршрутизується (loopback, link-local, multicast, власна адреса вузла) | `POST /peers/register` |
| 429 | `rate_limited` | Перевищено ліміт запитів; заголовок `Retry-After` (специфіковано, не реалізовано) | усі |
| 429 | `login_rate_limited` | Ім'я або IP заблоковано після невдалих входів; `Retry-After` | `POST /auth/login`, `POST /auth/change-password` |
| 500 | `internal_error` | Необроблена помилка; текст винятку не розкривається | усі |
| 500 | `chain_integrity_error` | Хеш трапляється більше ніж в одному блоці або не рівно один раз у своєму блоці; `details` містить індекси блоків | `GET /documents/{hash}` |
| 502 | `not_validator`, `auth_failed` | Primary відхилив канал пересилання | `POST /documents` |
| 502 | `forward_protocol_error` | Primary відповів поза закритим набором відповідей | `POST /documents` |
| 503 | `peer_registry_full` | Реєстр піров заповнений | `POST /peers/register` |
| 503 | `login_busy` | Немає вільного слота Argon2id протягом 2 с; `Retry-After: 1` | вхід, зміна та скидання пароля, створення облікового запису |
| 503 | `auth_store_unavailable` | Сховище облікових записів недоступне (блокування понад 2 с — `Retry-After: 2`; деградований режим — `Retry-After: 5`) | `POST /documents`, `/auth/*`, `/admin/*` |
| 503 | `audit_unavailable` | Обов'язковий запис журналу аудиту неможливий (для видачі — до підписання); `Retry-After: 5` | `POST /documents`, `/auth/*`, `/admin/*` |
| 503 | `not_ready`, `chain_invalid`, `no_primary`, `not_primary`, `mempool_full`, `forward_timeout`, `forward_unavailable` | Вузол стартує або зупиняється; локальний ланцюг недійсний; primary не визначено (view-change); вузол не primary; mempool заповнений; primary не відповів або недоступний. Усі з заголовком `Retry-After` | `POST /documents` |

Додатково застосовується код `http_error` (інші помилки HTTP рівня фреймворку).

### 2.5.5 Інваріанти контракту

1. `hash`, `block_hash`, `merkle_root`, `previous_hash` відповідають шаблону `^[0-9a-f]{64}$`; підписи — hex у нижньому регістрі.
2. Усі мітки часу — цілі числа мілісекунд Unix epoch (`int64`); `float` у `metadata` відхиляється.
3. `issuer_name` — не підписане поле відображення; перевірка підпису використовує лише `record`. `chain_valid` — вердикт кешу валідності вузла: верифікатор не повинен довіряти знайденому запису, якщо воно `false`.
4. Сторінка `GET /chain` містить не більше `MAX_PAGE_SIZE` блоків (за замовчуванням 100; значення задає конфігурація вузла), діапазон включний з обох боків; початковий індекс вище за tip дає порожню сторінку (`to_index = null`), а не 404.
5. `merkle_proof` містить не більше 9 кроків (дерево з ≤ 500 листків); крок `promoted` не має `sibling_hash`.
6. Відповідь `POST /documents` повертається до фіналізації блоку; єдиним джерелом істини про фіналізацію є `GET /documents/{hash}` (200) або подія `/ws/blocks`.

### 2.5.6 Карта інтерфейсних маршрутів системи

Матриця охоплює всі маршрути вузла, а не лише операції контракту: маршрути REST із [openapi.yaml](api/openapi.yaml) (API-REQ-01…06), службовий маршрут метрик поза контрактом (API-REQ-07) і канал WebSocket (API-REQ-08…10). Префікса версії (`/api/v1`) немає: версію контракту задає `info.version` в `openapi.yaml`, а несумісна зміна формату ланцюга вимагає нової мережі (`CHAIN_FORMAT_VERSION`). Обробник усіх маршрутів — контейнер «Вузол» ([діаграма рівня 2](#diagram-level2)); у колонці вказано компонент рівня 3.

| ID | Метод | URI | Вхідні параметри / Payload | Відповідь | Ліміти та захист | Призначення / компонент-обробник |
| --- | --- | --- | --- | --- | --- | --- |
| API-REQ-01 | POST | `/documents` | Header `Authorization: Bearer` (роль `issuer`); body JSON `IssueRequest`: `hash` (string, `^[0-9a-f]{64}$`), `metadata` (object, канонічно ≤ 1024 байти, без `float`); `additionalProperties: false` | 202 `IssueAccepted` | 401/403 до розбору тіла; тіло ≤ 5120 байт (413); строгий JSON (422); аудит `issue_requested` до підписання (503 `audit_unavailable`); дублікат — 409; 503 із `Retry-After` | Видача документа; `require_role(ISSUER)` → маршрут `documents.py` → `Mempool` або `ForwardChannel` (IssuanceService); `AccountService` (аудит) |
| API-REQ-02 | GET | `/documents/{hash}` | Path `hash` (string, `^[0-9a-f]{64}$`) | 200 `DocumentVerification` | 404 `not_found`; 422 | Верифікація: запис, `merkle_proof` (≤ 9 кроків), `chain_valid`; ChainQueryService |
| API-REQ-03 | GET | `/chain` | Query `from` (int64 ≥ 0, за замовчуванням 0), `to` (int64 ≥ 0, необов'язковий) | 200 `ChainPage` | Сторінка ≤ `MAX_PAGE_SIZE` = 100 блоків, `truncated`; 422 `invalid_range` | Візуалізація ланцюга й синхронізація; ChainQueryService, `ChainSync` піра |
| API-REQ-04 | GET | `/node/info` | — | 200 `NodeInfo` (15 полів) | — | Стан вузла, healthcheck Docker (`serving`); ChainQueryService, `ValidityCache` |
| API-REQ-05 | GET | `/peers` | Query `limit` (int, 1…256, за замовчуванням 256), `offset` (int ≥ 0) | 200 `PeerList` | Пагінація обов'язкова; реєстр ≤ 256 записів | Перелік відомих пірів; PeerRegistry |
| API-REQ-06 | POST | `/peers/register` | Body JSON `RegisterRequest`: `node_id` (`^[A-Za-z0-9._-]{1,64}$`), `host` (`^[A-Za-z0-9.-]{1,253}$`), `port` (1…65535), `public_key` (PEM ≤ 2048), `issued_at` (int64), `signature` (hex) | 200 `PeerList` | Тіло ≤ 8 КіБ; підпис (403); `netguard` (422); 409; 503 | Реєстрація піра; PeerRegistry, PeerAuthenticator |
| API-REQ-07 | GET | `/metrics/consensus` | — | 200 масив `MetricOut` (JSON) | Без PII і ключів; поза контрактом | Метрики консенсусу Епіку 3; експорт Prometheus `GET /metrics` — Слайс 30 |
| API-REQ-08 | WS | `/ws/blocks`, тип `hello` | Рукостискання: `node_id`, `nonce`, `eph`, підпис `NodeKeyPair` (домен `node/ws-hello/v2`) | Взаємне підтвердження | Повідомлення ≤ 1 КіБ; ≤ 8 одночасних рукостискань | Автентифікація каналу піра; PeerAuthenticator |
| API-REQ-09 | WS | `/ws/blocks`, типи `pbft_pre_prepare`, `pbft_prepare`, `pbft_commit`, `pbft_view_change`, `pbft_new_view`, `forward_record`, `forward_record_reply` | Підписані повідомлення консенсусу; запис `DocumentRecord` | Відповідь лише на `forward_record` (за `request_id`) | Кадр ≤ 8 МіБ для валідатора, ≤ 64 КіБ для інших; до 4 `forward_record` у роботі на канал | Консенсус PBFT і пересилання записів первинному вузлу; `PbftEngine`, `ForwardChannel` |
| API-REQ-10 | WS | `/ws/blocks`, тип блоку | Фіналізований блок (схема `Block`) | — | Повна валідація перед записом | Розсилка блоків; `ValidationGateway` → `ChainState`. Підписка SPA (лише читання, `OriginGuard`) — Епік 4 |

| API-REQ-11 | POST | `/auth/login` | Body `{username, password}` (строгий JSON) | 200 `LoginResponse` (токен 43 символи) | Тіло ≤ 4 КіБ; блокування за іменем/IP (429); слот Argon2id (503 `login_busy`); `no-store` | Вхід працівника; `AccountService.login`, `HashPool`, `LoginLimiter` (Епік 3b) |
| API-REQ-12 | POST | `/auth/logout` | Header `Authorization: Bearer` | 204 | 401 | Відкликання сесії; `SessionIndex` |
| API-REQ-13 | GET | `/auth/me` | Header `Authorization: Bearer` | 200 `Me` | 401; дозволено і при обов'язковій зміні пароля | Поточний обліковий запис; `AccountService` |
| API-REQ-14 | POST | `/auth/change-password` | Header `Authorization`; body `{current_password, new_password}` | 204 | 403 `invalid_current_password`; 422; 429; тіло ≤ 4 КіБ | Зміна власного пароля, відкликання всіх сесій; `AccountService.change_password` |
| API-REQ-15 | POST | `/admin/accounts` | Header `Authorization` (роль `operator`); body `{username, password}` (поле `role` — 422) | 201 `Account` | 409 `username_taken`; тіло ≤ 4 КіБ | Створення облікового запису емітента; `AccountService.admin_create` |
| API-REQ-16 | GET | `/admin/accounts` | Query `limit` (1…`MAX_PAGE_SIZE`, пропущений — `min(100, MAX_PAGE_SIZE)`), `offset` (≥ 0) | 200 `AccountList` | Значення понад максимум — 422 | Перелік облікових записів у порядку створення, без хешів |
| API-REQ-17 | POST | `/admin/accounts/{account_id}/disable`, `.../enable` | Path `account_id` (UUID, будь-який регістр) | 200 `Account` | Ідемпотентно; оператор — 403 `operator_account_protected`; 404 | Вимкнення (відкликає сесії) і ввімкнення емітента |
| API-REQ-18 | POST | `/admin/accounts/{account_id}/reset-password` | Path `account_id`; body `{new_password}` | 200 `Account` | Тіло ≤ 4 КіБ; 403; 404; 503 `login_busy` | Скидання пароля емітента (`must_change_password = true`, відкликання сесій) |
| API-REQ-19 | GET | `/admin/audit` | Query `limit` (пропущений — `min(50, MAX_PAGE_SIZE)`), `offset`, `event` (13 назв), `account_id` (UUID) | 200 `AuditPage` | Потокове читання, вікно ≤ `offset + limit`; 503 `audit_unavailable` | Читання журналу аудиту від найновішого запису; `AuditLog.read_page` |

**Відповідність контракту.** Типи полів, шаблони й коди відповідей API-REQ-01…06 і API-REQ-11…19 збігаються з `openapi.yaml` (перевірка скриптом, [п. 2.8.6](#286-аудит-артефактів-лр-7-та-контроль-якості-документації)). Окремого маршруту `/ws/pbft` із цільової діаграми рівня 2 у реалізації немає: повідомлення PBFT мультиплексуються на автентифікованому з'єднанні `/ws/blocks` ([п. 2.3.1](#231-реалізація-як-побудовано-епіки-13-станом-на-2026-11-20)).

**Мережеві політики, спільні для всіх маршрутів.**

- **CORS:** `allow_origins` = `CORS_ORIGINS` (за замовчуванням `http://localhost:5173`, без `*`), методи `GET` і `POST`, дозволені заголовки `Authorization` і `Content-Type`, cookie й облікові дані браузера не передаються.
- **Конфіденційні дані в URL:** у шляхах і query-параметрах передаються лише публічні значення (хеш документа, номери блоків, параметри пагінації, `account_id`). Підписи й ключі передаються лише в тілі `POST`, паролі — лише в тілі `/auth/*` і `/admin/*`, токен сесії — лише в заголовку `Authorization`; журнали вузла не містять ні тіл цих маршрутів, ні заголовка `Authorization`.
- **Заголовки проксі ігноруються:** вузол запускається з `--no-proxy-headers` і `--workers 1`, тому `X-Forwarded-For` не впливає на IP для блокування входу та поле `source_ip` журналу аудиту.
- **Обмеження частоти:** 100 запитів / 60 с на IP, 429 із `Retry-After` ([SRS-NFR-SEC-05](srs.md#srs-nfr-sec-05)) — специфіковано, не реалізовано (M6).
- **Транспорт:** HTTPS і `wss` із TLS 1.3 у цільовій архітектурі (Слайси 32a/32b); у демонстрації порти опубліковано лише на `127.0.0.1`.

### 2.5.7 Наскрізні потоки даних (Data Flows)

**DF-1. Видача документа на непервинному вузлі (PBFT, n = 4).**

1. Працівник входить на вузол свого закладу (`POST /auth/login`); SPA зберігає токен у пам'яті та в `sessionStorage` (ніколи в `localStorage`, cookie чи URL; Епік 4 FR-8). SPA обчислює SHA-256 файлу в браузері (Web Crypto `SubtleCrypto.digest`); файл не залишає браузер.
2. SPA надсилає `POST /documents` із `Content-Type: application/json`, заголовком `Authorization: Bearer <token>` і тілом `{hash, metadata}` на вузол свого закладу (HTTPS, TLS 1.3 у цільовій архітектурі).
3. `CORSMiddleware` перевіряє `Origin`; `BodyLimitMiddleware` відкидає тіло понад 5120 байт (413) ще до розбору JSON.
4. Залежність `require_role(ISSUER)` перевіряє токен за індексом сесій у пам'яті та стан облікового запису (одне `os.stat` файлу `accounts.json`, без Argon2id): немає сесії — 401, оператор або обов'язкова зміна пароля — 403 (подія `authz_denied`).
5. Маршрут розбирає тіло строгим парсером (повторені ключі, вкладеність, зайві поля → 422) і перевіряє розмір `metadata` (422) — ДО перевірки готовності вузла; потім записує в журнал аудиту `issue_requested` з `fsync` (неможливо — 503 `audit_unavailable`, нічого не підписано), перевіряє `serving` (503 `not_ready`) і `chain_valid` (503 `chain_invalid`).
6. Вузол визначає первинний вузол поточного view; якщо його немає — 503 `no_primary` із `Retry-After`.
7. Під `submission_lock` (без `await` усередині) вузол перевіряє хеш в індексі ланцюга, mempool і записах у дорозі (409 `duplicate_hash`), формує `DocumentRecord` з власним `issuer_id` і `issued_at` та підписує його ключем `IssuerKeyPair`; хеш позначається як «у дорозі».
8. Після зняття блокування вузол надсилає `forward_record` первинному вузлу автентифікованим каналом `/ws/blocks` і чекає відповіді не довше 2000 мс (`FORWARD_ACK_TIMEOUT_MS`).
9. Первинний вузол перевіряє запис (`RecordIntake`: емітент у реєстрі, підпис, дублікат, квота відправника) і додає його в mempool; відповідь `accepted` повертається за `request_id`.
10. Вузол закладу відповідає 202 `{status: "accepted", document_hash, issuer_id, issued_at}`, записує в журнал аудиту `issue_result` зі статусом відповіді (поза `submission_lock`, без впливу на відповідь) і стежить за фіналізацією запису (три таймаути раунду без блоку → голос за view-change).
11. Первинний вузол формує блок до 500 записів, проводить раунд `PrePrepare` → `Prepare` → `Commit`; кожен вузол після кворуму (3 з 4) перевіряє блок у `ValidationGateway`, записує його через `ChainState` (тимчасовий файл, `fsync`, `os.replace`) і оновлює індекс `by_document_hash`.
12. SPA отримує подію блоку через `/ws/blocks` (Епік 4) або опитує `GET /documents/{hash}`, доки не отримає 200.

**DF-2. Верифікація документа.**

1. SPA обчислює SHA-256 файлу в браузері та надсилає `GET /documents/{hash}` на будь-який вузол, обраний користувачем.
2. Вузол перевіряє шаблон хеша (422), шукає його в індексі `by_document_hash` за O(1) і, якщо хеша немає у фіналізованих блоках, повертає 404 `not_found`.
3. Вузол повертає 200 із полями `record`, `block_index`, `merkle_root`, `merkle_proof` (≤ 9 кроків), `issuer_name` (не підписане поле відображення) і `chain_valid`.
4. SPA обчислює листок `H(0x00 ‖ Canon(record))`, проходить кроки `merkle_proof` до кореня й порівнює його з `merkle_root` ([SRS-FUN-52](srs.md#srs-fun-52)). Результат «справжній» показується лише якщо корінь збігся і `chain_valid = true`; інакше — «не підтверджено» або «ланцюг вузла недійсний» ([SRS-FUN-51](srs.md#srs-fun-51)).
5. Підпис `record.signature` перевіряють вузли під час валідації блоку. Відкритого ключа емітента у відповіді немає, тому незалежна перевірка підпису в браузері потребує розширення контракту (M9, [п. 2.8.6](#286-аудит-артефактів-лр-7-та-контроль-якості-документації)).

**DF-3. Синхронізація вузла після перезапуску.**

1. `ChainSync` опитує валідаторів і до 8 інших пірів: `GET /chain?from=<tip+1>` сторінками до 100 блоків, таймаут 5 с на запит і 60 с на піра; адреси пірів перевіряє `netguard`.
2. Якщо `previous_hash` першого блоку не збігається з локальним tip, вузол бінарним пошуком знаходить спільного предка.
3. Суфікс від спільного предка перевіряється `ValidationGateway` і замінює локальний лише якщо виграє за правилом вибору режиму (PBFT — більша висота фіналізованого ланцюга, кожен блок якого несе кворум `Commit`; PoW — довший ланцюг, за рівної довжини — менший хеш вершини); записи з відкинутого суфікса повертаються в mempool.
4. Пір, що надіслав недійсний ланцюг, отримує backoff (невалідатор 5…300 с, валідатор ≤ 30 с).

## 2.6 Моделювання користувацького досвіду та транзакційних сценаріїв (Use Cases)

### 2.6.1 Діаграма прецедентів

Діаграму прецедентів побудовано в CASE-інструменті Modelio Open Source 5.4 за нотацією UML 2.5 (оновлено 2026-12-11 за зауваженням викладача: діаграма показує лише цілі акторів — дев'ять прецедентів UC-01…UC-09, включно з прецедентами Епіку 3b; внутрішні кроки системи з діаграми вилучено, див. правило моделювання нижче; асоціації показують напрям навігації від ініціатора взаємодії). Модель (архів проєкту Modelio, відкривається через File → Import project): [uml/use-case-model.modelio.zip](uml/use-case-model.modelio.zip); експорт: `uml/use-case-diagram.png`.

![Діаграма прецедентів системи](uml/use-case-diagram.png)

**Межа системи (Subject):** «Блокчейн-система верифікації документів». До системи належать SPA, вузли-валідатори та їх сховища; мережа вузлів інших закладів показана вторинним актором, бо кожен заклад керує своїм вузлом незалежно.

| Актор | Тип | Роль |
| --- | --- | --- |
| Відвідувач SPA | Первинний | Будь-яка особа з браузером без облікового запису (роботодавець, приймальна комісія, сам власник диплома). Перевіряє автентичність документа й переглядає ланцюг; роль «верифікатор» — це Відвідувач, що виконує UC-02 |
| Емітент | Первинний, нащадок «Відвідувач SPA» | Працівник закладу освіти з обліковим записом ролі `issuer` на вузлі свого закладу: успадковує перевірку й перегляд ланцюга, входить у систему та реєструє хеш документа на вузлі свого закладу |
| Оператор вузла | Первинний | Працівник закладу з обліковим записом ролі `operator` (перший створюється CLI офлайн): розгортає вузол закладу, стежить за його станом, керує обліковими записами емітентів і переглядає журнал аудиту (Епік 3b) |
| Вузли-валідатори інших закладів | Вторинний | Без них не досягається результат двох прецедентів: у UC-01 вони приймають пересланий запис і фіналізують блок консенсусом PBFT/PoW, у UC-05 передають ланцюг новому вузлу закладу під час стартової синхронізації |

| ID | Прецедент | Актори | Зв'язки |
| --- | --- | --- | --- |
| UC-01 | Видати документ | Емітент; вузли-валідатори (вторинний) | Передумова — чинна сесія емітента (UC-07); `<<extend>>` з боку UC-04 |
| UC-02 | Перевірити автентичність документа | Відвідувач SPA (успадковує й Емітент) | Без облікового запису; результат «підтверджено» / «не підтверджено» |
| UC-03 | Переглянути ланцюг блоків | Відвідувач SPA (успадковує й Емітент) | — |
| UC-04 | Відстежити фіналізацію видачі | Емітент | `<<extend>>` UC-01, умова `[отримано 202]` |
| UC-05 | Розгорнути вузол закладу | Оператор вузла; вузли-валідатори (вторинний) | Новий вузол синхронізує ланцюг з пірами до початку обслуговування |
| UC-06 | Переглянути стан вузла | Оператор вузла | — |
| UC-07 | Увійти в систему | Емітент; Оператор вузла | Ім'я та пароль → Bearer-сесія на вузлі свого закладу (`POST /auth/login`); вихід і зміна пароля — частина цього прецедента |
| UC-08 | Керувати обліковими записами емітентів | Оператор вузла | Передумова — чинна сесія оператора (UC-07); створення, вимкнення, ввімкнення, скидання пароля (`/admin/accounts`) |
| UC-09 | Переглянути журнал аудиту | Оператор вузла | Передумова — чинна сесія оператора (UC-07); `GET /admin/audit` |

**Правило моделювання.** Прецедент — це послуга системи, яка дає актору спостережуваний і цінний для нього результат (UML 2.5, п. 18.1); систему розглянуто як «чорну скриньку». Внутрішні кроки, які актор не ініціює і які не мають для нього самостійної цінності, прецедентами не є і на діаграмі не показані — вони специфіковані там, де описано їхню логіку:

| Внутрішній крок системи | Де специфіковано |
| --- | --- |
| Обчислення SHA-256 файлу в браузері | UC-01 крок 1, UC-02 крок 1 |
| Підпис запису ключем закладу | UC-01 крок 5 |
| Пересилання запису первинному вузлу та обробка його недоступності | UC-01 кроки 4–8, AF-01A, AF-01E, EF-01A…EF-01C |
| Фіналізація блоку консенсусом | UC-01 крок 10; алгоритм B ([п. 2.7.7](#277-алгоритм-b--фіналізація-блоку-pbft-із-заміною-primary)) |
| Перевірка Merkle proof у браузері, попередження про недійсний ланцюг | UC-02 кроки 3–4, EF-02A, EF-02B |
| Синхронізація ланцюга з пірами | Алгоритм C ([п. 2.7.8](#278-алгоритм-c--синхронізація-та-розвязання-розгалужень)) |

Вхід (UC-07) показано окремим прецедентом, а не `<<include>>` у видачу й адміністрування: він має самостійний результат для актора (сесію, якою той користується в кількох прецедентах), а для UC-01, UC-08 і UC-09 чинна сесія є передумовою.

Для детальної специфікації обрано UC-01 і UC-02: вони покривають обидва бізнес-сценарії системи ([SRS п. 1.1](srs.md#11-призначення-та-межі-scope)) і містять транзакційні точки (підпис, пересилання, фіналізація, запис на диск), де можлива втрата або дублювання запису.

### 2.6.2 UC-01: Видача документа з фіналізацією в мережі закладів

| Поле | Значення |
| --- | --- |
| ID та назва | UC-01: Видача документа з фіналізацією в мережі закладів |
| Первинний актор | Емітент (працівник закладу B) |
| Вторинні актори | Вузли-валідатори закладів A, C, D (вузол A — первинний у поточному view) |
| Короткий опис | Заклад B реєструє SHA-256 документа так, що запис, підписаний ключем закладу B, фіналізується в однаковому блоці на всіх 4 вузлах і стає доступним для перевірки на будь-якому з них ([SRS-FUN-32…37](srs.md#srs-fun-32)) |
| Режим | PBFT, n = 4, f = 1; вузол закладу B не є первинним (найдовший шлях; первинний вузол — AF-01A) |

**Preconditions (продуктові).**

1. Емітент відкрив сторінку видачі SPA, у списку вузлів обрано вузол власного закладу (node2) ([SRS-FUN-54](srs.md#srs-fun-54)).
2. Емітент увійшов на вузол свого закладу (UC-07): SPA має чинний Bearer-токен АКТИВНОГО облікового запису ролі `issuer` node2 без обов'язкової зміни пароля ([SRS-FUN-73](srs.md#srs-fun-73), [п. 2.4.1](#241-автентифікація-та-керування-ідентичністю)); у демонстрації вузол доступний на `127.0.0.1:8002`.
3. Емітент має файл документа; його хеш ще не зареєстровано в мережі.

**Preconditions (інфраструктурні).**

1. Вузол node2 завершив стартову синхронізацію: `GET /node/info` → `serving = true`, `chain_valid = true`.
2. Ключ `IssuerKeyPair` закладу B завантажено з тому з правами 0600, його відкритий ключ збігається з записом `issuer2` в `IssuerRegistry` (інакше вузол не стартує).
3. Встановлено автентифіковані канали `/ws/blocks` щонайменше з q − 1 = 2 іншими валідаторами; первинний вузол поточного view відомий (`quorum_status ≠ view_change_in_progress`).
4. Mempool первинного вузла має вільне місце в межах квоти відправника; вільне місце на томі достатнє для запису блоку.

**Main Success Scenario (Happy Path).**

| Крок | Дія актора | Реакція та відповідь системи |
| --- | --- | --- |
| 1 | Емітент обирає файл документа | SPA обчислює SHA-256 файлу в браузері (`SubtleCrypto.digest`); файл не надсилається ([SRS-FUN-49](srs.md#srs-fun-49)) |
| 2 | Емітент вводить метадані (назва документа, псевдонімізований ідентифікатор отримувача) і підтверджує видачу | SPA надсилає `POST /documents` на node2 з заголовком `Authorization: Bearer <token>` і тілом `{hash, metadata}` |
| 3 | — | `BodyLimitMiddleware` пропускає тіло ≤ 5120 байт; `require_role(ISSUER)` знаходить сесію в пам'яті, обліковий запис активний, роль `issuer`; строгий парсер JSON і DTO з `extra="forbid"` перевіряють схему й шаблон хеша; `metadata` ≤ 1024 байти канонічно; у журнал аудиту записано `issue_requested` (з `fsync`); `serving` і `chain_valid` істинні |
| 4 | — | Вузол визначає первинний вузол view (node1) і переходить у режим пересилання |
| 5 | — | Під `submission_lock`: пошук хеша в індексі `by_document_hash`, mempool і множині «у дорозі» — збігу немає; формування `DocumentRecord {document_hash, issuer_id = issuer2, issued_at = now, metadata}`; підпис ECDSA P-256 ключем `IssuerKeyPair`; хеш додається до множини «у дорозі»; блокування знімається |
| 6 | — | Вузол надсилає `forward_record` на node1 автентифікованим каналом і чекає відповіді ≤ 2000 мс |
| 7 | — | node1 (`RecordIntake`) перевіряє: `issuer2` є в `IssuerRegistry`, підпис дійсний, хеша немає в ланцюгу й mempool, квота node2 не вичерпана; додає запис у mempool і відповідає `accepted` |
| 8 | — | node2 прибирає хеш із множини «у дорозі», запускає спостереження за фіналізацією й повертає 202 `{status: "accepted", document_hash, issuer_id: "issuer2", issued_at}`; у журнал аудиту записується `issue_result` зі статусом 202 (хто з працівників видав документ, відомо лише вузлу закладу, не ланцюгу) |
| 9 | Емітент бачить статус «Прийнято, очікує фіналізації» | SPA переходить до UC-04: підписка на `/ws/blocks` або опитування `GET /documents/{hash}` ([SRS-FUN-50](srs.md#srs-fun-50)) |
| 10 | — | node1 бере з mempool пакет до 500 записів, формує блок і розсилає `PrePrepare`; вузли обмінюються `Prepare` і `Commit`; після кворуму 3 з 4 кожен вузол перевіряє блок у `ValidationGateway` і записує його через `ChainState` (тимчасовий файл, `fsync`, `os.replace`); індекс `by_document_hash` оновлюється |
| 11 | Емітент бачить статус «Зареєстровано, блок № N» | `GET /documents/{hash}` на node2 повертає 200 з `block_index`, `merkle_proof`, `issuer_name = "Institution B"` |

**Postconditions.**

1. На кожному з 4 вузлів у ланцюгу є блок N з однаковим `block_hash`; він містить запис із `issuer_id = issuer2`, а `commit_signatures` містить ≥ 3 підписи різних валідаторів.
2. Файл ланцюга кожного вузла замінено атомарно; індекс `by_document_hash` містить хеш → (N, позиція листка).
3. Хеш відсутній у mempool і множині «у дорозі»; повторна видача того самого хеша на будь-якому вузлі дає 409.
4. `ValidityCache` вузлів оновлено: `tip_index = N`, `chain_valid = true`; лічильники метрик консенсусу збільшено.
5. Зміна незворотна: блок не можна змінити чи видалити без порушення валідації ланцюга.

**Alternative Flows.**

| ID | Тип | Старт із кроку | Умова-тригер | Повернення на крок |
| --- | --- | --- | --- | --- |
| AF-01A | 1 (вибір) | 4 | Вузол закладу є первинним у поточному view | 9 |
| AF-01B | 1 (вибір) | 1 | Емітент вставляє готовий хеш замість вибору файлу | 2 |
| AF-01C | 2 (бізнес-валідація) | 5 | Хеш уже є в ланцюгу, mempool або «у дорозі» | Кінець або 1 |
| AF-01D | 2 (бізнес-валідація) | 3 | Канонічне кодування `metadata` перевищує 1024 байти | 2 |
| AF-01E | 2 (бізнес-валідація) | 7 | Первинний вузол відхилив запис через вичерпану квоту відправника | 2 (після `Retry-After`) |
| AF-01F | 2 (бізнес-валідація) | 3 | Сесія відсутня, прострочена чи відкликана (401) або сесія не має права видачі (403) | UC-07, потім 2 |

AF-01A — вузол закладу є первинним:

| Крок | Дія актора | Реакція та відповідь системи |
| --- | --- | --- |
| 1 | — | Під тим самим `submission_lock` вузол повторно перевіряє, що він досі первинний, і додає підписаний запис у власний mempool; пересилання немає |
| 2 | — | Рушій PBFT отримує сигнал про новий запис; процес повертається на крок 9 |

AF-01B — емітент має готовий хеш:

| Крок | Дія актора | Реакція та відповідь системи |
| --- | --- | --- |
| 1 | Емітент вставляє рядок хеша | SPA обрізає пробіли, переводить у нижній регістр і перевіряє шаблон `^[0-9a-f]{64}$`; процес повертається на крок 2 |

AF-01C — дублікат хеша:

| Крок | Дія актора | Реакція та відповідь системи |
| --- | --- | --- |
| 1 | — | Вузол відповідає 409 `duplicate_hash` до формування й підпису запису; mempool і ланцюг не змінюються |
| 2 | Емітент бачить «Документ уже зареєстровано» | SPA виконує `GET /documents/{hash}` і показує `issuer_name` закладу, що зареєстрував хеш. Якщо це інший заклад — показується попередження про можливе захоплення хеша ([SRS п. 6.2](srs.md#62-припущення-та-рішення-щодо-обсягу)) |
| 3 | Емітент обирає інший файл або завершує роботу | Процес повертається на крок 1 або завершується |

AF-01D — завеликі метадані:

| Крок | Дія актора | Реакція та відповідь системи |
| --- | --- | --- |
| 1 | — | Вузол відповідає 422 `metadata_too_large` з фактичним і граничним розміром у `details`; запис не формується |
| 2 | Емітент скорочує метадані | Процес повертається на крок 2 |

AF-01E — квота первинного вузла вичерпана:

| Крок | Дія актора | Реакція та відповідь системи |
| --- | --- | --- |
| 1 | — | node1 відповідає на `forward_record` повторюваним кодом `not_primary` (переповнення mempool або квоти відправника); node2 прибирає хеш із множини «у дорозі» й повертає 503 `not_primary` із `Retry-After`; підписаний запис не зберігається. Код не розрізняє переповнення і зміну ролі первинного вузла, але обидва випадки клієнт обробляє однаково — повтором |
| 2 | Емітент бачить «Мережа перевантажена, повтор через N с» | SPA чекає `Retry-After` і повторює запит ([SRS-FUN-55](srs.md#srs-fun-55)); процес повертається на крок 2 |

AF-01F — немає чинної сесії емітента:

| Крок | Дія актора | Реакція та відповідь системи |
| --- | --- | --- |
| 1 | — | Вузол відповідає до читання тіла: 401 `unauthenticated` (немає, прострочений або відкликаний токен), 403 `forbidden` (сесія оператора) або 403 `password_change_required`; запис не формується і не підписується; подія `authz_denied` для 403 |
| 2 | Емітент бачить «Сесія завершилася, увійдіть знову» або повідомлення про роль | SPA очищає токен і переходить до входу (UC-07) або до зміни пароля; видача не повторюється автоматично ([PRD Епік 4 FR-8](PRD.md)) |
| 3 | Емітент входить і повторно підтверджує видачу | Процес повертається на крок 2 |

**Exception Flows.**

| ID | Назва збою | Старт із кроку | Умова тригеру | Завершення |
| --- | --- | --- | --- | --- |
| EF-01A | Первинний вузол не відповів на `forward_record` | 6 | Немає відповіді за 2000 мс або канал до node1 розірвано | Кінець із помилкою 503 `forward_timeout` / `forward_unavailable`; SPA повторює з кроку 2 після `Retry-After` |
| EF-01B | Втрата відповіді після прийняття запису | 7 | node1 прийняв запис, але відповідь не дійшла до node2 (тайм-аут), а SPA повторює подання | Успішне завершення: повернення на крок 9 без дубліката запису |
| EF-01C | Відмова первинного вузла після прийняття запису | 10 | node1 прийняв запис у mempool і зупинився до пропозиції блоку | Повернення на крок 2: повторне подання через новий первинний вузол |
| EF-01D | Збій запису блоку на диск на одному з вузлів | 10 | `store.save` завершився помилкою вводу-виводу (диск заповнений) | Успішне для емітента (продовження з кроку 11); вузол зі збоєм відновлюється синхронізацією з пірами |
| EF-01E | Локальний ланцюг вузла закладу недійсний | 3 | `ValidityCache.chain_valid = false` | Кінець із помилкою 503 `chain_invalid`; після відновлення ланцюга — повтор з кроку 2 |
| EF-01F | Журнал аудиту недоступний | 3 | Запис `issue_requested` неможливий (диск, права, пошкоджений хвіст або регресія номера голови журналу) | Кінець із помилкою 503 `audit_unavailable` до підписання запису; після усунення причини — повтор з кроку 2 |

EF-01A — первинний вузол не відповів:

| Крок | Дії для UI / Користувача | Технічні дії сервера та БД |
| --- | --- | --- |
| 1 | — | node2 перериває очікування через 2000 мс, прибирає хеш із множини «у дорозі»; підписаний запис існував лише в пам'яті запиту й не зберігається ніде на node2 (відкат без залишку) |
| 2 | Емітент бачить «Первинний вузол недоступний, повтор через N с» | Відповідь 503 `forward_timeout` або `forward_unavailable` із `Retry-After`; у журнал пишеться тип помилки без вмісту запису |
| 3 | SPA автоматично повторює подання після `Retry-After` | Якщо первинний вузол недоступний і далі, валідатори через `PBFT_ROUND_TIMEOUT_S` = 5 с голосують за view-change; після встановлення нового view повторне подання проходить Happy Path із кроку 2 |
| 4 | — | **Повернення:** на крок 2 Happy Path (повторне подання тим самим SPA) |

EF-01B — втрачена відповідь (ідемпотентність повтору):

| Крок | Дії для UI / Користувача | Технічні дії сервера та БД |
| --- | --- | --- |
| 1 | Емітент бачив 503 і SPA повторює подання | node2 формує новий підписаний запис і пересилає його; node1 знаходить хеш у mempool і відповідає кодом дубліката; node2 повертає 409 `duplicate_hash` |
| 2 | SPA не показує помилку одразу, а перевіряє, чий це запис | SPA виконує `GET /documents/{hash}`: 200 з `issuer_id = issuer2` означає, що попередня спроба успішна; 404 означає, що запис ще в mempool, і SPA переходить до відстеження фіналізації (UC-04) |
| 3 | Емітент бачить «Прийнято, очікує фіналізації» | Подвійного запису немає: хеш унікальний у ланцюгу й mempool, а другий підпис ніде не зберігся |
| 4 | — | **Повернення:** на крок 9 Happy Path; далі кроки 10–11 без змін |

EF-01C — відмова первинного вузла після прийняття запису:

| Крок | Дії для UI / Користувача | Технічні дії сервера та БД |
| --- | --- | --- |
| 1 | Емітент бачить «Очікує фіналізації» довше звичайного | node2 спостерігає за пересланим записом; якщо його не фіналізовано за три таймаути раунду (15 с), node2 голосує за view-change; mempool колишнього первинного вузла зберігався лише в пам'яті й втрачено |
| 2 | SPA після 30 с без фіналізації показує «Запис не підтверджено мережею, подати повторно?» | SPA виконує `GET /documents/{hash}` → 404; хеш відсутній у ланцюгу, mempool і множині «у дорозі» нового первинного вузла |
| 3 | Емітент підтверджує повторне подання | Повторне подання проходить Happy Path із кроку 2 з новим первинним вузлом. Обмеження: автоматичне повторне пересилання з mempool колишнього первинного вузла не реалізоване |
| 4 | — | **Повернення:** на крок 2 Happy Path з новим первинним вузлом |

EF-01D — збій запису блоку на диск:

| Крок | Дії для UI / Користувача | Технічні дії сервера та БД |
| --- | --- | --- |
| 1 | Для емітента нічого не змінюється: інші вузли фіналізують блок | На вузлі зі збоєм `store.save` завершується помилкою; стан `ChainState` у пам'яті не підміняється (точка фіксації — успішний запис), тимчасовий файл видаляється, попередній файл ланцюга лишається цілим |
| 2 | Оператор бачить помилку в журналі вузла й відставання `tip_index` у `GET /node/info` | Вузол відстає від мережі на один або кілька блоків, але не має неузгодженого стану |
| 3 | Оператор звільняє місце на томі | Фонова синхронізація з пірами ([п. 2.7.8](#278-алгоритм-c--синхронізація-та-розвязання-розгалужень)) завантажує відсутні блоки, перевіряє їх і записує; вузол наздоганяє мережу |
| 4 | — | **Повернення:** для емітента UC-01 продовжується з кроку 11 Happy Path (блок фіналізовано на інших вузлах); вузол зі збоєм повертається до роботи після синхронізації з пірами |

EF-01E — недійсний локальний ланцюг:

| Крок | Дії для UI / Користувача | Технічні дії сервера та БД |
| --- | --- | --- |
| 1 | Емітент бачить «Вузол закладу недоступний для видачі» | Вузол відповідає 503 `chain_invalid` із `Retry-After` до формування запису: розширити недійсний ланцюг неможливо, тому запис, прийнятий у такому стані, ніколи не потрапив би в блок |
| 2 | Оператор бачить `chain_valid = false` і `first_invalid_index` у `GET /node/info` | Синхронізація з пірами замінює пошкоджений суфікс валідним ланцюгом; після цього `chain_valid = true` і видача відновлюється з кроку 2 |
| 3 | — | **Повернення:** на крок 2 Happy Path після відновлення ланцюга; до того UC-01 завершується з помилкою |

EF-01F — журнал аудиту недоступний (fail-closed):

| Крок | Дії для UI / Користувача | Технічні дії сервера та БД |
| --- | --- | --- |
| 1 | Емітент бачить «Видача тимчасово недоступна, повтор через N с» | Вузол відповідає 503 `audit_unavailable` із `Retry-After: 5` ДО підписання: видача без запису аудиту неможлива, тому mempool і ланцюг не змінюються; верифікація, синхронізація й консенсус працюють далі |
| 2 | Оператор бачить ERROR у журналі вузла з підказкою | `python -m node.accounts audit-verify` вказує на пошкоджений рядок; незавершений хвіст відрізає `audit-repair`; регресія номера голови знімається лише перезапуском вузла |
| 3 | Емітент повторює подання | Після усунення причини вузол знову перевіряє журнал на наступному запиті (без перезапуску) |
| 4 | — | **Повернення:** на крок 2 Happy Path після усунення причини; до того UC-01 завершується з помилкою |

### 2.6.3 UC-02: Перевірка автентичності документа

| Поле | Значення |
| --- | --- |
| ID та назва | UC-02: Перевірка автентичності документа за файлом |
| Первинний актор | Відвідувач SPA у ролі верифікатора (будь-яка особа без облікового запису; Емітент — через узагальнення) |
| Вторинні актори | — (вузол, до якого звертається SPA, є частиною системи) |
| Короткий опис | Будь-яка особа без облікового запису й без довіри до конкретного вузла встановлює, що документ зареєстровано певним закладом у фіналізованому блоці ([SRS-FUN-38](srs.md#srs-fun-38), [SRS-FUN-51](srs.md#srs-fun-51), [SRS-FUN-52](srs.md#srs-fun-52)) |

**Preconditions (продуктові).**

1. Відвідувач відкрив сторінку перевірки SPA й має файл документа (або його хеш).
2. У списку SPA обрано вузол для запиту; облікового запису не потрібно.

**Preconditions (інфраструктурні).**

1. Обраний вузол обслуговує запити (`serving = true`); маршрут `GET /documents/{hash}` не потребує консенсусу й доступний навіть без кворуму.
2. Індекс `by_document_hash` вузла побудовано під час завантаження ланцюга й він відповідає поточному tip.

**Main Success Scenario (Happy Path).**

| Крок | Дія актора | Реакція та відповідь системи |
| --- | --- | --- |
| 1 | Відвідувач обирає файл документа | SPA обчислює SHA-256 у браузері; файл не надсилається |
| 2 | Відвідувач запускає перевірку | SPA надсилає `GET /documents/{hash}` на обраний вузол |
| 3 | — | Вузол перевіряє шаблон хеша, знаходить (`block_index`, позицію листка) в індексі за O(1), будує `merkle_proof` (≤ 9 кроків) і повертає 200 з `record`, `merkle_root`, `issuer_name`, `chain_valid = true` |
| 4 | — | SPA обчислює листок `H(0x00 ‖ Canon(record))`, проходить кроки доказу й порівнює корінь із `merkle_root`; перевіряє, що `record.document_hash` дорівнює обчисленому на кроці 1 |
| 5 | Відвідувач бачить «Документ справжній»: заклад, дата видачі, номер блоку | SPA показує `issuer_name`, `issued_at`, `block_index`; запит не змінює стан жодного вузла |

**Postconditions.** Стан системи не змінюється (операція лише читає). Відвідувач отримує результат, що спирається на перевірку Merkle proof у браузері, а не лише на відповідь вузла.

**Alternative Flows.**

| ID | Тип | Старт із кроку | Умова-тригер | Повернення на крок |
| --- | --- | --- | --- | --- |
| AF-02A | 1 (вибір) | 1 | Відвідувач вставляє хеш замість файлу | 2 |
| AF-02B | 2 (бізнес-валідація) | 3 | Хеша немає у фіналізованих блоках (404) | Кінець |
| AF-02C | 1 (вибір) | 5 | Відвідувач хоче перехресно перевірити результат на іншому вузлі | 2 |

AF-02A — вставлений хеш:

| Крок | Дія актора | Реакція та відповідь системи |
| --- | --- | --- |
| 1 | Відвідувач вставляє хеш | SPA нормалізує й перевіряє шаблон; процес повертається на крок 2. Перевірка на кроці 4 щодо збігу з файлом не виконується, про що SPA повідомляє |

AF-02B — документ не знайдено:

| Крок | Дія актора | Реакція та відповідь системи |
| --- | --- | --- |
| 1 | — | Вузол відповідає 404 `not_found` |
| 2 | Відвідувач бачить «Документ не зареєстровано або ще не фіналізовано» | SPA не розрізняє «підробка» і «очікує фіналізації»: 404 повертається і для хеша в mempool, тому SPA радить повторити перевірку пізніше |

AF-02C — перехресна перевірка:

| Крок | Дія актора | Реакція та відповідь системи |
| --- | --- | --- |
| 1 | Відвідувач обирає інший вузол у списку | SPA повторює крок 2 для нового вузла й порівнює `merkle_root` і `block_index` двох відповідей; розбіжність показується як попередження |

**Exception Flows.**

| ID | Назва збою | Старт із кроку | Умова тригеру | Завершення |
| --- | --- | --- | --- | --- |
| EF-02A | Ланцюг обраного вузла недійсний | 3 | Відповідь 200 з `chain_valid = false` | Повернення на крок 2 з іншим вузлом |
| EF-02B | Доказ не сходиться | 4 | Корінь, обчислений у браузері, не дорівнює `merkle_root` або хеш у `record` не збігається з файлом | Кінець із помилкою «Документ не підтверджено»; за бажанням — повторна перевірка з кроку 2 на іншому вузлі |
| EF-02C | Вузол недоступний | 2 | Мережева помилка, 429 або 503 | Повторення кроку 2 після `Retry-After` або з іншим вузлом; якщо недоступні всі вузли — кінець із помилкою |

EF-02A — недійсний ланцюг вузла:

| Крок | Дії для UI / Користувача | Технічні дії сервера та БД |
| --- | --- | --- |
| 1 | Відвідувач бачить «Ланцюг цього вузла недійсний, результату не можна довіряти» | Вузол повертає знайдений запис разом із `chain_valid = false` (вердикт `ValidityCache`); SPA не показує результат «справжній» навіть за правильного доказу |
| 2 | Відвідувач обирає інший вузол | **Повернення:** на крок 2 Happy Path з новим вузлом |

EF-02B — доказ не сходиться:

| Крок | Дії для UI / Користувача | Технічні дії сервера та БД |
| --- | --- | --- |
| 1 | Відвідувач бачить «Документ не підтверджено: відповідь вузла неузгоджена» | SPA відкидає відповідь; результат не кешується; рекомендовано перевірку на іншому вузлі (AF-02C) |
| 2 | — | **Повернення:** UC-02 завершується з результатом «не підтверджено»; якщо відвідувач обирає інший вузол — на крок 2 Happy Path |

EF-02C — вузол недоступний:

| Крок | Дії для UI / Користувача | Технічні дії сервера та БД |
| --- | --- | --- |
| 1 | Відвідувач бачить «Вузол недоступний, повтор через N с» | Для 429 і 503 SPA чекає `Retry-After` і повторює запит ([SRS-FUN-55](srs.md#srs-fun-55)); для мережевої помилки пропонує інший вузол зі списку |
| 2 | — | **Повернення:** на крок 2 Happy Path (той самий вузол після `Retry-After` або інший вузол); якщо недоступні всі вузли — UC-02 завершується з помилкою |

## 2.7 Проєктування моделей даних і логіки критичних вузлів

Шар збереження даних системи побудовано навколо append-only реєстру блоків, який кожен вузол веде самостійно (приватний том, [SRS-NFR-INF-03](srs.md#srs-nfr-inf-03)). Зовнішня СУБД не застосовується: контракт `ChainStore` має два взаємозамінні бекенди (JSON-файл і SQLite) з однаковим канонічним кодуванням блоку ([SRS-FUN-19](srs.md#srs-fun-19), [SRS п. 6.1](srs.md#61-обмеження-проєктування)). Тому модель даних подано на двох рівнях: **фізичному** (що записано у файл — п. 2.7.1) та **логічному** (сутності, ключі й зв'язки, на які спираються валідація, API та алгоритми — п. 2.7.2). Логічна модель є реляційним поданням тих самих даних і використовується для аналізу цілісності (3NF) та узгодження з [контрактом API](#25-специфікація-міжсервісних-контрактів-api-та-топологія-маршрутів).

Для моделювання логіки критичних вузлів (пп. 2.7.6–2.7.8) обрано три алгоритми, у яких зосереджена координаційна та обчислювальна складність вузла: **A** — валідація й додавання блоку (єдина точка запису в ланцюг для розсилки й консенсусу), **B** — фіналізація блоку за PBFT із заміною primary (view-change), **C** — синхронізація й розв'язання розгалужень. Схеми побудовано за ДСТУ: термінатор — «стадіон», процес — прямокутник, рішення — ромб, ввід/вивід — паралелограм.

**Правила запису.** Присвоєння — лише `:=`; знак `=` — лише оператор порівняння в умовах; умови поєднуються `AND`, `OR`, `NOT`; елементи масивів — `Block[i]`, `Records[k]`, `C[i]`; `|X|` — потужність колекції; `⌊x⌋` — ціла частина; `Int(H)` — ціле значення хеша. Параметри з конфігурації вузла позначено ідентифікаторами SRS (`MAX_FUTURE_SKEW_MS`, `MAX_PAGE_SIZE`, `PBFT_ROUND_TIMEOUT_S`, `STARTUP_SYNC_TIMEOUT_S`).

### 2.7.1 Фізична модель збереження

<a id="diagram-data-physical"></a>

```mermaid
classDiagram
    direction LR
    class ChainFile {
        <<JSON-документ>>
        +string format = "blockchain_core.chain"
        +int version = 2
        +BlockDoc[] blocks
    }
    class SqliteMeta {
        <<таблиця SQLite>>
        +TEXT key PK
        +TEXT value NOT NULL
    }
    class SqliteBlocks {
        <<таблиця SQLite>>
        +INTEGER position PK
        +BLOB data NOT NULL
    }
    class BlockDoc {
        <<канонічний JSON>>
        +int index
        +int timestamp
        +string previous_hash
        +string merkle_root
        +string proposer_id
        +string algorithm
        +object sealed_consensus
        +DocumentRecordDoc[] document_records
        +string block_hash
        +string proposer_signature
        +CommitSignatureDoc[] commit_signatures
    }
    class DocumentRecordDoc {
        <<вкладений об'єкт>>
        +string document_hash
        +string issuer_id
        +int issued_at
        +object metadata
        +string ipfs_cid
        +string signature
    }
    class CommitSignatureDoc {
        <<вкладений об'єкт>>
        +string node_id
        +string signature
    }
    ChainFile *-- "1..*" BlockDoc : blocks
    SqliteBlocks ..> BlockDoc : data містить один блок
    SqliteMeta ..> ChainFile : format і version
    BlockDoc *-- "0..*" DocumentRecordDoc : вкладення
    BlockDoc *-- "0..*" CommitSignatureDoc : вкладення
```

Рішення щодо стратегії **вкладення (Embedding)** та **посилань (Referencing)**:

- Записи документів і голоси `commit` **вкладено** в документ блоку, а не винесено в окремі колекції. Обґрунтування: цілісність записів гарантує `merkle_root` блоку, а голоси перевіряються разом із блоком (`validate_chain`); читання блоку виконується однією операцією, без об'єднань (JOIN). Розмір документа обмежено зверху: до `MAX_BLOCK_RECORDS` = 500 записів у блоці ([SRS-FUN-14](srs.md#srs-fun-14), [SRS-FUN-36](srs.md#srs-fun-36)), `metadata` ≤ `METADATA_MAX_BYTES` (за замовчуванням 1024 байти канонічного кодування, [SRS-NFR-SEC-04](srs.md#srs-nfr-sec-04)), `commit_signatures` ≤ `len(members)`.
- Зв'язок між блоками виконано **посиланням** — через `previous_hash`. Посилання на ключі (`issuer_id`, `proposer_id`, `node_id`) вказують на статичні реєстри, що завантажуються з конфігурації; вбудовувати ключі в блок не можна, оскільки ключ підлягає ротації та відкликанню ([SRS-FUN-10](srs.md#srs-fun-10)).
- Усі числові значення — цілі (JSON не допускає `float`; завантаження сховища відхиляє дробові числа, дублікати ключів і надмірну вкладеність). Мітки часу — Unix epoch у мілісекундах.
- **Сховище облікових записів (Епік 3b)** — окремий від ланцюга каталог `ACCOUNTS_DIR` (за замовчуванням `<каталог CHAIN_PATH>/accounts` на тому ж томі вузла): `accounts.json` (`{"format_version": 1, "accounts": [...]}`), `sessions.json` (`{"format_version": 1, "sessions": [...]}`) — обидва в канонічному компактному JSON (`blockchain_core.canonicalize`) з `\n`, записуються атомарно (тимчасовий файл, `fsync`, `os.replace`) під `auth.lock`; `audit.log` — JSON Lines з хеш-ланцюжком, лише дописування з `fsync`; `auth.lock` (міжпроцесне блокування вузла й CLI) і `node.lock` (один вузол на каталог). Дані облікових записів не входять у блоки, знімки й відповіді публічних маршрутів; формат ланцюга (версія 2) не змінено.
- Допоміжні файли поруч зі сховищем: `<path>.lock` (блокування single-writer), `<path>.pbft-state.json` (підписані голоси, блокування, відкритий голос view-change та номер view PBFT; реалізовано в Slice 18), PEM-файли ключів `IssuerKeyPair` і `NodeKeyPair` (права 0600) та каталог знімків ([SRS-FUN-60](srs.md#srs-fun-60)).

### 2.7.2 Логічна модель (ERD)

<a id="diagram-data-erd"></a>

```mermaid
erDiagram
    BLOCK {
        bigint index PK "позиція в ланцюгу; genesis = 0"
        bigint timestamp "epoch ms; не спадає (SRS-FUN-17)"
        char64 previous_hash FK "block_hash попереднього блоку; genesis: 64 нулі"
        char64 merkle_root "корінь дерева Меркла (RFC 6962)"
        string proposer_id FK "NULL лише для genesis"
        enum algorithm "genesis, pow, pbft"
        json sealed_consensus "pow: nonce, difficulty; pbft: view_number"
        char64 block_hash UK "SHA-256 канонічного preimage"
        hex proposer_signature "NULL лише для genesis"
    }
    DOCUMENT_RECORD {
        char64 document_hash PK "унікальний у всьому ланцюгу"
        bigint block_index FK "блок, що містить запис"
        int leaf_position "порядок листка в дереві Меркла"
        string issuer_id FK "емітент, що підписав запис"
        bigint issued_at "epoch ms"
        json metadata "канонічно не більше METADATA_MAX_BYTES"
        string ipfs_cid "NULL; необов'язкове поле"
        hex signature "ECDSA, нижній регістр hex"
    }
    COMMIT_SIGNATURE {
        bigint block_index PK, FK "лише блоки pbft"
        string node_id PK, FK "один голос на валідатора"
        hex signature "над commit_payload(block_hash)"
    }
    ISSUER_KEY {
        string issuer_id PK "IssuerRegistry"
        pem public_key PK "ротація: кілька ключів на identity"
        string name "відображуване ім'я; за замовчуванням issuer_id"
        bigint retired_at "NULL для чинного ключа"
    }
    VALIDATOR_KEY {
        string node_id PK "ValidatorSet"
        pem public_key PK "ротація: кілька ключів на identity"
        bigint retired_at "NULL для чинного ключа"
    }
    PEER_INFO {
        string node_id PK "реєстр вузлів для розсилки"
        string host
        int port
        pem public_key "NodeKeyPair піра"
        bigint last_seen "epoch ms"
    }

    STAFF_ACCOUNT {
        uuid account_id PK "accounts.json; лише на вузлі свого закладу"
        string username UK "3-64 символи, нижній регістр"
        enum role "issuer, operator"
        string password_hash "Argon2id; ніколи не повертається API"
        enum status "active, disabled"
        bool must_change_password
        bigint sessions_valid_after "epoch ms; відкликає старші сесії"
        string created_by "account_id оператора або cli"
        bigint created_at
        bigint updated_at
    }
    SESSION {
        uuid session_id PK "sessions.json"
        char64 token_hash UK "SHA-256 токена; сам токен не зберігається"
        uuid account_id FK
        bigint created_at
        bigint expires_at "created_at + SESSION_TTL_S"
    }
    AUDIT_ENTRY {
        bigint seq PK "audit.log; з 1, без пропусків"
        enum event "13 типів подій"
        uuid account_id FK "діючий обліковий запис; NULL для CLI"
        uuid target_account_id FK "цільовий обліковий запис"
        char64 document_hash "для issue_requested і issue_result"
        string source_ip "транспортна IP; NULL для CLI"
        char64 prev_hash "entry_hash попереднього запису"
        char64 entry_hash UK "SHA-256 канонічного запису"
    }

    STAFF_ACCOUNT ||--o{ SESSION : "до MAX_SESSIONS_PER_ACCOUNT"
    STAFF_ACCOUNT |o--o{ AUDIT_ENTRY : "діє або є ціллю"
    AUDIT_ENTRY |o--o| AUDIT_ENTRY : "prev_hash посилається на entry_hash"
    BLOCK |o--o| BLOCK : "previous_hash посилається на block_hash"
    BLOCK ||--o{ DOCUMENT_RECORD : "листки Merkle; не менше 1, крім genesis"
    BLOCK ||--o{ COMMIT_SIGNATURE : "кворум PBFT"
    ISSUER_KEY ||--o{ DOCUMENT_RECORD : "підписує"
    VALIDATOR_KEY |o--o{ BLOCK : "пропонує"
    VALIDATOR_KEY ||--o{ COMMIT_SIGNATURE : "голосує"
```

Сутності `STAFF_ACCOUNT`, `SESSION` і `AUDIT_ENTRY` (Епік 3b) свідомо не пов'язані з ланцюгом: `AUDIT_ENTRY.document_hash` — лише значення, а не зовнішній ключ на `DOCUMENT_RECORD`, бо ідентифікатор працівника не повинен потрапляти в ланцюг, а журнал може містити й відхилені спроби видачі. Сутність `PEER_INFO` свідомо не має зв'язків: реєстр піров слугує лише для розсилки й структурно відокремлений від `ValidatorSet`, щоб зростання кількості піров не змінювало `n`, `f` і кворум ([SRS-FUN-26](srs.md#srs-fun-26)). Реєстри `ISSUER_KEY` і `VALIDATOR_KEY` статичні, завантажуються з конфігурації під час старту й не змінюються під час роботи вузла. Посилання `DOCUMENT_RECORD.issuer_id` і `BLOCK.proposer_id` розв'язуються за часом: ключ обирається за `retired_at` відносно `block.timestamp` (time-aware resolver), тому зовнішнього ключа в класичному розумінні не існує — перевірку виконує `ChainValidator`, а не СУБД.

**Нормалізація (3NF).** Атрибути кожної сутності залежать лише від її ключа: `block_hash` і `merkle_root` — похідні від полів блоку та записів, але зберігаються як атрибути свідомо (це криптографічні зобов'язання, перерахунок яких є метою валідації, а не оптимізацією); `issuer_name` не дублюється в записах і підставляється з `ISSUER_KEY.name` під час відповіді API; поле `name` не підписується й не входить до перевірки підпису ([SRS-FUN-70](srs.md#srs-fun-70)). Аномалій оновлення та видалення немає за побудовою: реєстр append-only, операцій зміни й видалення в інтерфейсі `ChainStore` не передбачено ([SRS-FUN-19](srs.md#srs-fun-19)).

### 2.7.3 Специфікація сутностей

**BLOCK** — блок ланцюга (документ у `ChainFile.blocks[]` або рядок `SqliteBlocks`).

| Поле | Тип (JSON / логічний) | Обмеження | Опис |
| --- | --- | --- | --- |
| `index` | int / bigint | PK; дорівнює позиції в ланцюгу; genesis = 0 | Порядковий номер блоку; у валідації порівнюється з позицією |
| `timestamp` | int / bigint | ≥ `timestamp` попереднього блоку ([SRS-FUN-17](srs.md#srs-fun-17)); для нового блоку ≤ `now` + `MAX_FUTURE_SKEW_MS` ([SRS-FUN-65](srs.md#srs-fun-65)) | Unix epoch, мс; цілий тип, оскільки `float` заборонено форматом сховища |
| `previous_hash` | string / char(64) | `^[0-9a-f]{64}$`; дорівнює `block_hash` попереднього блоку; для genesis — 64 нулі | Зв'язок ланцюга (hash-linking) |
| `merkle_root` | string / char(64) | `^[0-9a-f]{64}$`; для genesis — SHA-256 порожнього рядка | Корінь дерева Меркла над `document_records` |
| `proposer_id` | string / varchar(64) \| null | `node_id` з `ValidatorSet`; `null` лише для genesis | Ідентичність пропозера; входить у хеш |
| `algorithm` | string / enum | `genesis` \| `pow` \| `pbft`; у ланцюзі лише один режим | Алгоритм консенсусу; блок чужого режиму відхиляється ([SRS-FUN-29](srs.md#srs-fun-29)) |
| `sealed_consensus` | object / json | `pow`: `{nonce, difficulty}`, `difficulty` ∈ [1, 256] і дорівнює `expected_difficulty`; `pbft`: `{view_number}`; genesis: `{}` | Параметри консенсусу, що входять у хеш |
| `document_records` | array | 1…500 елементів (`MAX_BLOCK_RECORDS`; genesis — 0); не входить у хеш, цілісність — через `merkle_root` | Вкладені записи документів |
| `block_hash` | string / char(64) | `^[0-9a-f]{64}$`; UK; дорівнює SHA-256 канонічного preimage | Ідентифікатор блоку |
| `proposer_signature` | string / hex \| null | ECDSA P-256 за `NodeKeyPair` над preimage; low-S; нижній регістр | Підпис пропозера; `null` лише для genesis |
| `commit_signatures` | array | PBFT: ≥ `quorum` = ⌊(n + f)/2⌋ + 1 різних членів, довжина ≤ `len(members)`; PoW: порожній | Голоси `commit` над `commit_payload(block_hash)` |

**DOCUMENT_RECORD** — підписаний запис документа (елемент `block.document_records[]`).

| Поле | Тип | Обмеження | Опис |
| --- | --- | --- | --- |
| `document_hash` | string / char(64) | PK; `^[0-9a-f]{64}$`; унікальний у блоці (ядро) і в усьому ланцюгу та mempool (вузол, [SRS-FUN-33](srs.md#srs-fun-33)) | SHA-256 вмісту документа, обчислений у браузері |
| `block_index` | int / bigint | FK → `BLOCK.index`; логічне поле (у JSON визначається вкладенням) | Блок, що містить запис |
| `leaf_position` | int | 0 ≤ значення < `len(document_records)`; логічне поле (визначається позицією в масиві) | Позиція листка; використовується для Merkle proof |
| `issuer_id` | string / varchar(64) | Присутній в `IssuerRegistry`; інакше запис відхиляється (403) | Заклад-емітент |
| `issued_at` | int / bigint | epoch мс; задає вузол під час підписання | Час видачі; визначає чинний ключ емітента |
| `metadata` | object / json | Канонічне кодування ≤ `METADATA_MAX_BYTES` (1024); без `float` | Мінімальні метадані документа |
| `ipfs_cid` | string \| null | Необов'язкове; за базовим обсягом `null` | Посилання на файл у IPFS (опційне розширення) |
| `signature` | string / hex | ECDSA P-256 за `IssuerKeyPair` над `unsigned_dict`; low-S; нижній регістр hex | Підпис запису, виконаний вузлом закладу |

**COMMIT_SIGNATURE** — голос `commit` (лише блоки `pbft`).

| Поле | Тип | Обмеження | Опис |
| --- | --- | --- | --- |
| `block_index` | int | PK, FK → `BLOCK.index`; логічне поле | Блок, за який голосують |
| `node_id` | string | PK, FK → `ValidatorSet`; не більше одного голосу від члена | Валідатор |
| `signature` | string / hex | Над `{domain: "blockchain_core/pbft-commit/v1", block_hash}`, не над голим preimage | Голос `commit` |

**ISSUER_KEY / VALIDATOR_KEY** — записи `IssuerRegistry` і `ValidatorSet` (файли JSON конфігурації, [SRS-FUN-10](srs.md#srs-fun-10)).

| Поле | Тип | Обмеження | Опис |
| --- | --- | --- | --- |
| `issuer_id` / `node_id` | string | PK (разом із `public_key`); непорожній | Ідентичність |
| `public_key` | string / PEM | Допустимий тип і розмір ключа | Відкритий ключ; для однієї ідентичності допускається кілька записів (ротація) |
| `retired_at` | int \| null | Не більше одного запису без `retired_at` на ідентичність | Момент виведення ключа з обігу; старі блоки перевіряються історичним ключем |
| `name` (лише `ISSUER_KEY`) | string | За замовчуванням = `issuer_id`; не підписується | Відображуване ім'я закладу (`issuer_name` у API) |

**PEER_INFO** — запис реєстру піров (у пам'яті процесу, не персистентний).

| Поле | Тип | Обмеження | Опис |
| --- | --- | --- | --- |
| `node_id` | string | PK; `^[A-Za-z0-9._-]{1,64}$` | Ідентичність піра; повторна реєстрація з іншим ключем — 409 |
| `host` | string | `^[A-Za-z0-9.-]{1,253}$` | Адреса піра |
| `port` | int | 1…65535 | Порт |
| `public_key` | string / PEM | ≤ 2048 символів; допустимий тип ключа | Ключ `NodeKeyPair` піра |
| `last_seen` | int \| null | epoch мс | Остання активність |

**STAFF_ACCOUNT / SESSION / AUDIT_ENTRY** — облікові записи персоналу, сесії та журнал аудиту (Епік 3b; файли каталогу `ACCOUNTS_DIR`, [SRS-FUN-71…78](srs.md#srs-fun-71)).

| Поле | Тип | Обмеження | Опис |
| --- | --- | --- | --- |
| `account_id` | string / UUID4 | PK; канонічний нижній регістр | Ідентифікатор облікового запису |
| `username` | string | `^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$`, перевірка до переведення в нижній регістр; унікальне | Ім'я для входу |
| `role` | string / enum | `issuer` \| `operator`; HTTP створює лише `issuer` | Роль |
| `password_hash` | string | Argon2id (t = 3, m = 64 МіБ, p = 4); застарілі параметри ≤ 4× поточних допускаються й перераховуються після входу | Хеш пароля; ніколи не залишає вузол |
| `status`, `must_change_password` | enum, bool | `active` \| `disabled`; `true` після створення через HTTP і скидання пароля | Стан облікового запису |
| `sessions_valid_after` | int | epoch мс; `now + 1` під час зміни чи скидання пароля та вимкнення | Сесії, створені раніше, недійсні |
| `token_hash` (`SESSION`) | string / char(64) | SHA-256 від 43-символьного токена | Ключ пошуку сесії в пам'яті |
| `expires_at` (`SESSION`) | int | `created_at + SESSION_TTL_S`; не продовжується | Абсолютний строк дії |
| `seq`, `prev_hash`, `entry_hash` (`AUDIT_ENTRY`) | int, char(64), char(64) | `seq` з 1 без пропусків; `prev_hash` першого запису — 64 нулі | Хеш-ланцюжок журналу ([SRS-FUN-77](srs.md#srs-fun-77)) |
| `event`, `outcome`, `status`, `error_code` (`AUDIT_ENTRY`) | enum, string, int, string | 13 подій; `outcome` для `issue_result`: `accepted`, `rejected`, `error` | Що сталося та з яким результатом |

### 2.7.4 План індексування та продуктивність

Файловий реєстр не має вторинних індексів СУБД, тому індекси будуються як структури в пам'яті під час завантаження ланцюга (`restore_chain`, складність O(n)) і підтримуються інкрементально під блокуванням `ChainState`.

| Індекс | Структура | Ключ → значення | Запит, який прискорює | Складність |
| --- | --- | --- | --- | --- |
| `blocks.position` | B-дерево (PRIMARY KEY SQLite; номер елемента в JSON-масиві) | `index` → блок | `GET /chain?from&to`, синхронізація діапазонами | O(log n + k), k ≤ `MAX_PAGE_SIZE` (100) |
| `by_document_hash` | Хеш-таблиця | `document_hash` → (`block_index`, `leaf_position`) | `GET /documents/{hash}`, перевірка дубліката при `POST /documents` (409) | O(1) |
| `by_block_hash` | Хеш-таблиця | `block_hash` → `index` | Виявлення спільного предка під час синхронізації й розгалужень | O(1) |
| `mempool_hashes` | Хеш-множина | `document_hash` | Відхилення дубліката до фіналізації блоку | O(1) |
| `validity_cache` | Один запис | `{tip_index, chain_valid, first_invalid_index, quorum_status}` + `liveness`, журнал `byzantine_events` | `GET /node/info` без перерахунку | O(1) |

Індекси за `issuer_id`, `issued_at` та вмістом `metadata` не будуються: запитів за цими полями немає в [SRS](srs.md) (усі читання — за хешем документа або діапазоном блоків). GIN, векторні та повнотекстові індекси не застосовуються, оскільки пошук за змістом документа відсутній.

**Обґрунтування типів.**

- Хеші — рядок hex довжиною рівно 64 символи в нижньому регістрі (SHA-256): однозначне канонічне кодування для підпису, шаблон `^[0-9a-f]{64}$` перевіряється на вході API та при завантаженні сховища; двійкове подання (32 байти) дало б економію ≈ 50 % місця, але ускладнило б канонічний JSON і порівняння з відповідями API.
- Підписи — рядок hex у нижньому регістрі, лише low-S (єдине валідне кодування кожного підпису); це унеможливлює повторне кодування підпису ретранслятором.
- Мітки часу — ціле число мс (не рядок ISO 8601): не залежить від часового поясу, порівнюється як число, сумісне з обмеженням «лише цілі» у форматі сховища.
- `metadata` — об'єкт JSON з верхньою межею за розміром канонічного кодування, а не довільний `TEXT`: обмеження розміру одночасно захищає від DoS і гарантує, що запис вміститься в блок.

### 2.7.5 Відповідність вимогам цілісності та службовим полям

| Службовий механізм | Рішення | Обґрунтування |
| --- | --- | --- |
| `created_at` | Поле `timestamp` блоку та `issued_at` запису | Окремий `created_at` дублював би підписане значення |
| `updated_at`, `deleted_at` (soft delete) | Не застосовуються | Реєстр append-only; зміна або видалення блоку — це порушення цілісності, що виявляє `ChainValidator`; відкликання документів поза обсягом ([SRS п. 6.2](srs.md#62-припущення-та-рішення-щодо-обсягу)) |
| Оптимістичне блокування (`version`) | Single-writer: `asyncio.Lock` у `ChainState` та файлове блокування `<path>.lock` | Один записувач на вузол; конфлікти версій неможливі за конструкцією |
| Версіонування схеми | `CHAIN_FORMAT_VERSION = 2` у файлі та в таблиці `meta` | Завантаження файлу іншої версії відхиляється як пошкодження |
| Журнал аудиту змін статусу | Сам ланцюг; перехід `pending` → `finalized` визначається присутністю хеша в mempool або в блоці | Окремого журналу не потрібно; статус не зберігається, а виводиться |
| Цілісність посилань | `previous_hash`, `proposer_id`, `issuer_id`, `node_id` перевіряються `ChainValidator` та реєстрами | Зовнішні ключі СУБД відсутні; цілісність забезпечує код валідації |
| Відновлення після збою | Шапка формату перевіряється при завантаженні; зміст — повною валідацією; ланцюг, що не пройшов її, відновлюється без права продовження | [SRS-FUN-20](srs.md#srs-fun-20) |

### 2.7.6 Алгоритм A — валідація й додавання блоку (`ValidationGateway` + `ChainState.append`)

Єдиний шлях запису в `ChainState` для блоків, отриманих розсилкою (`/ws/blocks`) та фіналізованих консенсусом ([SRS-FUN-45](srs.md#srs-fun-45), [SRS-FUN-12…18](srs.md#srs-fun-12), [SRS-FUN-65](srs.md#srs-fun-65)). Ланцюг, отриманий синхронізацією, проходить той самий чекліст через `ChainState.replace` (алгоритм C). Алгоритм відповідає `ValidationGateway.screen`, чекліст ядра — `validate_extension`, запис — `ChainState.append` (`src/node/validation_gateway.py`, `src/node/chain_state.py`, `src/blockchain_core/validation.py`).

**Вхід:** блок `B` від піра; режим вузла `mode` ∈ {`pow`, `pbft`}; `T` — поточний tip. **Вихід:** `ACCEPT`, `DUPLICATE`, `NEEDS_SYNC` або `REJECT(reason)`, де `reason` ∈ {`unsigned`, `unknown_proposer`, `hash`, `bad_signature`, `structural`, `conflict`, `timestamp_in_future`, `timestamp_too_old`, `link`, `difficulty`, `quorum`, `merkle`, `signature`, `duplicate_document`, `store_error`}.

<a id="diagram-algo-a"></a>

```mermaid
flowchart TD
    S(["Початок"]) --> IN[/"Ввід: B, mode"/]
    IN --> P1["T := Chain[tip]; now := Clock.now(); m := |B.document_records|; q := ⌊(n + f) / 2⌋ + 1"]
    P1 --> D1{"B.proposer_signature = NULL OR B.proposer_signature = пусто"}
    D1 -- "Так" --> F1["reason := unsigned"]
    D1 -- "Ні" --> D2{"NodeKey(B.proposer_id, B.timestamp) = NULL"}
    D2 -- "Так" --> F2["reason := unknown_proposer"]
    D2 -- "Ні" --> P2["H := SHA256(Canon(Preimage(B)))"]
    P2 --> D3{"H ≠ B.block_hash"}
    D3 -- "Так" --> F3["reason := hash"]
    D3 -- "Ні" --> D4{"NOT VerifyECDSA(NodeKey(B.proposer_id, B.timestamp), Preimage(B), B.proposer_signature)"}
    D4 -- "Так" --> F4["reason := bad_signature"]
    D4 -- "Ні" --> D5{"B.index #lt; 1"}
    D5 -- "Так" --> F5["reason := structural"]
    D5 -- "Ні" --> D6{"B.index ≤ T.index"}
    D6 -- "Так" --> D7{"Chain[B.index].block_hash = B.block_hash"}
    D7 -- "Так" --> OD[/"Вивід: DUPLICATE"/]
    D7 -- "Ні" --> F6["reason := conflict; ЯКЩО Chain[B.index].proposer_id = B.proposer_id, ТО Byzantine-подія (еквівокація)"]
    D6 -- "Ні" --> D8{"B.index #gt; T.index + 1"}
    D8 -- "Так" --> OS[/"Вивід: NEEDS_SYNC"/]
    D8 -- "Ні" --> D9{"B.timestamp #gt; now + MAX_FUTURE_SKEW_MS"}
    D9 -- "Так" --> F7["reason := timestamp_in_future"]
    D9 -- "Ні" --> D10{"B.algorithm = pow AND B.timestamp #lt; now − MAX_FUTURE_SKEW_MS"}
    D10 -- "Так" --> F8["reason := timestamp_too_old"]
    D10 -- "Ні" --> D11{"NOT WellFormed(B) OR m #gt; MAX_BLOCK_RECORDS"}
    D11 -- "Так" --> F5
    D11 -- "Ні" --> D12{"B.previous_hash ≠ T.block_hash"}
    D12 -- "Так" --> F9["reason := link"]
    D12 -- "Ні" --> D13{"B.algorithm = pow AND NOT (B.sealed_consensus.difficulty = expected_difficulty AND Int(H) #lt; 2^(256 − expected_difficulty))"}
    D13 -- "Так" --> F10["reason := difficulty"]
    D13 -- "Ні" --> D14{"B.algorithm = pbft AND (B.proposer_id ∉ Validators OR CountDistinctValidCommits(B.commit_signatures) #lt; q)"}
    D14 -- "Так" --> F11["reason := quorum"]
    D14 -- "Ні" --> D15{"MerkleRoot(B.document_records) ≠ B.merkle_root"}
    D15 -- "Так" --> F12["reason := merkle"]
    D15 -- "Ні" --> P3["k := 0"]
    P3 --> D16{"k #lt; m"}
    D16 -- "Так" --> D17{"IssuerKey(B.document_records[k].issuer_id, B.timestamp) = NULL OR NOT VerifyECDSA(IssuerKey(B.document_records[k].issuer_id, B.timestamp), B.document_records[k])"}
    D17 -- "Так" --> F13["reason := signature"]
    D17 -- "Ні" --> P4["k := k + 1"]
    P4 --> D16
    D16 -- "Ні" --> D18{"B.index ≠ T.index + 1 OR B.timestamp #lt; T.timestamp OR m = 0 OR HasDuplicateHash(B.document_records)"}
    D18 -- "Так" --> F5
    D18 -- "Ні" --> P5["Lock(ChainState)"]
    P5 --> D19{"B.previous_hash ≠ Chain[tip].block_hash"}
    D19 -- "Так" --> P6["Unlock(ChainState); reason := link"]
    D19 -- "Ні" --> D20{"∃ r ∈ B.document_records: r.document_hash ∈ FinalizedHashes"}
    D20 -- "Так" --> P7["Unlock(ChainState); reason := duplicate_document"]
    D20 -- "Ні" --> D21{"Store.save(Chain + [B]) завершилось помилкою"}
    D21 -- "Так" --> P8["Unlock(ChainState); reason := store_error"]
    D21 -- "Ні" --> P9["Chain := Chain + [B]; Mempool := Mempool \ B.document_records; Unlock(ChainState)"]
    P9 --> OA[/"Вивід: ACCEPT"/]
    OA --> E(["Кінець"])
    OD --> E
    OS --> E
    F1 --> REJ
    F2 --> REJ
    F3 --> REJ
    F4 --> REJ
    F5 --> REJ
    F6 --> REJ
    F7 --> REJ
    F8 --> REJ
    F9 --> REJ
    F10 --> REJ
    F11 --> REJ
    F12 --> REJ
    F13 --> REJ
    P6 --> REJ
    P7 --> REJ
    P8 --> REJ
    REJ["Блок відкинуто й не ретранслюється"] --> OR[/"Вивід: REJECT, reason"/]
    OR --> E
```

**Покрокове формулювання.**

1. `T := Chain[tip]`; `now := Clock.now()`; `m := |B.document_records|`; `q := ⌊(n + f) / 2⌋ + 1`.
2. Підпис пропозера: якщо `B.proposer_signature` порожній — `unsigned`; якщо ключ `NodeKey(B.proposer_id, B.timestamp)` не визначено (пропозер не входить до `ValidatorSet` і не має чинного ключа) — `unknown_proposer`.
3. `H := SHA256(Canon(Preimage(B)))`: `block_hash` не входить до підпису пропозера, тому його перераховують, інакше копія з підміненим хешем сприймалася б як дублікат; `H ≠ B.block_hash` — `hash`; недійсний підпис — `bad_signature` (підроблений `proposer_id` не вважається еквівокацією).
4. Положення блоку: `B.index < 1` — `structural`; `B.index ≤ T.index` — збіг `block_hash` з наявним блоком дає `DUPLICATE` (ідемпотентність), розбіжність — `conflict` (перший фіналізований виграє; якщо той самий пропозер підписав два різні блоки на одній висоті, це Byzantine-подія); `B.index > T.index + 1` — `NEEDS_SYNC`.
5. Мітка часу: `B.timestamp > now + MAX_FUTURE_SKEW_MS` — `timestamp_in_future`; для `pow` додатково `B.timestamp < now − MAX_FUTURE_SKEW_MS` — `timestamp_too_old` (запобігає заднім числом підписаним блокам до відкликання ключа); блоки PBFT нижньою межею не обмежені, бо блок, перенесений у наступний view, зберігає початкову мітку ([SRS-FUN-65](srs.md#srs-fun-65)).
6. Чекліст ядра в порядку [SRS-FUN-18](srs.md#srs-fun-18): форма блоку (типи полів, `m ≤ MAX_BLOCK_RECORDS` = 500) → `link` → `difficulty` (лише `pow`: `Int(H) < 2^(256 − expected_difficulty)`) → `quorum` (лише `pbft`) → `merkle` → `signature`. Кворум і складність перевіряються до Merkle й підписів записів, бо потребують однієї операції на учасника, і блок без більшості не змушує вузол виконувати до 500 перевірок підписів записів. Блок іншого алгоритму, ніж режим вузла, не проходить `difficulty` (вузол PoW) або `quorum` (вузол PBFT).
7. Цикл для `k := 0, …, m − 1`: підпис `B.document_records[k]` перевіряється за ключем, чинним на `B.timestamp`; відсутній ключ дорівнює відмові (fail closed). Цикл обмежений константою 500.
8. Структурні перевірки: `B.index = T.index + 1`, `B.timestamp ≥ T.timestamp`, `1 ≤ m`, відсутність дубліката `document_hash` у блоці.
9. Під `Lock(ChainState)` повторно перевіряються `B.previous_hash = Chain[tip].block_hash` (tip міг змінитися), унікальність `document_hash` у всьому ланцюгу (`duplicate_document` — правило рівня вузла, яке ядро не знає) і, у потоці-виконавці, весь чекліст ядра. `Store.save` — точка фіксації: лише після успіху оновлюються `Chain`, індекс документів і mempool.

**Крайові випадки.** Помилка запису не змінює `Chain` (`store_error`); відхилений блок не розповсюджується далі ([SRS-FUN-45](srs.md#srs-fun-45)); конкурентні додавання серіалізуються єдиним `asyncio.Lock`; повторна доставка того самого блоку не змінює стан (`DUPLICATE`); два різні блоки різних майнерів на одній висоті в PoW — звичайна вилка, а не помилка пропозера; у PBFT конфлікт двох блоків одного пропозера фіксується як Byzantine-подія (`byzantine_events`, `quorum_status = byzantine_event_detected`).

### 2.7.7 Алгоритм B — фіналізація блоку PBFT із заміною primary

Алгоритм виконує кожен валідатор для однієї висоти `seq := T.index + 1` ([SRS-FUN-24…27](srs.md#srs-fun-24), [SRS-FUN-31](srs.md#srs-fun-31)); відповідає `PbftEngine` (`src/node/consensus/pbft/engine.py`, `rounds.py`, `view_change.py`). Поріг `q` береться з `ValidatorSet.quorum` і не перераховується окремо; кожне повідомлення підписується `NodeKeyPair` над payload із власним domain tag ([SRS-FUN-25](srs.md#srs-fun-25)). Підпис голосу `commit` не залежить від view, тому голос лишається чинним у наступних view.

**Вхід:** номер view `v`; `Validators` — відсортований список членів `ValidatorSet` з ключем, чинним на `T.timestamp`; `f`; `q := ⌊(n + f) / 2⌋ + 1`; `Mempool`; `T_round := PBFT_ROUND_TIMEOUT_S`; `lock` — підготовлений блок із сертифікатом, якщо є. **Вихід:** `finalized(B)`; за відсутності кворуму — стан `crash_fault_quorum_loss` без нового раунду.

<a id="diagram-algo-b"></a>

```mermaid
flowchart TD
    S(["Початок"]) --> IN[/"Ввід: v, Validators, f, q, T, Mempool, T_round"/]
    IN --> P1["seq := T.index + 1; primary := Validators[v mod n]; Prep := ∅; Com := ∅; opened := NULL"]
    P1 --> D0{"|Validators| #lt; q"}
    D0 -- "Так" --> P0["liveness := crash_fault_quorum_loss"]
    P0 --> W5
    D0 -- "Ні" --> D1{"self = primary AND ViewChange не відкрито"}
    D1 -- "Так" --> D2{"lock ≠ NULL"}
    D2 -- "Так" --> P2["B := lock.block; cert := lock.cert"]
    D2 -- "Ні" --> P3["Batch := Mempool.take(max_batch)"]
    P3 --> D3{"|Batch| = 0"}
    D3 -- "Так" --> W1["Очікування події Mempool"]
    W1 --> P3
    D3 -- "Ні" --> P4["B := BuildCandidate(Batch, v), Sign(proposer); cert := NULL"]
    P2 --> P5["Persist(PrePrepare); Broadcast(PrePrepare(v, seq, B, cert)); Prep := {self}; opened := now"]
    P4 --> P5
    P5 --> W3
    D1 -- "Ні" --> W2["Очікування PrePrepare"]
    W2 --> D4{"PrimaryDown ≥ T_round OR CensorshipTimeout"}
    D4 -- "Так" --> VC
    D4 -- "Ні" --> D5{"msg.sender ≠ primary OR NOT VerifyECDSA(msg)"}
    D5 -- "Так" --> W2
    D5 -- "Ні" --> D6{"lock ≠ NULL AND lock.block_hash ≠ msg.B.block_hash AND NOT (msg.cert.view #gt; lock.cert.view)"}
    D6 -- "Так" --> W2
    D6 -- "Ні" --> D7{"ScreenCandidate(msg.B) ≠ ACCEPT"}
    D7 -- "Так" --> D8{"reason ∈ {timestamp_in_future, timestamp_too_old}"}
    D8 -- "Так" --> W2
    D8 -- "Ні" --> VC
    D7 -- "Ні" --> P6["B := msg.B; Prep := {primary, self}; opened := now; Broadcast(Prepare(v, seq, B.block_hash))"]
    P6 --> W3["Очікування Prepare"]
    W3 --> D9{"|Prep| ≥ q"}
    D9 -- "Ні" --> D10{"now − opened ≥ T_round"}
    D10 -- "Так" --> VC
    D10 -- "Ні" --> W3
    D9 -- "Так" --> P9["cert := Certificate(Prep); lock := (cert, B); Persist(lock); Com := Com ∪ {self}; Broadcast(Commit(Sign(commit_payload(B.block_hash))))"]
    P9 --> W4["Очікування Commit"]
    W4 --> D11{"|ValidCommits(Com)| ≥ q"}
    D11 -- "Ні" --> D12{"now − opened ≥ T_round"}
    D12 -- "Так" --> VC
    D12 -- "Ні" --> W4
    D11 -- "Так" --> P10["B.commit_signatures := ValidCommits(Com); res := ChainState.append(B)"]
    P10 --> D13{"res = TRUE"}
    D13 -- "Так" --> OUT1[/"Вивід: finalized(B)"/]
    OUT1 --> E(["Кінець"])
    D13 -- "Ні" --> D12
    VC["target := v + 1; Persist(ViewChange(target, lock)); Broadcast(ViewChange(target, seq, lock)); vc_started := now"] --> W5["Очікування ViewChange або NewView"]
    W5 --> D14{"|{x : x проголосував за view ≥ target}| ≥ q"}
    D14 -- "Так" --> P12["v := найвищий view, підтриманий q голосами; Persist(v)"]
    P12 --> P1
    D14 -- "Ні" --> D15{"∃ w #gt; v: |{інші голоси за view ≥ w}| ≥ f + 1"}
    D15 -- "Так" --> P13["target := w; Persist(ViewChange(target, lock)); Broadcast(ViewChange(target, seq, lock))"]
    P13 --> W5
    D15 -- "Ні" --> D16{"now − vc_started ≥ T_round"}
    D16 -- "Так" --> P14["Resend(ViewChange(target)); vc_started := now"]
    P14 --> W5
    D16 -- "Ні" --> W5
```

**Покрокове формулювання.**

1. `seq := T.index + 1`; `primary := Validators[v mod n]` (список відсортований, склад визначають ключі, чинні на `T.timestamp`, тому всі вузли на одному tip обчислюють однаковий primary); якщо `|Validators| < q`, primary не визначено, вузол позначає `liveness := crash_fault_quorum_loss` і новий раунд не розпочинає.
2. Primary, якщо view-change не відкрито: при `lock ≠ NULL` повторно пропонує `lock.block` разом із сертифікатом (підготовлений блок не замінюється іншим); інакше формує `B := BuildCandidate(Batch, v)` із `Mempool.take(max_batch)` (`max_batch ≤ MAX_BLOCK_RECORDS`; при `|Batch| = 0` очікує подію mempool, без активного опитування), підписує й розсилає `PrePrepare`. Один view і одна висота дають не більше однієї пропозиції.
3. Не-primary: `PrePrepare` ігнорується, якщо відправник не primary або підпис недійсний. Якщо вузол має `lock` на іншому блоці, нового блока без сертифіката вищого view він не підтримує й чекає на таймаут. Кандидат проходить `ScreenCandidate` (чекліст ядра без кворуму, обидві межі мітки часу, унікальність `document_hash`); тимчасові причини (`timestamp_in_future`, `timestamp_too_old`) ігноруються, будь-яка інша відмова призводить до негайного голосу за view-change. Прийнятий кандидат отримує `Prepare`; таймер раунду `opened` стартує від прийнятого кандидата, а не від самого голосу.
4. Голос `PrePrepare` primary вже є його голосом `Prepare`: `|Prep|` рахує primary один раз неявно, окремого `Prepare` від primary немає. Коли `|Prep| ≥ q`, вузол будує сертифікат, ставить `lock := (cert, B)`, зберігає стан (`<CHAIN_PATH>.pbft-state.json`) і розсилає `Commit` над `commit_payload(B.block_hash)`.
5. Голоси `Commit` враховуються лише після того, як сам вузол підготував блок: самі лише голоси `Commit` блок не фіналізують. При `|ValidCommits(Com)| ≥ q` — `B.commit_signatures := ValidCommits(Com)`; `ChainState.append(B)` виконує алгоритм A (включно з перевіркою кворуму). Відмова `append` лишає раунд відкритим до наступного повтору або таймауту.
6. View-change виникає за чотирьох причин: таймаут раунду (`now − opened ≥ T_round`), недоступність primary довше за `T_round`, недійсна пропозиція і цензура (записи, які primary прийняв від цього вузла через `forward_record`, не фіналізовано за `3 × T_round`). Голос `ViewChange(target, seq, lock)` зберігається на диск **до** відправлення. Вузол доєднується до view `w > v`, якщо за неї проголосували щонайменше `f + 1` інших валідаторів (один Byzantine-вузол не може змусити змінити view).
7. Нова view встановлюється, коли `q` валідаторів проголосували за view не нижче `target`; доказом служить повідомлення `NewView` із `q` підписаними голосами, яке надсилається й вузлу, що відстав. Збережений `lock` переноситься до нового primary; блок, що міг бути фіналізований десь, повторно пропонується без змін.

**Крайові випадки.** Падіння primary — спливає `T_round`, ініціюється `ViewChange`, новий primary обчислюється за `v mod n`; порожній mempool — очікування без таймера раунду; два різні блоки одного пропозера на одній висоті або два підписи одного члена за різні блоки в одному (view, seq) — Byzantine-подія (`byzantine_events`), перший голос лишається врахованим; голос від вузла поза `ValidatorSet` або подвійний голос не збільшує `|Prep|` та `|ValidCommits|` (рахуються різні члени, по одному ключу); відсутність кворуму не призводить до нескінченного циклу з навантаженням на CPU: вузол очікує подій і повторює голос раз на `T_round`; `liveness` (`healthy`, `view_change_in_progress`, `crash_fault_quorum_loss`) показується в `GET /node/info` окремо від липкого статусу Byzantine-події. Параметри: `PBFT_ROUND_TIMEOUT_S` (5 с, мінімум 0,05), `MAX_BLOCK_RECORDS` = 500 ([SRS-FUN-27](srs.md#srs-fun-27), [SRS-FUN-14](srs.md#srs-fun-14)).

### 2.7.8 Алгоритм C — синхронізація та розв'язання розгалужень

Виконується під час старту вузла (до обслуговування запитів, [SRS-FUN-68](srs.md#srs-fun-68)) і періодично з піром ([SRS-FUN-44](srs.md#srs-fun-44), [SRS-FUN-30](srs.md#srs-fun-30)); відповідає `ChainSync` (`src/node/sync.py`) і `ChainState.replace`. Вузол не завантажує ланцюг піра цілком: він перевіряє лише те, що відрізняється від довіреного локального ланцюга.

**Вхід:** `Peer`; довірений локальний ланцюг `L` (висота `h_L`, `L[i]` — блок `i`); `mode`; `S := MAX_PAGE_SIZE`. Константи реалізації: `MAX_SYNC_BLOCKS` = 100 000, таймаут запиту 5 с, ліміт одного піра 60 с. **Вихід:** `adopted`, `not_better`, `byzantine`, `invalid`, `malformed` або `unreachable`.

<a id="diagram-algo-c"></a>

```mermaid
flowchart TD
    S(["Початок"]) --> IN[/"Ввід: Peer, L, mode, S"/]
    IN --> D0{"|L| = 0"}
    D0 -- "Так" --> P0["C := Fetch(Peer, 0 .. h_P); res := ValidateFull(C)"]
    P0 --> D0b{"res.valid = FALSE"}
    D0b -- "Так" --> F4["outcome := invalid"]
    D0b -- "Ні" --> LK
    D0 -- "Ні" --> P1["Page := GET Peer /chain?from=h_L&to=h_L + S − 1; h_P := Page.tip_index; X := Page.blocks[0]"]
    P1 --> D1{"Page = ERROR OR запит #gt; 5 с OR синхронізація #gt; 60 с"}
    D1 -- "Так" --> F2["outcome := unreachable"]
    D1 -- "Ні" --> D2{"h_P #lt; h_L"}
    D2 -- "Так" --> K1["outcome := not_better"]
    D2 -- "Ні" --> D3{"Page.blocks = ∅ OR h_P − h_L + 1 #gt; MAX_SYNC_BLOCKS"}
    D3 -- "Так" --> F3["outcome := malformed"]
    D3 -- "Ні" --> D4{"X.block_hash = L[h_L].block_hash"}
    D4 -- "Так" --> D5{"h_P = h_L"}
    D5 -- "Так" --> K1
    D5 -- "Ні" --> P2["d := h_L"]
    D4 -- "Ні" --> D6{"mode = pow AND h_P = h_L AND Int(X.block_hash) ≥ Int(L[h_L].block_hash)"}
    D6 -- "Так" --> K1
    D6 -- "Ні" --> D7{"mode = pow AND NOT ClaimsRealWork(Page.blocks)"}
    D7 -- "Так" --> F4
    D7 -- "Ні" --> P3["d := CommonAncestor(Peer, L, h_L)"]
    P3 --> D8{"mode = pbft"}
    D8 -- "Ні" --> P6
    D8 -- "Так" --> P4["Y := Block(Peer, d + 1); res := Precheck(L[d], Y)"]
    P4 --> D9{"res.valid = FALSE"}
    D9 -- "Так" --> F4
    D9 -- "Ні" --> P5["ByzantineEvent(Peer, d + 1); quorum_status := byzantine_event_detected"]
    P5 --> OB[/"Вивід: byzantine"/]
    P2 --> P6
    P6["Y := Block(Peer, d + 1); res := Precheck(L[d], Y)"] --> D10{"res.valid = FALSE"}
    D10 -- "Так" --> F4
    D10 -- "Ні" --> P7["Suffix := FetchPages(Peer, d + 1 .. h_P) з перевіркою link і мітки часу посторінково"]
    P7 --> D11{"сторінка не пройшла перевірку link або мітки часу"}
    D11 -- "Так" --> F4
    D11 -- "Ні" --> P8["C := L[0 .. d] + Suffix; res := ValidateExtension(L[d], Suffix)"]
    P8 --> D12{"res.valid = FALSE"}
    D12 -- "Так" --> F4
    D12 -- "Ні" --> LK["Lock(ChainState)"]
    LK --> D13{"Prefer(C, Chain) = FALSE OR L[d] ∉ Chain"}
    D13 -- "Так" --> P9["Unlock(ChainState)"]
    P9 --> K1
    D13 -- "Ні" --> D14{"Store.save(C) завершилось помилкою"}
    D14 -- "Так" --> P10["Unlock(ChainState); outcome := unreachable"]
    D14 -- "Ні" --> P11["Dropped := Records(Chain[d + 1 ..]) \ Records(C); Chain := C; Mempool := Mempool ∪ Dropped; Unlock(ChainState)"]
    P11 --> OA[/"Вивід: adopted"/]
    OA --> E(["Кінець"])
    OB --> E
    K1 --> OK[/"Вивід: not_better"/]
    OK --> E
    F2 --> OF
    F3 --> OF
    F4 --> OF
    P10 --> OF
    OF[/"Вивід: outcome"/] --> E
```

**Покрокове формулювання.**

1. Якщо жоден локальний блок не довіряється (навіть genesis), вузол завантажує ланцюг піра й перевіряє його від genesis повністю (`ValidateFull`); це єдиний випадок повної перевірки.
2. Інакше запитується одна сторінка, що починається з власного tip: `GET /chain?from=h_L&to=h_L + S − 1`. Помилка мережі або перевищення часу — `unreachable`; пір позаду (`h_P < h_L`) — `not_better`; порожня сторінка за `h_P ≥ h_L` або висота, що перевищує `MAX_SYNC_BLOCKS`, — `malformed` (запобігає нескінченному завантаженню з хибного піра).
3. Якщо перший блок сторінки збігається з нашим tip — це розширення без розходження: за `h_P = h_L` ланцюг той самий (`not_better`), інакше розходження немає й `d := h_L`.
4. Якщо блоки різні, виконується пошук спільного предка `CommonAncestor`: бінарний пошук одноблоковими запитами, далі одна сторінка — `O(log n)` малих запитів замість завантаження ланцюга. Для `pow` до цього перевіряються рівна висота з нижчим хешем (`not_better`, без завантаження) і наявність реальної роботи в оголошених блоках (`ClaimsRealWork`: хеш збігається й задовольняє ціль складності).
5. Для `pbft` розходження — це два фіналізовані блоки на одній висоті, чого не може бути серед чесних вузлів, тому tie-break не застосовується. Перший блок піра після предка `Y` перевіряється повним чеклістом проти **нашого** блока `L[d]` (включно з кворумом), щоб непідписана підробка не викликала хибної тривоги. Якщо `Y` коректний, фіксується Byzantine-подія (`quorum_status = byzantine_event_detected`, липкий статус), ланцюг не змінюється, решта ланцюга не завантажується.
6. Для розширення (`pow` — після спільного предка, `pbft` — лише строге продовження) перший блок суфікса проходить `Precheck`, решта сторінок завантажується з посторінковою перевіркою `link` і межі мітки часу; суфікс перевіряється як розширення від довіреного `L[d]` (`ValidateExtension`: чекліст алгоритму A, `timestamp_in_future`, унікальність `document_hash` у ланцюгу). Повна перевірка від genesis не потрібна, бо основа — власний довірений блок.
7. Під `Lock(ChainState)` правило вибору перераховується для актуального ланцюга: `pow` — довший ланцюг, а за рівної довжини — менший `Int(block_hash)` кінцевого блока (детермінований tie-break, [SRS-FUN-30](srs.md#srs-fun-30)); `pbft` — вища фіналізована висота; `L[d]` має й далі належати поточному ланцюгу. Далі `Store.save(C)`; лише після успіху `Chain := C`, а записи відкинутих блоків, яких немає в `C`, повертаються до `Mempool` (прийняті записи не втрачаються).

**Крайові випадки.** Пір повернув порожній ланцюг чи ланцюг іншого genesis — відмова без змін; недійсний ланцюг (підроблений підпис, брак кворуму) — `invalid` (пір для не-валідатора отримує експоненційний backoff 5…300 с, для валідатора — не більше 30 с, і не за збої зв'язку чи узгодженості); пір коротший за `L` — `not_better`; помилка запису — локальний ланцюг не змінюється; адреси loopback, link-local, multicast і метаданих хмари відкидаються до запиту; за раунд опитуються всі валідатори з адресою та до 8 інших пірів (ротація). Кількість запитів, розмір ланцюга (`MAX_SYNC_BLOCKS`) і час (5 с на запит, 60 с на піра) обмежені, тож цикл завершується за скінченну кількість кроків. Стартова синхронізація повторює раунди до підтвердження ланцюга хоча б одного валідатора або до `STARTUP_SYNC_TIMEOUT_S` (10 с); після цього вузол обслуговує локальний ланцюг і далі синхронізується у фоні.

## 2.8 Інтеграційний аудит та висновок про готовність архітектури до реалізації

Інтеграційний аудит перевіряє узгодженість трьох артефактів, створених у ЛР №6: моделі даних (п. [2.7](#27-проєктування-моделей-даних-і-логіки-критичних-вузлів)), API-контракту ([openapi.yaml](api/openapi.yaml), п. [2.5](#25-специфікація-міжсервісних-контрактів-api-та-топологія-маршрутів)) і алгоритмів (пп. [2.7.6–2.7.8](#276-алгоритм-a--валідація-й-додавання-блоку-validationgateway--chainstateappend)), а також їх відповідність вимогам [SRS](srs.md) і реалізації. Реалізацію перевірено за гілкою `feat/blockchain-core-scaffold` (коміт `6a3641b`, Епіки 1–3: ядро, вузол, PoW, PBFT із view-change, синхронізація, `POST /documents`). Хронологія аудиту та звіти аудитора зафіксовано в [AI Insights](../F2_Diploma_Yakymiv_DR/05-AI-Insights.md) (розділ «ЛР №6»).

### 2.8.1 Виконані перевірки

| № | Перевірка | Метод | Результат |
| --- | --- | --- | --- |
| 1 | Структура `openapi.yaml`: усі `$ref` розв'язуються, `operationId` унікальні, шляхові параметри оголошені, кожна схема використана, `required` ⊆ `properties` | Скрипт на `PyYAML` | Помилок немає |
| 2 | Імена й обов'язковість полів схем контракту (`NodeInfo` — 15 полів, `ChainPage`, `IssueRequest`, `IssueAccepted`, `DocumentVerification`, `RegisterRequest`, `PeerOut`, `ProofStep`) проти моделей Pydantic гілки | Скрипт: розбір `ast` вихідного коду гілки та порівняння з `openapi.yaml` | Розбіжностей немає (після виправлень M1) |
| 3 | Коди помилок: застосовані в `src/node` гілки й оголошені в контракті | Скрипт, пошук `ApiError(...)`, `_retryable(...)`, `RegistrationError(...)` | Усі 28 кодів коду є в контракті; у контракті є ще `rate_limited` (не реалізовано, M6); `timestamp_in_future` — внутрішня причина відхилення блока, не код HTTP |
| 4 | Порядок перевірок алгоритму A відносно `ValidationGateway.screen`, `validate_extension` і SRS-FUN-18 | Читання коду | Збіг після виправлення M2: форма → `hash` → `link` → `difficulty` → `quorum` → `merkle` → `signature` → структурні |
| 5 | Алгоритм B відносно `PbftEngine`, `ViewChangeState`, `count_prepare_votes` | Читання коду | Збіг після виправлення M3 |
| 6 | Алгоритм C відносно `ChainSync`, `pow_prefers`, `pbft_prefers`, `ChainState.replace` | Читання коду | Збіг після виправлення M4 |
| 7 | Рендеринг 9 діаграм Mermaid (C4, ERD, `classDiagram`, послідовність, 3 блок-схеми) | Mermaid 11.4.0, браузер Microsoft Edge (Playwright) | Усі відрендерено без помилок |
| 8 | Відповідність типів між шарами (таблиця 2.8.3) | Аналіз | Конфліктів немає |
| 9 | Відповідність сутностей алгоритмів схемі даних і API (таблиця 2.8.4) | Аналіз | Конфліктів немає |

### 2.8.2 Виявлені розбіжності та їх усунення

Перша версія контракту й алгоритмів була складена за SRS і плановою документацією, коли код консенсусу, синхронізації та `POST /documents` ще не потрапив у цю гілку. Після звіряння з реалізацією виявлено розбіжності M1–M4; джерелом істини для реалізованої поведінки прийнято код і SRS 1.3.x гілки, тому виправлено артефакти ЛР №6.

| № | Розбіжність | Рівень | Усунення |
| --- | --- | --- | --- |
| M0 | `PeerOut` у контракті будувався через `allOf` над закритою схемою (`additionalProperties: false`), що забороняло б `last_seen`; `;` у повідомленні діаграми послідовності порушувало синтаксис Mermaid | Дефект артефакту | Виправлено: `PeerOut` описано окремою схемою, `;` замінено на `,` |
| M1 | Контракт відрізнявся від реалізованих відповідей: коди `duplicate_document`, `issuer_not_registered`, `node_not_ready` замість `duplicate_hash`, `unregistered_issuer`, `not_ready` (і сім повторюваних 503); `IssueAccepted.status = pending` замість `accepted`; `DocumentVerification` із вкладеним `record` і `block_hash` замість плоскої відповіді `{document_hash, issuer_id, issuer_name, issued_at, block_index, chain_valid, merkle_root, merkle_proof, record}`; `NodeInfo` без `liveness`, `byzantine_events`, `peer_health`, `serving`; значення `quorum_status` `degraded`, `safety_violation` замість `byzantine_event_detected`, `view_change_in_progress`, `crash_fault_quorum_loss`; реєстрація піра без `issued_at` і `signature`; відсутні коди 502, `chain_integrity_error`, `registration_unauthenticated`, `stale_registration`, `invalid_peer_address`, `peer_registry_full` | Дефект артефакту | Виправлено в `openapi.yaml` і п. 2.5; скрипт із п. 2.8.1 (№ 2, 3) підтверджує збіг |
| M2 | Алгоритм A: кворум PBFT стояв після підписів і структурних перевірок; не було кроків `unsigned`, `unknown_proposer`, `conflict`, `DUPLICATE`, `NEEDS_SYNC`, `timestamp_too_old`, унікальності `document_hash` у ланцюгу; ліміт записів у блоці 256 замість `MAX_BLOCK_RECORDS` = 500 | Дефект артефакту | Алгоритм і ліміти переписано за `ValidationGateway`, `validate_extension`, `ChainState.append` |
| M3 | Алгоритм B: окремий `Prepare` primary, ліміт `PBFT_MAX_VIEW_RETRIES` і стан `degraded`, `tries`; не враховано, що `PrePrepare` primary є його голосом `Prepare`, `lock` і сертифікат підготовленого блока, `NewView`, причини view-change (недоступність primary, цензура, недійсна пропозиція) | Дефект артефакту | Алгоритм переписано за `PbftEngine`; параметри, яких немає в коді, прибрано |
| M4 | Алгоритм C: завантаження всього ланцюга піра, повтори `SYNC_MAX_RETRIES`, `SYNC_FETCH_TIMEOUT_S`, загальна перевірка `ValidateChain`; фактично вузол перевіряє лише розходження: запит від свого tip, бінарний пошук спільного предка, `Precheck` першого блока, перевірка розширення від довіреного блока | Дефект артефакту | Алгоритм переписано за `ChainSync`; параметри замінено реальними константами |
| M5 | У чернетці SRS v1.4 (п. 6.4) було введено параметри `PBFT_MAX_VIEW_RETRIES`, `SYNC_*`, значення `degraded`, `safety_violation`, яких немає в реалізації; гілка вже містить узгоджений SRS 1.3.1–1.3.3 | Дефект артефакту | Зміни `srs.md` скасовано; джерелом параметрів вважається SRS 1.3.3 гілки (SRS-FUN-27, 41, 44, 46, 65, 68 і перелік змінних конфігурації) |
| M6 | `RATE_LIMIT_PER_MIN`, відповідь 429 `rate_limited` ([SRS-NFR-SEC-05](srs.md#srs-nfr-sec-05)) описані в контракті, але в коді відсутні | Відставання коду від контракту | Контракт збережено (вимога SRS); реалізацію внесено до умов передачі в Розділ 3 |
| M7 | [SRS-FUN-36](srs.md#srs-fun-36) вимагає блок до 256 записів; реалізація (`DEFAULT_MAX_BATCH`) формує до `MAX_BLOCK_RECORDS` = 500 | Розбіжність вимоги й коду | Артефакти ЛР №6 описують реалізовану межу 500; SRS 1.3.1 гілки це відзначає; значення 256 потребує рішення (змінити вимогу чи обмежити `max_batch`) |

### 2.8.3 Узгодженість типів між шарами

| Атрибут | Модель даних (2.7.1–2.7.5) | API-контракт (2.5) | Алгоритми (2.7.6–2.7.8) | Висновок |
| --- | --- | --- | --- | --- |
| `document_hash` / `hash` | char(64), hex нижнього регістру | `Hash64`, `^[0-9a-f]{64}$` (запит — `hash`, відповідь — `document_hash`) | `HasDuplicateHash`, `FinalizedHashes`, `Mempool` за тим самим ключем | Збіг |
| `issued_at`, `timestamp`, `last_seen` | bigint, epoch мс | `EpochMillis`, `integer/int64` | `B.timestamp`, `now`, `MAX_FUTURE_SKEW_MS` у мс | Збіг |
| `issuer_id`, `node_id`, `proposer_id` | string, до 64 символів | `Identifier`, `^[A-Za-z0-9._-]{1,64}$`; `proposer_id` nullable | `IssuerKey(...)`, `NodeKey(...)` | Збіг |
| `signature`, `proposer_signature` | hex нижнього регістру, low-S | `SignatureHex` | `VerifyECDSA(...)` | Збіг |
| `sealed_consensus` | json (`nonce`, `difficulty` / `view_number`) | `object` | `B.sealed_consensus.difficulty` (A), `view_number` = `v` (B) | Збіг |
| `commit_signatures[]` | `{node_id, signature}` | `CommitSignature` | `CountDistinctValidCommits(...)`, `ValidCommits(Com)`, `q` | Збіг |
| `document_records` у блоці | 1…500 (genesis — 0) | `maxItems: 500` | `m ≤ MAX_BLOCK_RECORDS` | Збіг після M2 |
| `metadata` | json, ≤ `METADATA_MAX_BYTES` | `Metadata`, об'єкт; 422 `metadata_too_large` | не використовується в алгоритмах | Збіг |
| Merkle proof | вираховується з `document_records` | `merkle_proof[]`, `ProofStep {position, sibling_hash}`; ≤ 9 кроків | `MerkleRoot(B.document_records)` | Збіг (500 листків дають 9 рівнів) |
| `quorum_status`, `liveness` | `validity_cache` | `enum` із 5 значень і `enum` із 3 значень | `liveness := crash_fault_quorum_loss` (B), `quorum_status := byzantine_event_detected` (C) | Збіг після M1 |
| Статус запису | виводиться (mempool або блок) | `IssueAccepted.status = accepted`; `GET` 200 = finalized | `Mempool := Mempool \ B.document_records` після `ACCEPT` | Збіг |

### 2.8.4 Узгодженість алгоритмів із даними та API

| Сутність алгоритму | Де закладена |
| --- | --- |
| `B.document_records[k]` (A) | Вкладений масив `BLOCK.document_records`; схема `Block` у контракті; індекс `k` — позиція листка (`leaf_position`) |
| `Validators`, `q`, `f` (B) | `VALIDATOR_KEY`, `ValidatorSet.quorum`; `n`, `f` у `NodeInfo` |
| `lock`, `ViewChange`, `Persist(...)` (B) | `<path>.pbft-state.json` (п. 2.7.1) |
| `Mempool.take(max_batch)` (B), `Mempool := Mempool ∪ Dropped` (C) | Структура в пам'яті; індекс `mempool_hashes` (п. 2.7.4); метрики консенсусу `GET /metrics/consensus` |
| `GET Peer /chain?from&to`, `Page.tip_index`, `Page.blocks` (C) | `GET /chain`, схема `ChainPage` (`tip_index`, `blocks`, `to_index`, `truncated`) |
| `L[i].block_hash`, `FinalizedHashes` (A, C) | `BLOCK.block_hash`; індекси `by_block_hash`, `by_document_hash` |
| `ByzantineEvent`, `quorum_status` (A, B, C) | `NodeInfo.byzantine_events`, `NodeInfo.quorum_status`; журнал подій зберігається у файлі стану PBFT |
| `reason` / `outcome` (A, C) | Значення `reason` збігаються з [SRS-FUN-18](srs.md#srs-fun-18) і причинами рівня вузла (`unsigned`, `unknown_proposer`, `conflict`, `timestamp_in_future`, `timestamp_too_old`, `duplicate_document`) |

### 2.8.5 Production Readiness Report

**Висновок.** Блокерів (Showstoppers), які призвели б до розбіжності між шарами або до помилок інтеграції, не виявлено. Контракт, алгоритми й модель даних звірено з реалізацією (гілка `feat/blockchain-core-scaffold`, коміт `6a3641b`) і між собою. Розбіжності M0–M5 усунено в артефактах ЛР №6; M6 і M7 є відставанням реалізації від вимог SRS і потребують рішення під час Розділу 3.

| Область | Стан | Примітка |
| --- | --- | --- |
| Модель даних | Готово до реалізації | 3NF для логічної моделі; індекси визначено; службові поля обґрунтовано |
| API-контракт | Готово до генерації SDK та Schemathesis | 6 операцій, 29 кодів помилок на момент ЛР №6; після Епіку 3b — 15 операцій (9 нових `/auth/*`, `/admin/*`) і 40 кодів помилок, схема `bearerAuth`; єдина оболонка помилок; поля схем збігаються з моделями Pydantic; модель автентифікації задокументовано |
| Алгоритми | Відповідають реалізації | Цикли обмежено (500 записів, `MAX_SYNC_BLOCKS`, 5 с на запит, 60 с на піра, подієве очікування); відсутність кворуму не призводить до busy-loop |
| Трасованість | Готово | Кожен елемент посилається на SRS-FUN/NFR; значення параметрів беруться з SRS 1.3.3 гілки |

**Умови передачі в Розділ 3 (трасоване відставання реалізації).**

| № | Завдання реалізації | Розбіжність | Вимога |
| --- | --- | --- | --- |
| 1 | Реалізувати `RateLimitMiddleware` (`rate_limited`, `Retry-After`) | M6 | SRS-NFR-SEC-05 |
| 2 | Узгодити ліміт пакета: 256 за вимогою чи 500 у реалізації | M7 | SRS-FUN-36, SRS-FUN-14 |
| 3 | Додати перевірку контракту Schemathesis у CI | — | SRS п. 7 |

**Обмеження аудиту.** Аудит виконано за специфікаціями й кодом на 2026-11-23. Алгоритми B і C звірено читанням коду, а не виконанням сценаріїв: прогін тестів вузла (PBFT view-change, синхронізація з форками) не входив до цієї лабораторної роботи. Схеми контракту звірено скриптом з моделями Pydantic, поведінку кінцевих точок під навантаженням не перевірено.

### 2.8.6 Аудит артефактів ЛР №7 та контроль якості документації

Артефакти ЛР №7 (пп. 2.1, 2.3.2, 2.4, 2.5.6–2.5.7, 2.6) звірено з кодом гілки `master` (коміт `8988b7d`, Епіки 1–3 разом зі Слайсом 19) і з `openapi.yaml`. Хронологію краш-тестів наведено в [AI Insights](../F2_Diploma_Yakymiv_DR/05-AI-Insights.md) (розділ «ЛР №7»).

| № | Перевірка | Метод | Результат |
| --- | --- | --- | --- |
| 1 | Маршрути, методи й параметри матриці п. 2.5.6 проти `openapi.yaml` | Скрипт на `PyYAML` | Шість операцій контракту збігаються; маршрути поза контрактом позначено. Повторно 2026-12-09 (Епік 3b): 15 операцій, `openapi-spec-validator` — валідний |
| 2 | Числові ліміти й таймаути в пп. 2.1, 2.4, 2.5, 2.6 (`FORWARD_ACK_TIMEOUT_MS`, `PBFT_ROUND_TIMEOUT_S`, `MAX_PAGE_SIZE`, `MEMPOOL_MAX_SIZE`, ліміти тіл і кадрів) | Пошук у `src/node/config.py`, `body_limit.py`, `connection_manager.py`, `forward.py` | Значення збігаються з кодом |
| 3 | Коди відповідей у сценаріях UC-01, UC-02 | Порівняння з `REPLY_TO_ERROR` і каталогом п. 2.5.4 | Збіг після виправлення AF-01E (`not_primary` замість `mempool_full`) |
| 4 | Розмітка Markdown у `docs/` | `markdownlint-cli2` локально та в GitHub Actions (`.github/workflows/docs-linter.yml`) на кожен Pull Request у `master` | 0 помилок |

**Нові розбіжності, виявлені під час ЛР №7.**

| № | Розбіжність | Рівень | Рішення |
| --- | --- | --- | --- |
| M8 | DTO `RegisterRequest` ігнорує зайві поля (налаштування Pydantic за замовчуванням), а контракт оголошує `additionalProperties: false` | Відставання коду від контракту | Додати `extra="forbid"` у Розділі 3; вплив на безпеку відсутній: усі поля, що впливають на результат, перевіряються |
| M9 | Відповідь `GET /documents/{hash}` не містить відкритого ключа емітента, тож браузер не може незалежно перевірити підпис запису | Прогалина контракту | Рішення перед Епіком 4: додати до відповіді `issuer_public_key` або окремий маршрут реєстру емітентів |
| M10 | Ресурсні ліміти контейнера ([SRS-NFR-INF-04](srs.md#srs-nfr-inf-04): ≤ 1 vCPU, ≤ 512 МіБ) не задано в `docker-compose.yml` | Відставання реалізації | Додати `deploy.resources.limits` до вимірювань продуктивності |
| R-1 | `POST /documents` не автентифікує клієнта; межа довіри — мережа закладу | Прийнятий ризик ([п. 2.4.1](#241-автентифікація-та-керування-ідентичністю)) | **Закрито 2026-12-09 (Епік 3b):** рішенням автора від 2026-12-08 обрано облікові записи емітентів і операторів на вузлі закладу (варіант «d» замість mTLS чи ключа API); SRS п. 6.2 змінено (v1.4) |

**Умови передачі в Розділ 3 (доповнення до таблиці п. 2.8.5).**

| № | Завдання реалізації | Розбіжність | Вимога |
| --- | --- | --- | --- |
| 4 | `extra="forbid"` для `RegisterRequest` | M8 | SRS-NFR-SEC-04 |
| 5 | Ключ емітента у відповіді верифікації | M9 | SRS-FUN-52 |
| 6 | Ресурсні ліміти контейнера | M10 | SRS-NFR-INF-04 |
| 7 | Контроль доступу до видачі | R-1 (закрито, Епік 3b) | SRS п. 6.2, SRS-FUN-71…80 |

## Висновки до розділу 2

Для системи обрано реплікований модульний моноліт: кожен заклад освіти керує одним вузлом-валідатором, а мережа з n ≤ 10 вузлів узгоджує спільний ланцюг консенсусом PBFT або PoW. Вибір обґрунтовано кількісно: шлях верифікації не торкається консенсусу (індекс у пам'яті, O(1)), що відповідає цілі p95 ≤ 200 мс; пряма повнозв'язна сітка без брокера дає 24 повідомлення консенсусу на блок при n = 4, а пакетування до 500 записів у блоці забезпечує ≥ 50 записів/с. Патерни рівня коду (Strategy для консенсусу, порт сховища, Single Writer з атомарною точкою фіксації, єдина точка валідації, Composition Root) усувають конкретні види зв'язності; CQRS, Unit of Work і Singleton свідомо відхилено з поясненням.

Модель даних, контракт API з 6 операцій і 29 кодами помилок, карта з 10 маршрутів і три наскрізні потоки даних узгоджені між собою та з кодом. Сценарії UC-01 і UC-02 описують не лише Happy Path, а й транзакційні межі: підписаний запис не зберігається, доки його не прийняв первинний вузол; повтор після втраченої відповіді не створює дубліката; збій запису на диск не порушує узгодженості стану, а відставання вузла усуває синхронізація. Контур безпеки спирається на криптографічну автентичність (ECDSA P-256 закладів і вузлів), строгу валідацію входів, ліміти ресурсів і повну валідацію кожного блоку. Доступ до видачі з Епіку 3b обмежено обліковими записами персоналу на вузлі закладу (Argon2id, непрозорі Bearer-сесії, блокування входу, локальний журнал аудиту з хеш-ланцюжком), тоді як верифікація залишилася без облікових записів; ризик R-1 закрито.

Архітектуру визнано готовою до реалізації Епіків 4–6 з трасованим відставанням: обмеження частоти запитів (M6), TLS 1.3, ресурсні ліміти контейнера (M10) і розширення контракту верифікації (M9); контроль доступу до видачі (R-1) реалізовано в Епіку 3b. Якість текстів Розділу 2 контролює автоматична перевірка `markdownlint` у GitHub Actions на кожен Pull Request.
