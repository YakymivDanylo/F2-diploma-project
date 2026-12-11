# Репозиторій артефактів

База для майбутнього ведення розділів пояснювальної записки, наукових статей та звітів інструментального аудиту.

## Пояснювальна записка (розділи)

- [ ] Вступ / актуальність
- [ ] Огляд існуючих рішень (Blockcerts та ін.)
- [ ] Розділ 1 — аналіз предметної області
- [x] Розділ 2 — архітектура та проєктування (ЛР №5–7: [[../docs/2_design]]; моноліт Розділів 1–2 — `docs/export/F2_Diploma_Chapters_1-2_Yakymiv.docx`, [Google Docs](https://docs.google.com/document/d/1I_uXXkEFQvE7Gs4UVkPDC1kEI38rBRx7siRE9ElZsNY/edit?usp=sharing); Docs Quality Gate — `.github/workflows/docs-linter.yml`, успішний запуск: https://github.com/YakymivDanylo/F2-diploma-project/actions/runs/47811070804)
- [ ] Розділ 3 — реалізація (розпочато: підрозділ «Облікові записи емітентів і операторів (Епік 3b)» — [[../docs/3_implementation]])
- [ ] Розділ 4 — дослідження консенсус-алгоритмів
- [ ] Розділ 5 — тестування на атаки
- [ ] Висновки

## Проєктні артефакти Епіку 3b (облікові записи емітентів і операторів, 2026-12-08 – 2026-12-09)

- Вимоги: `docs/PRD.md` §3b (v2.4), `docs/srs.md` п. 3.7, SRS-FUN-71…80, SRS-NFR-SEC-10…13 (v1.4.0).
- Сценарії: `docs/use-cases/issuer_operator_accounts_use_cases.md` (UC-AC-1…25).
- Тестові випадки: `docs/qa/issuer_operator_accounts_test_cases.md` (462 TC-AC).
- Архітектурний огляд: `docs/research/epic3b_accounts_architecture_review.md` (PASS WITH CHANGES).
- План: `docs/IMPLEMENTATION_PLAN.md`, розділ «Epic 3b» (Slices 3b-1…3b-9, D3b).
- Контракт API: `docs/api/openapi.yaml` 1.1.0 (схема `bearerAuth`, `/auth/*`, `/admin/*`).
- Діаграма прецедентів: `docs/uml/use-case-diagram.png` (9 прецедентів-цілей акторів, з них UC-07…UC-09 — Епік 3b; актор «Оператор вузла»; перебудовано 2026-12-11 за зауваженням викладача).
- Код: `src/node/accounts/`, `src/node/api/{security,auth,admin}.py`; тести `tests/node/test_{accounts,auth,admin}_*.py`, `tests/node/test_documents_auth.py` (697 тестів).

## Наукові статті / тези

- (заповнюється протягом року)

## Звіти інструментального аудиту

- (заповнюється протягом року — SonarQube, тести навантаження тощо)

Пов'язано: [[00-Dashboard]]
