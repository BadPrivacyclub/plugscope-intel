# Contributing / Как помочь

[English](#english) · [Русский](#русский)

## English

### Ways to help

- **Report indicators** with the "Report indicators" issue form. PlugScope's "Suggest indicators" button in a report
  prepares the text for you; nothing is sent automatically.
- **Report a false positive** with the "False positive" form.
- **Open a pull request** that edits the source files below. Every pull request is checked automatically
  (`Validate` workflow) and shows what it adds or removes compared with the published database.

### Source files

| File | Content |
|------|---------|
| `campaigns/<id>.yml` | One campaign: names and descriptions in English and Russian, severity, dates, techniques and its indicators |
| `hashes/plugins.csv` | SHA-256 of plugin files with a verdict (`dangerous` or `suspicious`) and the campaign |
| `allowlist.yml` | Plugins confirmed clean and hosts that are not unusual destinations (maintainer review) |
| `rules/*.yaml` | Extra PlugScope rules, ids start with `intel_` (maintainer review) |

An indicator is a mapping:

```yaml
- {type: domain, value: evil.example, role: c2, confidence: high, status: active, first_seen: 2026-12-01, note: "..."}
```

- `type`: `domain`, `ip`, `url`, `url_path`, `token`, `string`, `github_account`, `gdoc_id`, `telegram_channel`,
  `file_path`, `sha256`
- `role`: `c2`, `dead_drop`, `payload_host`, `license_server`, `token`, `artifact`, `marker`, `stage`, `exfiltration`
- `confidence`: `high`, `medium`, `low`; `status`: `active`, `inactive`, `sinkholed`, `unknown`

### Rules for entries

- Only indicators seen in a real sample. Say where in the pull request.
- No data of victims: phone numbers, user IDs, usernames, messages. The check rejects phone numbers.
- Shared services (GitHub, Telegram, Google Docs, Pastebin) are never listed as bare hosts: use a URL with a specific
  path, a `github_account`, a `gdoc_id` or a `telegram_channel`.
- IP addresses get reused. Mark them `medium` unless the traffic proves more, and set `last_seen`.
- Authors are described as "seen in", not accused.

### Local check

```bash
pip install pyyaml cryptography
python tools/intel.py check
python tools/intel.py build --out dist
```

Publishing happens only from `main`: the `Publish` workflow signs the database with the maintainers' key and releases
it. Pull requests never see the key.

## Русский

### Как помочь

- **Сообщить об индикаторах** через форму issue "Report indicators". Кнопка «Предложить индикаторы» в отчете PlugScope
  готовит текст за вас; автоматически ничего не отправляется.
- **Сообщить о ложном срабатывании** через форму "False positive".
- **Открыть pull request** с правками файлов ниже. Каждый PR проверяется автоматически (workflow `Validate`) и
  показывает, что он добавляет и убирает относительно опубликованной базы.

### Файлы

| Файл | Содержимое |
|------|------------|
| `campaigns/<id>.yml` | Одна кампания: названия и описания на английском и русском, уровень, даты, техники и ее индикаторы |
| `hashes/plugins.csv` | SHA-256 файлов плагинов с вердиктом (`dangerous` или `suspicious`) и кампанией |
| `allowlist.yml` | Подтвержденно чистые плагины и хосты, которые не считаются необычными (проверка мейнтейнера) |
| `rules/*.yaml` | Дополнительные правила PlugScope, id начинается с `intel_` (проверка мейнтейнера) |

Поля индикатора описаны в английской части выше.

### Правила

- Только индикаторы, найденные в реальном образце. Укажите в PR, где именно.
- Никаких данных жертв: телефонов, ID, юзернеймов, сообщений. Проверка отклоняет номера телефонов.
- Общие сервисы (GitHub, Telegram, Google Docs, Pastebin) не указываются целиком: только URL с конкретным путем,
  `github_account`, `gdoc_id` или `telegram_channel`.
- IP-адреса переиспользуются. Ставьте `medium`, если трафик не доказывает большего, и заполняйте `last_seen`.
- Авторы описываются как «встречено в», без обвинений.

Публикация идет только из `main`: workflow `Publish` подписывает базу ключом мейнтейнеров и выпускает релиз. Pull request
ключа не видит.
