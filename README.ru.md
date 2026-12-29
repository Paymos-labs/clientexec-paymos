# Paymos для Clientexec

[English](README.md) | [简体中文](README.zh-CN.md) | **Русский** | [Español](README.es.md) | [Deutsch](README.de.md) | [Türkçe](README.tr.md)

Официальный платёжный модуль Paymos для **Clientexec** на базе [`paymos/php-sdk`](https://github.com/Paymos-labs/php-sdk).

Принимайте **4 стейблкоина (`USDT`, `USDC`, `USD1`, `DAI`)** и обеспеченный золотом токен **`XAUT`** в 13 основных сетях для приёма платежей (вывод доступен в 11 сетях; NEAR и Sui работают только на приём). После подтверждения перевода в блокчейне модуль заново сверяет счёт по API Paymos и зачисляет оплату в Clientexec через штатный вызов `PluginGateway::paymentAccepted()`.

## Требования

- Clientexec на PHP **8.1, 8.2, 8.3 или 8.4**
- Расширения PHP: `curl`, `hash`, `json`, `mbstring`, `openssl` и `pdo`
- Рабочий адрес Clientexec по **HTTPS** — подключение в один клик отклоняет незашифрованный HTTP
- Аккаунт Paymos с выбранным проектом в личном кабинете

Ставить зависимости через Composer на сервере Clientexec не нужно: готовый релизный архив уже содержит `paymos/php-sdk` (`^1.14`) в каталоге `plugins/gateways/paymos/vendor/paymos/php-sdk/` вместе с `bundle-manifest.json` и подключает свой автозагрузчик с приоритетом, чтобы старая копия SDK в корне хоста его не перекрыла. Тексты интерфейса и панели возвратов поставляются на 6 языках: английском (`en`), русском (`ru`), немецком (`de`), испанском (`es`), турецком (`tr`) и упрощённом китайском (`zh-Hans`).

## Установка и подключение

1. Скачайте свежий архив `paymos-clientexec-vX.Y.Z.zip` со страницы [GitHub Releases](https://github.com/Paymos-labs/clientexec-paymos/releases/latest).
2. Распакуйте его в корень установки Clientexec так, чтобы структура совпала с этой:

   ```text
   plugins/gateways/paymos/
     PluginPaymos.php
     PluginPaymosCallback.php
     callback.php
     src/
     lang/
     vendor/paymos/php-sdk/
   ```

3. Откройте в админке Clientexec **Settings → Plugins → Payment Processors → Paymos**.
4. Выберите нужный проект в кабинете Paymos, нажмите **Подключить Paymos** в настройках модуля и подтвердите привязку во вкладке Paymos.

Все мерчанты скачивают один и тот же архив без зашитых ключей и секретов. Одно подтверждение сразу настраивает обе среды — **Песочницу** (`sandbox`) и **Рабочий режим** (`live`) — и регистрирует подписанный обработчик вебхуков:

```text
https://<ваш-домен-clientexec>/plugins/gateways/paymos/callback.php
```

После подключения в настройках остаются только **Signup Name**, переключатель **Режим** (`Sandbox` или `Live`) и статус подключения в один клик. Ручных полей для API-ключа, API-секрета, ID проекта или секрета вебхука здесь нет.

## Шифрованное хранение ключей

Выданные ключи для обеих сред и временное состояние привязки шифруются в конверте **AES-256-GCM** (`Paymos\Plugin\AesGcmEnvelope`) ключом шифрования вашей установки Clientexec (`INSTALLED_ENCRYPTION_KEY`, `NE_Settings` или `config.php`) и хранятся в таблице `paymos_clientexec_settings`. Секреты вырезаются из логов, отладочного вывода (`__debugInfo`) и HTTP-ответов.

## Оплата, вебхуки и сверка

- **Отказоустойчивый чекаут (`singlepayment`):** перед запросом `POST /v1/invoices` модуль сохраняет черновик в статусе `creating`, нормализует позиции счёта через `InvoicePresentation::normalizeProducts()` и при обрыве связи повторяет запрос с тем же набором полей без создания дублей.
- **Безопасная замена счёта:** если изменилась сумма, валюта, режим или проект, либо истёк срок старого инвойса Paymos, модуль сначала закрывает прошлый счёт через `InvoiceReplacement::close()`, прежде чем выпустить новый.
- **Подписанные вебхуки (`PluginPaymosCallback` и `callback.php`):**
  - Проверяют заголовок `X-Webhook-Signature` одновременно для Sandbox и Live через `MultiEnvironmentWebhookVerifier` (HMAC-SHA256 за постоянное время, ротация двух `v1=`, окно 300 секунд) с атомарной дедупликацией в `paymos_clientexec_webhook_events` (`200` на повторный дубль, `409` при параллельной доставке, `401` при неверной или устаревшей подписи).
  - Изолируют среды через `EnvironmentGuard`: тестовый вебхук в рабочем режиме фиксирует заметку для ручной проверки и не оплачивает счёт.
  - Проводят обратную проверку финальных событий запросом `GET /v1/invoices/{id}` (`InvoiceReverseVerifier`), сверяют суммы через `AmountGuard`, вызывают `PluginGateway::paymentAccepted()` строго один раз, а `invoice.paid_late` записывают только как идемпотентную заметку без повторного открытия счёта.
- **Фоновая сверка (`runScheduledReconciliation`):** работает с интервалом не чаще раза в 600 секунд (допуск 30 секунд), проверяет до 50 неоплаченных счетов за последние 24 часа и синхронизирует незавершённые возвраты.

## Асинхронные возвраты

Модуль поддерживает полные возвраты (`full`) и возврат переплаты (`overpayment` для `paid_over`) через `POST /v1/refunds`. Сумму рассчитывает сервер Paymos, а деньги уходят строго на проверенный адрес `first_sender` первого подтверждённого депозита:

- Неуправляемые поля (`address`, `destination_address`, `network`, `parts`, `crypto_amount`, `recipient`, `wallet`) и произвольные частичные суммы отклоняются ещё до запроса к API.
- `PluginPaymos::credit()` никогда не списывает счёт в Clientexec заранее, пока возврат находится в статусе `created`, `processing` или `unknown`. Когда Paymos подтверждает `completed` (по подписанному вебхуку `withdrawal.completed` или при плановой сверке), `RefundAdapter::applyCompleted()` один раз вызывает `PluginGateway::PaymentRefunded()` для полного возврата или добавляет заметку при возврате переплаты, оставляя счёт оплаченным.
- Возвраты, созданные напрямую в кабинете Paymos, обнаруживаются через `RefundDiscovery` и перед локальной проекцией проходят проверку по всем 4 условиям кросс-средовой изоляции.

## Тестирование

```bash
# Запуск тестов (PHP 8.1-8.4) с локальным или клонированным paymos/php-sdk
PAYMOS_SDK_SRC=/path/to/php-sdk/src php tests/run.php

# Проверка composer.json
composer validate --strict
```

## Ссылки и лицензия

- [Документация](https://paymos.io/ru/docs/overview)
- [Исходный код и задачи](https://github.com/Paymos-labs/clientexec-paymos)
- [История изменений](CHANGELOG.md)
- [Политика безопасности](SECURITY.md)
- [Поддержка](mailto:support@paymos.io)
- Лицензия: [MIT](LICENSE) — © 2026 Paymos Labs
