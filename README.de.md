# Paymos für Clientexec

[English](README.md) | [简体中文](README.zh-CN.md) | [Русский](README.ru.md) | [Español](README.es.md) | **Deutsch** | [Türkçe](README.tr.md)

Offizielles Paymos-Zahlungs-Plugin für **Clientexec** auf Basis von [`paymos/php-sdk`](https://github.com/Paymos-labs/php-sdk).

Akzeptieren Sie **4 Stablecoins (`USDT`, `USDC`, `USD1`, `DAI`)** sowie das goldgedeckte Token **`XAUT`** über 13 Mainnet-Einzahlungsnetzwerke (11 Netzwerke für Auszahlungen; NEAR und Sui unterstützen nur Einzahlungen). Sobald eine On-Chain-Zahlung bestätigt ist, prüft das Plugin die Rechnung live über die Paymos-API und bucht die Zahlung nativ über `PluginGateway::paymentAccepted()` in Clientexec.

## Voraussetzungen

- Clientexec mit PHP **8.1, 8.2, 8.3 oder 8.4**
- PHP-Erweiterungen: `curl`, `hash`, `json`, `mbstring`, `openssl` und `pdo`
- Eine **HTTPS**-URL für Clientexec — unverschlüsselte HTTP-Adressen werden bei der Ein-Klick-Verbindung abgelehnt
- Ein Paymos-Konto mit ausgewähltem Zielprojekt im Paymos-Dashboard

Auf dem Clientexec-Server ist kein Composer erforderlich: Jedes Release-Archiv enthält `paymos/php-sdk` (`^1.14`) unter `plugins/gateways/paymos/vendor/paymos/php-sdk/` samt `bundle-manifest.json` und registriert seinen eigenen Autoloader mit Vorrang. Oberflächen- und Checkout-Texte liegen in 6 Sprachen vor: Englisch (`en`), Russisch (`ru`), Deutsch (`de`), Spanisch (`es`), Türkisch (`tr`) und vereinfachtem Chinesisch (`zh-Hans`).

## Installation und Verbindung

1. Laden Sie das aktuelle Paket `paymos-clientexec-vX.Y.Z.zip` unter [GitHub Releases](https://github.com/Paymos-labs/clientexec-paymos/releases/latest) herunter.
2. Entpacken Sie das Archiv in das Stammverzeichnis Ihrer Clientexec-Installation:

   ```text
   plugins/gateways/paymos/
     PluginPaymos.php
     PluginPaymosCallback.php
     callback.php
     src/
     lang/
     vendor/paymos/php-sdk/
   ```

3. Öffnen Sie in Clientexec **Settings → Plugins → Payment Processors → Paymos**.
4. Wählen Sie das gewünschte Projekt im Paymos-Dashboard, klicken Sie in den Gateway-Einstellungen auf **Paymos verbinden** und bestätigen Sie diese Clientexec-Installation.

Alle Händler verwenden dasselbe Paket ohne eingebettete Geheimnisse. Eine einzige Freigabe richtet **Sandbox** und **Live** atomar ein und registriert den signierten Webhook-Endpunkt:

```text
https://<ihre-clientexec-domain>/plugins/gateways/paymos/callback.php
```

Nach dem Verbinden stehen nur **Signup Name**, **Modus** (`Sandbox` oder `Live`) und der Bereich **Ein-Klick-Verbindung** zur Verfügung — es gibt keine manuellen Felder für API-Schlüssel, API-Secret, Projekt-ID oder Webhook-Secret.

## Verschlüsselte Speicherung

Zugangsdaten für Sandbox und Live sowie der temporäre Verbindungsstatus werden mit **AES-256-GCM** (`Paymos\Plugin\AesGcmEnvelope`) anhand des Clientexec-Schlüssels (`INSTALLED_ENCRYPTION_KEY`, `NE_Settings` oder `config.php`) verschlüsselt in `paymos_clientexec_settings` abgelegt. Geheimnisse werden aus Protokollen, `__debugInfo()` und HTTP-Antworten entfernt.

## Checkout, Webhooks und Abgleich

- **Ausfallsicherer Checkout (`singlepayment`):** Speichert vor `POST /v1/invoices` einen `creating`-Entwurf, normalisiert Positionen über `InvoicePresentation::normalizeProducts()` und wiederholt bei Verbindungsabbruch exakt dieselbe Anfrage.
- **Sicherer Rechnungsersatz:** Ändern sich Betrag, Währung, Modus oder Projekt oder läuft eine vorherige Rechnung ab, schließt das Gateway diese zunächst über `InvoiceReplacement::close()`.
- **Signierte Webhooks (`PluginPaymosCallback` & `callback.php`):**
  - Verifiziert `X-Webhook-Signature` für Sandbox und Live über `MultiEnvironmentWebhookVerifier` (konstante HMAC-SHA256-Prüfung, doppeltes `v1=` bei Rotation, 300-Sekunden-Fenster) samt atomarer Deduplizierung in `paymos_clientexec_webhook_events` (`200` bei Duplikaten, `409` bei paralleler Verarbeitung, `401` bei ungültiger Signatur).
  - Trennt Sandbox und Live strikt über `EnvironmentGuard` (umgebungsfremde Ereignisse erzeugen eine Prüfnotiz ohne Zahlungsbuchung).
  - Führt bei finalen Ereignissen eine Live-Gegenprüfung (`GET /v1/invoices/{id}` via `InvoiceReverseVerifier`) sowie eine Betragsprüfung (`AmountGuard`) durch, ruft `paymentAccepted()` höchstens einmal auf und protokolliert `invoice.paid_late` ausschließlich als Notiz.
- **Geplanter Abgleich (`runScheduledReconciliation`):** Alle 600 Sekunden (30 Sekunden Jitter) werden bis zu 50 offene Paymos-Rechnungen der letzten 24 Stunden sowie ausstehende Erstattungen abgeglichen.

## Asynchron sichere Erstattungen

Unterstützt serverseitig berechnete `full`- und `overpayment`-Erstattungen (`paid_over`) über `POST /v1/refunds` ausschließlich an den verifizierten `first_sender` der ursprünglichen Einzahlung:

- Unverwaltete Felder (`address`, `destination_address`, `network`, `parts`, `crypto_amount`, `recipient`, `wallet`) und beliebige Teilbeträge werden vor jedem API-Aufruf abgelehnt.
- `PluginPaymos::credit()` verbucht in Clientexec niemals vorzeitig eine Erstattung, solange der Status `created`, `processing` oder `unknown` lautet. Erst nach bestätigtem `completed` überträgt `RefundAdapter::applyCompleted()` die Erstattung einmalig über `PluginGateway::PaymentRefunded()` (bei `overpayment` nur per Notiz; die Rechnung bleibt bezahlt).
- Im Paymos-Dashboard ausgelöste Erstattungen werden per `RefundDiscovery` erkannt und vor einer lokalen Buchung nach allen 4 Umgebungs-Isolationsregeln geprüft.

## Tests

```bash
PAYMOS_SDK_SRC=/path/to/php-sdk/src php tests/run.php
composer validate --strict
```

## Links und Lizenz

- [Dokumentation](https://paymos.io/de/docs/overview)
- [Quellcode & Issues](https://github.com/Paymos-labs/clientexec-paymos)
- [Änderungsprotokoll](CHANGELOG.md)
- [Sicherheitsrichtlinie](SECURITY.md)
- [Support](mailto:support@paymos.io)
- Lizenz: [MIT](LICENSE) — © 2026 Paymos Labs
