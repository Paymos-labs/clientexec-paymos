# Clientexec için Paymos

[English](README.md) | [简体中文](README.zh-CN.md) | [Русский](README.ru.md) | [Español](README.es.md) | [Deutsch](README.de.md) | **Türkçe**

[`paymos/php-sdk`](https://github.com/Paymos-labs/php-sdk) üzerine kurulu, **Clientexec** için resmi Paymos saklamalı kripto ödeme ağ geçidi eklentisi.

13 ana ağda yatırma desteğiyle **4 sabit coin (`USDT`, `USDC`, `USD1`, `DAI`)** ve altın destekli **`XAUT`** kabul edin (çekimler 11 ağda desteklenir; NEAR ve Sui yalnızca yatırma içindir). Zincir üstü ödeme onaylandığında eklenti faturayı Paymos API üzerinden canlı doğrular ve Clientexec faturasını `PluginGateway::paymentAccepted()` ile otomatik kapatır.

## Gereksinimler

- PHP **8.1, 8.2, 8.3 veya 8.4** çalıştıran Clientexec
- PHP eklentileri: `curl`, `hash`, `json`, `mbstring`, `openssl` ve `pdo`
- **HTTPS** kullanan bir Clientexec adresi — Tek Tıkla Bağlantı düz HTTP adreslerini reddeder
- Paymos panelinde hedef projenin seçili olduğu bir Paymos hesabı

Clientexec sunucusunda Composer çalıştırmanız gerekmez: her sürüm arşivi `paymos/php-sdk` (`^1.14`) paketini `bundle-manifest.json` ile birlikte `plugins/gateways/paymos/vendor/paymos/php-sdk/` dizininde taşır ve kendi otomatik yükleyicisini öncelikli kaydeder. Yönetim ve ödeme metinleri 6 dilde gelir: İngilizce (`en`), Rusça (`ru`), Almanca (`de`), İspanyolca (`es`), Türkçe (`tr`) ve Basitleştirilmiş Çince (`zh-Hans`).

## Kurulum ve bağlantı

1. En güncel `paymos-clientexec-vX.Y.Z.zip` paketini [GitHub Releases](https://github.com/Paymos-labs/clientexec-paymos/releases/latest) sayfasından indirin.
2. Arşivi Clientexec kök dizinine şu yapıyı oluşturacak şekilde çıkarın:

   ```text
   plugins/gateways/paymos/
     PluginPaymos.php
     PluginPaymosCallback.php
     callback.php
     src/
     lang/
     vendor/paymos/php-sdk/
   ```

3. Clientexec yönetim panelinde **Settings → Plugins → Payment Processors → Paymos** bölümünü açın.
4. Paymos panelinde projenizi seçin, ardından ağ geçidi ayarlarından **Paymos’u bağla** düğmesine tıklayıp bu Clientexec kurulumunu onaylayın.

Tüm işyerleri içinde gömülü anahtar veya sır bulunmayan aynı paketi indirir. Tek onay hem **Sandbox** hem **Canlı** (`live`) ortamını atomik olarak yapılandırır ve imzalı webhook adresini kaydeder:

```text
https://<clientexec-alan-adiniz>/plugins/gateways/paymos/callback.php
```

Bağlantıdan sonra ayarlarda yalnızca **Signup Name**, **Mod** (`Sandbox` veya `Canlı`) ve **Tek tıkla bağlantı** durumu yer alır — elle girilen API anahtarı, API sırrı, proje kimliği veya webhook sırrı alanı bulunmaz.

## Şifreli kimlik bilgisi saklama

Sandbox ve Canlı kimlik bilgileri ile geçici bağlantı durumu, Clientexec şifreleme anahtarı (`INSTALLED_ENCRYPTION_KEY`, `NE_Settings` veya `config.php`) kullanılarak doğrulanmış **AES-256-GCM** zarflarında (`Paymos\Plugin\AesGcmEnvelope`) şifrelenir ve `paymos_clientexec_settings` tablosunda tutulur. Sırlar günlüklerden, `__debugInfo()` çıktısından ve HTTP yanıtlarından temizlenir.

## Ödeme, webhook ve mutabakat

- **Kesintiye dayanıklı ödeme (`singlepayment`):** `POST /v1/invoices` çağrısından önce `creating` kaydını saklar, fatura kalemlerini `InvoicePresentation::normalizeProducts()` ile doğrular ve yanıt kaybolursa aynı isteği güvenle yineler.
- **Güvenli fatura yenileme:** Tutar, para birimi, mod veya proje değiştiğinde ya da önceki fatura süresi dolduğunda, yeni fatura üretilmeden önce eski fatura `InvoiceReplacement::close()` ile kapatılır.
- **İmzalı webhook’lar (`PluginPaymosCallback` ve `callback.php`):**
  - `X-Webhook-Signature` başlığını Sandbox ve Canlı için `MultiEnvironmentWebhookVerifier` ile doğrular (sabit zamanlı HMAC-SHA256, anahtar değişiminde çift `v1=`, 300 saniye pencere) ve `paymos_clientexec_webhook_events` tablosunda atomik tekilleştirme uygular (`200` yinelenen olay, `409` eşzamanlı işlem, `401` geçersiz imza).
  - `EnvironmentGuard` ile ortam izolasyonu sağlar (farklı ortamdaki olaylar faturayı ödemez, yalnızca inceleme notu ekler).
  - Sonuçlanan olayları `GET /v1/invoices/{id}` (`InvoiceReverseVerifier`) ve `AmountGuard` ile doğrular, `paymentAccepted()` çağrısını en fazla bir kez yapar ve `invoice.paid_late` olayını yalnızca not olarak işler.
- **Zamanlanmış mutabakat (`runScheduledReconciliation`):** En fazla 600 saniyede bir (30 saniye esneklik) çalışarak son 24 saatteki en fazla 50 ödenmemiş faturayı ve bekleyen iadeleri eşitler.

## Eşzamansız güvenli iadeler

Sunucu tarafından hesaplanan `full` ve `overpayment` (`paid_over`) iadelerini `POST /v1/refunds` üzerinden yalnızca ilk onaylı ödemenin doğrulanmış `first_sender` adresine gönderir:

- Yönetilmeyen alanlar (`address`, `destination_address`, `network`, `parts`, `crypto_amount`, `recipient`, `wallet`) ve rastgele kısmi tutarlar API çağrısından önce reddedilir.
- `PluginPaymos::credit()` iade durumu `created`, `processing` veya `unknown` iken Clientexec faturasını asla erken iade edilmiş saymaz. Paymos `completed` durumunu doğruladığında (`withdrawal.completed` webhook’u veya zamanlanmış mutabakat ile) `RefundAdapter::applyCompleted()` tam iade için `PluginGateway::PaymentRefunded()` çağrısını bir kez çalıştırır; fazla ödeme iadesinde fatura ödenmiş kalarak yalnızca not eklenir.
- Paymos panelinden başlatılan iadeler `RefundDiscovery` ile bulunur ve yerel işleme öncesinde 4 ortam izolasyonu koşuluyla doğrulanır.

## Testler

```bash
PAYMOS_SDK_SRC=/path/to/php-sdk/src php tests/run.php
composer validate --strict
```

## Bağlantılar ve Lisans

- [Belgeler](https://paymos.io/tr/docs/overview)
- [Kaynak Kodu ve Sorunlar](https://github.com/Paymos-labs/clientexec-paymos)
- [Değişiklik Günlüğü](CHANGELOG.md)
- [Güvenlik Politikası](SECURITY.md)
- [Destek](mailto:support@paymos.io)
- Lisans: [MIT](LICENSE) — © 2026 Paymos Labs
