# Paymos para Clientexec

[English](README.md) | [简体中文](README.zh-CN.md) | [Русский](README.ru.md) | **Español** | [Deutsch](README.de.md) | [Türkçe](README.tr.md)

Plugin oficial de pasarela de pagos cripto con custodia de Paymos para **Clientexec**, desarrollado sobre [`paymos/php-sdk`](https://github.com/Paymos-labs/php-sdk).

Acepta **4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`)** y **`XAUT`** respaldado por oro en 13 redes principales de depósito (11 redes para retiros; NEAR y Sui admiten solo depósitos). Cuando se confirma la transferencia en cadena, el plugin verifica la factura directamente contra la API de Paymos y liquida el cobro en Clientexec mediante `PluginGateway::paymentAccepted()`.

## Requisitos

- Clientexec con PHP **8.1, 8.2, 8.3 o 8.4**
- Extensiones de PHP: `curl`, `hash`, `json`, `mbstring`, `openssl` y `pdo`
- URL de Clientexec con **HTTPS** — la conexión en un clic rechaza orígenes HTTP sin cifrar
- Cuenta de Paymos con el proyecto destino seleccionado en el panel de Paymos

No hace falta ejecutar Composer en el servidor de Clientexec: el archivo de lanzamiento incluye `paymos/php-sdk` (`^1.14`) en `plugins/gateways/paymos/vendor/paymos/php-sdk/` junto con `bundle-manifest.json` y antepone su propio cargador automático. La interfaz y los mensajes están traducidos a 6 idiomas: inglés (`en`), ruso (`ru`), alemán (`de`), español (`es`), turco (`tr`) y chino simplificado (`zh-Hans`).

## Instalación y conexión

1. Descarga el paquete más reciente `paymos-clientexec-vX.Y.Z.zip` desde [GitHub Releases](https://github.com/Paymos-labs/clientexec-paymos/releases/latest).
2. Extrae el archivo en el directorio raíz de tu instalación de Clientexec:

   ```text
   plugins/gateways/paymos/
     PluginPaymos.php
     PluginPaymosCallback.php
     callback.php
     src/
     lang/
     vendor/paymos/php-sdk/
   ```

3. En el panel de Clientexec, abre **Settings → Plugins → Payment Processors → Paymos**.
4. Selecciona el proyecto en el panel de Paymos, haz clic en **Conectar Paymos** en los ajustes del procesador y aprueba la instalación.

Todos los comercios descargan exactamente el mismo paquete sin claves incrustadas. Una sola aprobación aprovisiona **Sandbox** y **Producción** (`live`) de forma atómica y registra el webhook firmado:

```text
https://<tu-dominio-clientexec>/plugins/gateways/paymos/callback.php
```

Tras conectar, los ajustes muestran solo **Signup Name**, **Modo** (`Sandbox` o `Producción`) y el estado de **Conexión en un clic** — sin campos manuales para claves API, secretos, ID de proyecto ni secreto de webhook.

## Almacenamiento cifrado de credenciales

Las credenciales de Sandbox y Producción y el estado temporal de conexión se cifran en sobres autenticados **AES-256-GCM** (`Paymos\Plugin\AesGcmEnvelope`) usando la clave de cifrado de Clientexec (`INSTALLED_ENCRYPTION_KEY`, `NE_Settings` o `config.php`) dentro de `paymos_clientexec_settings`. Los secretos se ocultan en registros, `__debugInfo()` y respuestas HTTP.

## Pago, webhooks y conciliación

- **Checkout tolerante a fallos (`singlepayment`):** guarda un intento `creating` antes de enviar `POST /v1/invoices`, normaliza las líneas mediante `InvoicePresentation::normalizeProducts()` y repite la misma carga si se pierde la respuesta HTTP.
- **Reemplazo seguro:** cuando cambian el importe, la divisa, el modo o el proyecto —o expira la factura anterior—, el plugin cierra primero la factura previa con `InvoiceReplacement::close()`.
- **Webhooks firmados (`PluginPaymosCallback` y `callback.php`):**
  - Verifican `X-Webhook-Signature` en Sandbox y Producción con `MultiEnvironmentWebhookVerifier` (HMAC-SHA256 en tiempo constante, doble `v1=` en rotación, ventana de 300 segundos) y deduplicación atómica en `paymos_clientexec_webhook_events` (`200` en duplicados, `409` en entregas concurrentes, `401` si la firma falla).
  - Mantienen aislamiento estricto de entorno mediante `EnvironmentGuard` (los eventos de otro entorno registran una nota de revisión manual sin acreditar la factura).
  - Verifican en vivo los eventos finales mediante `GET /v1/invoices/{id}` (`InvoiceReverseVerifier`), validan importes con `AmountGuard`, invocan `paymentAccepted()` como máximo una vez y registran `invoice.paid_late` solo como nota idempotente.
- **Conciliación programada (`runScheduledReconciliation`):** limitada a una ejecución cada 600 segundos (margen de 30 segundos), revisa hasta 50 facturas impagadas de las últimas 24 horas y concilia reembolsos pendientes.

## Reembolsos asíncronos seguros

Admite reembolsos calculados por el servidor en modos `full` y `overpayment` (`paid_over`) mediante `POST /v1/refunds`, devolviendo los fondos únicamente al `first_sender` verificado del depósito inicial:

- Rechaza campos no gestionados (`address`, `destination_address`, `network`, `parts`, `crypto_amount`, `recipient`, `wallet`) y montos parciales arbitrarios antes de llamar a la API.
- `PluginPaymos::credit()` nunca marca la factura como reembolsada mientras el reembolso siga en `created`, `processing` o `unknown`. Solo al confirmarse `completed` (por webhook firmado `withdrawal.completed` o conciliación), `RefundAdapter::applyCompleted()` registra el reembolso `full` una sola vez con `PluginGateway::PaymentRefunded()` o guarda una nota para `overpayment` manteniendo la factura pagada.
- Detecta reembolsos creados en el panel de Paymos mediante `RefundDiscovery` aplicando las 4 condiciones de aislamiento entre entornos antes de proyectarlos localmente.

## Pruebas

```bash
PAYMOS_SDK_SRC=/path/to/php-sdk/src php tests/run.php
composer validate --strict
```

## Enlaces y licencia

- [Documentación](https://paymos.io/es/docs/overview)
- [Código fuente e incidencias](https://github.com/Paymos-labs/clientexec-paymos)
- [Registro de cambios](CHANGELOG.md)
- [Política de seguridad](SECURITY.md)
- [Soporte](mailto:support@paymos.io)
- Licencia: [MIT](LICENSE) — © 2026 Paymos Labs
