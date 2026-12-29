# Clientexec 版 Paymos 支付插件

[English](README.md) | **简体中文** | [Русский](README.ru.md) | [Español](README.es.md) | [Deutsch](README.de.md) | [Türkçe](README.tr.md)

基于 [`paymos/php-sdk`](https://github.com/Paymos-labs/php-sdk) 构建的 **Clientexec** 官方 Paymos 托管加密货币支付网关插件。

支持在 13 条主网收款网络上接收 **4 种稳定币（`USDT`、`USDC`、`USD1`、`DAI`）** 以及黄金锚定资产 **`XAUT`**（提现支持 11 条网络；NEAR 和 Sui 仅支持收款）。链上入款确认后，插件通过 Paymos API 实时反向核验，并调用原生 `PluginGateway::paymentAccepted()` 完成 Clientexec 账单结算。

## 环境要求

- 运行 PHP **8.1、8.2、8.3 或 8.4** 的 Clientexec
- PHP 扩展：`curl`、`hash`、`json`、`mbstring`、`openssl`、`pdo`
- 使用 **HTTPS** 的 Clientexec 访问地址——一键连接会拒绝纯 HTTP 地址
- 拥有 Paymos 账号并在 Paymos 控制台选定目标项目

无需在 Clientexec 服务器上运行 Composer：每个发布压缩包都在 `plugins/gateways/paymos/vendor/paymos/php-sdk/` 中内置了 `paymos/php-sdk`（`^1.14`）及 `bundle-manifest.json`，并优先注册自带的自动加载器，避免宿主机旧版 SDK 覆盖。后台与结账文案提供 6 种语言：英语（`en`）、俄语（`ru`）、德语（`de`）、西班牙语（`es`）、土耳其语（`tr`）和简体中文（`zh-Hans`）。

## 安装与一键连接

1. 从 [GitHub Releases](https://github.com/Paymos-labs/clientexec-paymos/releases/latest) 下载最新的 `paymos-clientexec-vX.Y.Z.zip` 发布包。
2. 将压缩包解压到 Clientexec 根目录，确保目录结构如下：

   ```text
   plugins/gateways/paymos/
     PluginPaymos.php
     PluginPaymosCallback.php
     callback.php
     src/
     lang/
     vendor/paymos/php-sdk/
   ```

3. 在 Clientexec 后台打开 **Settings → Plugins → Payment Processors → Paymos**。
4. 在 Paymos 控制台选择目标项目，然后点击支付处理器设置中的 **连接 Paymos** 并在授权页面批准此 Clientexec 安装。

所有商户下载的都是同一份不含内置密钥的安装包。一次授权即可原子化配置 **沙盒**（`sandbox`）和 **正式模式**（`live`），并自动注册签名 Webhook 地址：

```text
https://<你的-clientexec-域名>/plugins/gateways/paymos/callback.php
```

连接完成后，设置页面仅展示 **Signup Name**、**模式**（`Sandbox` 或 `Live`）以及 **一键连接** 状态，不提供任何手动输入 API Key、API Secret、项目 ID 或 Webhook Secret 的字段。

## 加密凭据存储

沙盒与正式环境的密钥以及临时设备授权状态均使用 **AES-256-GCM**（`Paymos\Plugin\AesGcmEnvelope`）加密封装，密钥取自 Clientexec 加密密钥（`INSTALLED_ENCRYPTION_KEY`、`NE_Settings` 或 `config.php`），存储在 `paymos_clientexec_settings` 表中。所有密钥均从日志、`__debugInfo()` 和 HTTP 响应中自动脱敏。

## 结账、Webhook 与对账

- **容错结账（`singlepayment`）：** 在发送 `POST /v1/invoices` 前先持久化 `creating` 意图，通过 `InvoicePresentation::normalizeProducts()` 校验商品明细；若响应丢失则以完全一致的载荷重放，不会生成重复账单。
- **失效关闭替换：** 当金额、币种、模式或项目发生变化，或旧账单过期时，先通过 `InvoiceReplacement::close()` 关闭原账单再创建新账单。
- **多环境签名 Webhook（`PluginPaymosCallback` 与 `callback.php`）：**
  - 通过 `MultiEnvironmentWebhookVerifier` 同时校验沙盒与正式环境的 `X-Webhook-Signature`（恒定时间 HMAC-SHA256、密钥轮换期双 `v1=`、300 秒时间窗），并在 `paymos_clientexec_webhook_events` 中执行带归属保护的原子去重（已提交重复返回 `200`，并发处理中返回 `409`，签名无效或过期返回 `401`）。
  - 通过 `EnvironmentGuard` 严格隔离环境：非当前环境的事件仅写入幂等人工核查备注，绝不结算账单。
  - 终态事件必须经过 `GET /v1/invoices/{id}` 反向核验（`InvoiceReverseVerifier`）与 `AmountGuard` 金额三方比对，最多调用一次 `paymentAccepted()`；`invoice.paid_late` 仅记录幂等备注，不重新打开账单。
- **定时对账（`runScheduledReconciliation`）：** 600 秒节流（含 30 秒抖动），每次扫描过去 24 小时内最多 50 笔未付 Paymos 账单并同步待处理退款。

## 异步安全退款

支持通过 `POST /v1/refunds` 发起由服务端计算的 `full`（全额）与 `overpayment`（`paid_over` 多付）退款，资金仅退回原始入款经验证的 `first_sender` 地址：

- 在发出任何 API 请求前拒绝未受管字段（`address`、`destination_address`、`network`、`parts`、`crypto_amount`、`recipient`、`wallet`）以及任意部分金额。
- 当 Paymos 退款处于 `created`、`processing` 或 `unknown` 时，`PluginPaymos::credit()` 绝不会提前把 Clientexec 账单记为已退款。只有在确认 `completed`（经签名 `withdrawal.completed` Webhook 或定时对账）后，`RefundAdapter::applyCompleted()` 才会对全额退款调用一次 `PluginGateway::PaymentRefunded()`，对多付退款仅记录备注并保持账单已付状态。
- 通过 `RefundDiscovery` 自动发现直接在 Paymos 控制台发起的退款，并在本地记账前强制执行 4 项跨环境隔离检查。

## 运行测试

```bash
PAYMOS_SDK_SRC=/path/to/php-sdk/src php tests/run.php
composer validate --strict
```

## 链接与许可

- [文档](https://paymos.io/zh-hans/docs/overview)
- [源码与问题反馈](https://github.com/Paymos-labs/clientexec-paymos)
- [更新日志](CHANGELOG.md)
- [安全策略](SECURITY.md)
- [技术支持](mailto:support@paymos.io)
- 许可证：[MIT](LICENSE) — © 2026 Paymos Labs
