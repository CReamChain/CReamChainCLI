# CReamChainCLI 0.1.2 - release candidate

## Русский

CReamChainCLI 0.1.2 добавляет модель счетов и правила переводов для CReamWallet 0.1.1. Манифест v2 закрепляет начальное распределение средств в genesis. Подтверждённые балансы и nonce вычисляются из истории блоков. Проверка цепочки отклоняет переводы с неверной Ed25519-подписью, повторным ID, неверным nonce, недостаточным балансом или арифметическим переполнением. Подписи привязаны к сети и genesis.

Wallet может читать статус и проверять постраничную историю через HTTPS без клиентского сертификата. Для отправки нужен валидатор сети v2, запущенный с `--accept-transfers`. Наблюдатели остаются доступны только для чтения. Ответ о приёме означает запись в mempool, а не включение в блок. Межузловой mTLS не меняется.

Проверка цепочек v1 с подписанными записями сохранена, но для переводов Wallet нужна сеть v2 с начальным распределением в genesis. Не рассчитывайте на совместимость узлов разных версий или автоматический переход с v1 на v2. Сделайте резервную копию и проверяйте обновление в отдельном каталоге данных. Для запуска см. [README](README.md) и [руководство по Docker](docker/README.md).

В MVP нет комиссий, наград за блоки, эмиссии после genesis, консенсусной финализации, автоматической проверки свежести CRL или инфраструктурной защиты от DDoS.

## English

CReamChainCLI 0.1.2 adds account state and transfer rules for CReamWallet 0.1.1. Manifest v2 commits the initial allocation to genesis. Confirmed balances and nonces are replayed from block history. Chain validation rejects transfers with invalid Ed25519 signatures, duplicate IDs, invalid nonces, insufficient funds, or arithmetic overflow. Signatures are bound to the network and genesis.

Wallet can read status and verify paged history over HTTPS without a client certificate. Submission requires a v2 validator explicitly started with `--accept-transfers`. Observers remain read-only. Acceptance means the transfer was saved to the mempool, not included in a block. Peer mTLS is unchanged.

Validation of v1 signed-record chains is retained, but Wallet transfers require a v2 network initialized with genesis allocations. Do not assume that nodes of different versions interoperate or that v1 state migrates to v2 automatically. Back up existing data and test upgrades in a separate data directory. See the [README](README.md) and [Docker guide](docker/README.md) to get started.

The MVP does not include fees, block rewards, post-genesis issuance, consensus finality, automatic CRL freshness enforcement, or infrastructure-level DDoS protection.
