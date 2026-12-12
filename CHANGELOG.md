# Changelog

## 0.1.2 - release candidate

### Русский

- Закрепить распределение genesis через manifest v2 и воспроизводить подтверждённые балансы и nonce из истории блоков.
- Привязать подписи переводов Ed25519 к идентификаторам сети и genesis; применять правила счетов при отправке, создании блока и replay истории.
- Добавить необязательный HTTPS-приём подписанных переводов на валидаторе; observer API остаётся только для чтения.
- Сохранить legacy manifest v1 validation path для цепочек с подписанными записями; переводы Wallet доступны только в manifest v2.

### English

- Commit genesis allocations through manifest v2 and replay confirmed balances and nonces from block history.
- Bind Ed25519 transfer signatures to network identity and genesis; enforce account rules on submission, block creation, and history replay.
- Add optional HTTPS submission of signed transfers on validators while keeping observer APIs read-only.
- Preserve the legacy manifest v1 validation path for signed-record chains; Wallet transfers require manifest v2.

### Совместимость и ограничения / Compatibility and limits

Проверка цепочек manifest v1 с подписанными записями сохранена. Для переводов Wallet нужна отдельная сеть с manifest v2 и распределением средств в genesis. Не полагайтесь на совместимость сетевого протокола и формата состояния с предыдущим релизом: сохраните резервную копию и проверяйте обновление в отдельном каталоге данных. HTTPS-приём переводов включается на валидаторе флагом `--accept-transfers`.

Validation of manifest v1 signed-record chains is retained. Wallet transfers require a manifest v2 network initialized with genesis allocations. Do not assume network protocol or state compatibility with previous releases: back up existing data and test upgrades in a separate data directory. HTTPS transfer submission requires a validator explicitly started with `--accept-transfers`.

## 0.1.1 - released

### Русский

- Закрепить идентичность сети и детерминированный genesis в versioned manifest.
- Проверять сертификаты proposer, подписи транзакций и подписанные списки отзыва с активацией по высоте.
- Добавить обязательный mutual TLS 1.3, ограниченную постраничную синхронизацию и отдельный CA-сервис публикации CRL.
- Сохранять локальную историю при sync, сериализовать конкурентные изменения и атомарно сохранять state.
- Обновить трёхузловой Docker-сценарий и включить CI и документацию для релиза.

### English

- Pin network identity and deterministic genesis in a versioned manifest.
- Validate proposer certificates and transaction signatures; support signed revocation lists with height-based activation.
- Add mandatory mutual TLS 1.3, bounded paged sync, and a separate CA revocation publication service.
- Preserve local history during sync, serialize concurrent state updates, and save state atomically.
- Update the three-node Docker scenario and provide release CI and documentation.

This release does not promise compatibility with earlier network protocols or state formats. See the [0.1.1 release notes](RELEASE_NOTES_0.1.1.md) and the [README](README.md).
