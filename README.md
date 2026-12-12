# CReamChainCLI

[Русский](#русский) | [English](#english)

[![CI - master](https://github.com/CReamChain/CReamChainCLI/actions/workflows/ci.yml/badge.svg?branch=master&event=push)](https://github.com/CReamChain/CReamChainCLI/actions/workflows/ci.yml?query=branch%3Amaster) [![CI - dev](https://github.com/CReamChain/CReamChainCLI/actions/workflows/ci.yml/badge.svg?branch=dev&event=push)](https://github.com/CReamChain/CReamChainCLI/actions/workflows/ci.yml?query=branch%3Adev)

## Русский

**CReamChainCLI** - ядро ноды и CLI для проекта **CReamChain**, полуконтролируемой блокчейн-сети на Rust. Право подписывать блоки получают только ноды с сертификатом, выданным внутренним application CA. Транспорт между нодами защищён обязательным mutual TLS 1.3.

Репозиторий не является кошельком и не реализует пользовательский UI. Будущий **CReamWallet** будет отдельной оболочкой над ядром.

### Возможности MVP 0.1.1

- deterministic genesis и versioned `NetworkManifest` с pinned network/chain identity;
- Ed25519-подписи блоков, сертификатов CA и транзакций;
- проверка исторических proposer-сертификатов и отзывов по `effective_at_height`;
- постраничный sync с проверкой manifest, genesis, CRL и локального hash-префикса;
- отказ от автоматической реорганизации расходящихся цепочек;
- mTLS 1.3 для node-to-node и CA-service transport;
- ограничение размера входных данных, состояния, блоков, mempool, соединений и сетевых deadlines;
- атомарное сохранение state и межпроцессная сериализация изменений;
- ручное обновление подписанного CRL через внешний `ca-serve`.

### Что не входит в MVP

- PoW, PoS, proposer schedule, fork choice и consensus finality;
- автоматическое доказательство свежести CRL и автоматическая ротация сертификатов;
- account balances, переводы, nonce/replay semantics, комиссии и эмиссия;
- защита от распределённых DDoS-атак на уровне инфраструктуры;
- production provisioning utility для CA и автоматическое управление секретами.

Архитектурные решения и ограничения хранятся в локальном Obsidian vault [CryptoBrief](../CryptoBrief/). Ссылки на основные документы:

- [Архитектура CReamChainCLI](../CryptoBrief/02-Архитектура/Архитектура%20CReamChainCLI%20(черновик).md)
- [Модель счетов 0.1.1](../CryptoBrief/02-Архитектура/Модель%20счетов%20и%20правила%20транзакций%200.1.1.md)
- [Security review](../CryptoBrief/05-Безопасность/Security%20review%20CReamChainCLI%20—%20network%20MVP.md)

### Быстрый старт

Требуется Rust stable и Cargo.

```powershell
cargo build --locked
cargo test --locked
cargo fmt -- --check
cargo clippy --all-targets --all-features --locked -- -D warnings
```

Для локальной разработки можно явно создать development-only CA:

```powershell
cargo run --locked -- --data-dir .creamchain init --provision-local-ca
cargo run --locked -- --data-dir .creamchain status
cargo run --locked -- --data-dir .creamchain verify
```

`--provision-local-ca` нельзя использовать для production validator. Обычная инициализация требует заранее выданные CA public key, node certificate, signed revocation list и собственный node private key. CA private key никогда не должен передаваться ноде.

### Devnet с переводами

Для новой сети передайте каждой ноде при `init` один и тот же файл `--allocations-file allocations.json`, одинаковые `--network-id` и `--chain-id` и общий доверенный application CA. Файл содержит JSON-массив объектов с полями `account` (64 строчных hex-символа публичного ключа Ed25519) и `amount` (положительное целое число в минимальных единицах). При инициализации адреса сортируются, дубли и переполнение суммы `u64` отклоняются. Manifest v2 закрепляет это распределение в genesis. Без этого флага `init` создаёт цепочку v1 с подписанными записями.

Подписывайте перевод через `Transaction::sign_transfer(&manifest, &key)` и передавайте его поля в `submit-tx`. Подпись v2 связывает `id`, `from`, `to`, `amount` и `nonce` с `network_id`, `chain_id` и `genesis_hash`. Первый nonce отправителя равен 1. Mempool допускает одну ожидающую операцию на отправителя. Wallet читает подтверждённый баланс и последний nonce через `VerifiedChain::chain().account(address)` после проверки HTTPS-истории. Для неизвестного счёта в v2 возвращаются нули, для v1 возвращается `None`.

Для HTTPS-приёма запустите отдельный слушатель на валидаторе с manifest v2: `creamchain_cli --data-dir <data> serve-status --listen <address:port> --tls-cert <server.pem> --tls-key <server.key> --accept-transfers`. За пределами localhost используйте адрес, доступный Wallet. Wallet доверяет публичному сертификату транспортного CA и проверяет DNS-имя или IP в SAN сертификата сервера. Клиентский сертификат для этого API не требуется. Межузловой трафик использует mTLS, слушатели наблюдателей остаются только для чтения.

`POST /v1/transactions` принимает JSON-объект `Transaction` с полями `id`, `from`, `to`, `amount`, `nonce`, `signature`. Используйте `Content-Type: application/json` и один `Content-Length` в байтах, до 64 KiB. Ответ содержит JSON-поле `result`.

| HTTP | `result` | Значение |
| --- | --- | --- |
| 202 | `accepted` | Перевод сохранён в mempool валидатора. |
| 200 | `already_pending` | Тот же перевод уже ожидает включения. |
| 409 | `id_conflict` | В mempool уже есть другой перевод с этим ID. |
| 422 | `transaction_rejected` | Перевод отклонён по правилам сети или mempool. |
| 503 | `submission_unavailable` | Валидатор или хранилище недоступны для приёма. |

При сетевом таймауте результат неизвестен. Повторите отправку того же подписанного перевода. Если перевод уже попал в блок, проверяйте его по подтверждённой истории. Ответ о приёме говорит только о состоянии mempool.

### Docker-сценарий

Трёхнодовый сценарий с обязательным mTLS описан в [docker/README.md](docker/README.md). До запуска нужно подготовить provisioning-файлы, включая отдельные ключи и сертификаты для каждой ноды. Docker Desktop должен быть запущен.

```powershell
docker compose up --build
```

### Разработка и Git workflow

- `master` - стабильная опубликованная линия.
- `dev` - интеграционная линия следующей версии.
- `release/0.1.1` - стабилизация релиза.
- `fix/0.1.1-*` - исправления для maintenance-линии 0.1.1.
- Новая задача создаётся отдельной веткой от актуального `dev` или `release/0.1.1`.
- Изменения проходят Pull Request и обязательный CI до merge.

Ветки `master` и `dev` должны быть защищены branch protection на GitHub: required CI, review и запрет прямого push.

## English

**CReamChainCLI** is the Rust node core and CLI for **CReamChain**, a semi-controlled blockchain network. Only nodes with certificates issued by the internal application CA may sign blocks. Node-to-node transport uses mandatory mutual TLS 1.3.

This repository is not a wallet and does not provide a user interface. **CReamWallet** will be a separate UI wrapper around the node core.

### MVP 0.1.1 capabilities

- deterministic genesis and a versioned `NetworkManifest` with pinned network and chain identity;
- Ed25519 signatures for blocks, CA certificates, and transactions;
- historical proposer certificate and height-based revocation validation;
- paged chain synchronization with manifest, genesis, CRL, and local hash-prefix checks;
- no automatic reorganization of divergent chains;
- mutual TLS 1.3 for node-to-node and CA-service transport;
- bounded input, state, block, mempool, connection, and network deadline resources;
- atomic state persistence and inter-process write serialization;
- manual signed CRL refresh through the external `ca-serve` service.

### Out of scope for the MVP

- PoW, PoS, proposer scheduling, fork choice, and consensus finality;
- automatic CRL freshness proofs and automatic certificate rotation;
- account balances, transfers, nonce/replay semantics, fees, and issuance;
- infrastructure-level protection against distributed DDoS attacks;
- a production CA provisioning utility and automated secret management.

Architecture decisions and limitations are maintained in the local [CryptoBrief](../CryptoBrief/) Obsidian vault. See [docker/README.md](docker/README.md) for the three-node mTLS scenario.

### Quick start

Rust stable and Cargo are required.

```powershell
cargo build --locked
cargo test --locked
cargo fmt -- --check
cargo clippy --all-targets --all-features --locked -- -D warnings
```

For local development, an explicit development-only CA can be created:

```powershell
cargo run --locked -- --data-dir .creamchain init --provision-local-ca
cargo run --locked -- --data-dir .creamchain status
cargo run --locked -- --data-dir .creamchain verify
```

Do not use `--provision-local-ca` for a production validator. Normal initialization requires externally issued CA public key, node certificate, signed revocation list, and the node's private key. The CA private key must never be distributed to a node.

### Transfer-enabled devnet

Initialize each node in the new network with the same `--allocations-file allocations.json`, `--network-id`, `--chain-id`, and trusted application CA. The allocation file is a JSON array of objects with `account` (a 64-character lowercase hex Ed25519 public key) and `amount` (a positive integer in the smallest units). Initialization sorts the addresses and rejects duplicates and a total that would overflow `u64`. Manifest v2 commits the distribution to genesis. Without this flag, `init` creates a v1 signed-record chain.

Use `Transaction::sign_transfer(&manifest, &key)` to sign a transfer and pass its fields to `submit-tx`. The v2 signature binds `id`, `from`, `to`, `amount`, and `nonce` to `network_id`, `chain_id`, and `genesis_hash`. The sender's first nonce is 1. The mempool permits one pending transfer per sender. Wallet can read the confirmed balance and last nonce through `VerifiedChain::chain().account(address)` after verifying the HTTPS history. An unknown account returns zeros in v2, and v1 returns `None`.

To enable HTTPS submission, run a separate listener on the validator with a v2 manifest: `creamchain_cli --data-dir <data> serve-status --listen <address:port> --tls-cert <server.pem> --tls-key <server.key> --accept-transfers`. Choose an address reachable from Wallet if it runs on another host. Wallet trusts the public transport CA certificate and verifies the server certificate's DNS name or IP SAN. This API requires no client certificate. Peer traffic continues to use mTLS, and observer listeners remain read-only.

`POST /v1/transactions` accepts a JSON `Transaction` object with `id`, `from`, `to`, `amount`, `nonce`, and `signature`. Send `Content-Type: application/json` and a single `Content-Length` in bytes, up to 64 KiB. The response has a JSON `result` field.

| HTTP | `result` | Meaning |
| --- | --- | --- |
| 202 | `accepted` | The validator saved the transfer in its mempool. |
| 200 | `already_pending` | The identical transfer is already pending. |
| 409 | `id_conflict` | The mempool contains a different transfer with this ID. |
| 422 | `transaction_rejected` | The transfer violated a chain or mempool rule. |
| 503 | `submission_unavailable` | The validator or its storage cannot accept a transfer. |

A network timeout leaves the outcome unknown. Retry with the same signed transfer. Check confirmed history if the transfer may already be in a block. Acceptance reports mempool persistence.

### Docker scenario

The three-node mandatory-mTLS scenario is documented in [docker/README.md](docker/README.md). Provisioning files, including separate keys and certificates for every node, must be prepared before startup. Docker Desktop must be running.

```powershell
docker compose up --build
```

### Development and Git workflow

- `master` is the stable published line.
- `dev` is the integration line for the next version.
- `release/0.1.1` is the release stabilization line.
- `fix/0.1.1-*` contains maintenance fixes for the 0.1.1 line.
- Create task branches from the current `dev` or `release/0.1.1`.
- Use Pull Requests and required CI before merging.

Protect `master` and `dev` with GitHub branch protection: required CI, review, and no direct pushes.
