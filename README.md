 # NodeMode Crypto Engine

**Versioned application-layer encryption for the NodeMode ecosystem.**

[![TypeScript](https://img.shields.io/badge/TypeScript-source-3178C6?logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![AES](https://img.shields.io/badge/AES-256--bit-2563EB)](#encryption-formats)
[![WebCrypto](https://img.shields.io/badge/API-WebCrypto-16803C)](#requirements)
[![Node.js](https://img.shields.io/badge/Server-Node.js-339933?logo=nodedotjs&logoColor=white)](https://nodejs.org/)

**Languages:** [English](#english) · [Русский](#русский)

---

## English

NodeMode Crypto Engine provides versioned encrypted JSON containers, key derivation, integrity verification, and compatible client-side and server-side interfaces. It combines standard cryptographic primitives from the Web Crypto API and Node.js Crypto with NodeMode-specific container formats.

For new protected records, **v4 (AES-256-GCM)** is recommended. The multilayer v3 format is retained for compatibility and applications that require its existing interface.

> [!IMPORTANT]
> This project does not claim independent cryptographic auditing or certification. Encryption is not a substitute for authorization, TLS, key management, or access control. The experimental server format and KEM integration must not be regarded as validated post-quantum protection.

### Contents

- [Features](#features)
- [Encryption formats](#encryption-formats)
- [Relationship to other protocols](#relationship-to-other-protocols)
- [Project structure](#project-structure)
- [Requirements](#requirements)
- [Integration](#integration)
- [Quick start — v4](#quick-start--v4)
- [Legacy compatibility — v3](#legacy-compatibility--v3)
- [Server interfaces](#server-interfaces)
- [API reference](#api-reference)
- [Limitations and security](#limitations-and-security)
- [Development](#development)
- [License](#license)
- [Author and project](#author-and-project)

### Features

- AES-256-GCM with a 128-bit authentication tag.
- AES-256-CTR and AES-256-CBC with HMAC-SHA256 in v3.
- PBKDF2-HMAC-SHA256 and HKDF-SHA256 key derivation.
- Between 1 and 32 configurable encryption layers in v3.
- Cryptographically random salts and IVs/nonces.
- v4 binding to purpose, owner and record ID through application context and AAD.
- Strict decryption API that rejects plaintext by default.
- Container format, size and metadata validation.
- Compatibility with existing v3 containers.
- Separate server interfaces, including an optional experimental KEM integration.

### Encryption formats

| Parameter | v3 — legacy-compatible | v4 — recommended |
| --- | --- | --- |
| Encryption | GCM, CTR-HMAC, CBC-HMAC | AES-256-GCM |
| Key derivation | PBKDF2-SHA256 (310,000 iterations), then HKDF-SHA256 | HKDF-SHA256 |
| Input keys | 1–32 non-empty strings | One random 256-bit hex-encoded key |
| Layers | 1–32 | 1 |
| Salt | 16 bytes per container and 16 bytes per layer | 16 bytes |
| IV / nonce | 12 bytes for GCM; 16 bytes for CTR/CBC | 12 bytes |
| Tag | 16 bytes for GCM; 32 bytes for HMAC | 16 bytes |
| Record context | None | `purpose`, `ownerId`, `recordId` |
| Representation | Base64(JSON) | `nm:v4:` + Base64(JSON) |
| Primary use case | Compatibility | New protected records |

#### v4: standard authenticated encryption

```mermaid
flowchart TD
    K[Random 256-bit key] --> D[HKDF-SHA256]
    S[Random 16-byte salt] --> D
    C[Record context] --> D
    D --> A[AES-256-GCM]
    P[JSON data] --> A
    N[12-byte nonce] --> A
    H[Container header / AAD] --> A
    A --> E[nm:v4: container]
```

The context participates in key derivation and header authentication. During decryption, the application supplies the expected context from a trusted source, such as the authenticated user's ID and a record ID obtained from the database.

#### v3: multilayer encryption

```mermaid
flowchart TD
    K[Array of secret strings] --> P[PBKDF2-SHA256]
    P --> M[256-bit master key]
    M --> H[HKDF: separate material for each layer]
    H --> A[Layer 1: GCM]
    A --> B[Layer 2: CTR-HMAC]
    B --> C[Layer 3: CBC-HMAC]
    C --> L[Additional layers if required]
    L --> E[Base64 v3 container]
```

By default, the number of layers matches the number of input keys, with algorithms selected cyclically. The optional `steps` argument specifies the layer count or an explicit algorithm sequence. CTR and CBC use Encrypt-then-MAC: the HMAC is verified before decryption.

Every layer is derived from the same 256-bit master key. Adding layers does not linearly increase cryptographic strength or the master key size.

### Relationship to other protocols

NodeMode Crypto Engine defines its own versioned application-layer container formats, rather than implementing a new block cipher or adopting a messaging protocol wholesale.

For example, Telegram's [MTProto 2.0](https://core.telegram.org/mtproto/description) uses AES-256 in IGE mode for its messaging protocol, with a separate [end-to-end encryption scheme for Secret Chats](https://core.telegram.org/api/end-to-end). NodeMode v4 instead uses AES-256-GCM with HKDF-SHA256 and authenticated record context. Its containers are not compatible with MTProto.

These designs serve different purposes. A custom container format does not establish superior security, and NodeMode Crypto Engine is not, by itself, a complete secure messaging or end-to-end encryption protocol.

### Project structure

```text
crypto/
├── client.ts   # WebCrypto: v3, v4, strict API and metadata
├── index.ts    # Re-exports the client API
└── server.ts   # Node.js Crypto, compatibility and experimental APIs
```

Source files: [client.ts](crypto/client.ts) · [index.ts](crypto/index.ts) · [server.ts](crypto/server.ts).

`crypto/index.ts` exports only `client.ts`. Import server functions directly from `crypto/server.ts`; do not include this file in a browser bundle.

### Requirements

- TypeScript and a runtime supporting the required APIs.
- Browser: a secure context (HTTPS or trusted localhost) and the Web Crypto API.
- Server: Node.js with the `crypto` module and `Buffer`.
- Client API in a server runtime: `globalThis.crypto.subtle`, `getRandomValues`, `atob`, `btoa`, `TextEncoder` and `TextDecoder` must be available.
- Bun can run TypeScript when compatible APIs are available; verify the specific runtime version in your target environment.
- `node-oqs` is an optional dependency used only by the experimental KEM path. Its availability, algorithm support and API compatibility require separate verification.

### Integration

The repository distributes TypeScript source code. This README does not assume a published npm package or a prebuilt artifact.

```bash
git clone https://github.com/nodemodehq/crypto.git nodemode-crypto
cd nodemode-crypto
```

Import directly from the source, for example from a file in the root of the cloned repository:

```ts
import { encryptStrict, decryptStrict } from './crypto/index';
```

When embedding the source in another project, adapt import paths to its structure and module resolution rules.

### Quick start — v4

#### Generate a key

```ts
const key = Array.from(
  globalThis.crypto.getRandomValues(new Uint8Array(32)),
  byte => byte.toString(16).padStart(2, '0'),
).join('');
```

Generate the key when provisioning protected key material, not on every decryption. In a real application, store it in an appropriate secure key store and retrieve it only for authorized operations. Never log the key or commit it to Git.

#### Encryption and strict decryption

```ts
import {
  encryptStrict,
  decryptStrict,
  type CryptoContext,
} from './crypto/index';

async function example(key: string) {
  const context: CryptoContext = {
    purpose: 'document',
    ownerId: 'user-42',
    recordId: 'document-100',
  };

  const encrypted = await encryptStrict(
    { title: 'Private document', content: 'Hello, NodeMode!' },
    [key],
    context,
    'key-001',
  );

  const decrypted = await decryptStrict(encrypted, [key], { context });

  return { encrypted, decrypted };
}
```

`keyId` is a non-secret identifier in the header. The module does not automatically resolve keys by this identifier. The application is responsible for key storage, selection and rotation.

An incorrect key, mismatched expected context or authentication failure causes decryption to throw an exception. Do not catch the exception and return the original container as trusted data.

#### Inspect metadata

```ts
import { inspectCryptoEnvelope } from './crypto/index';

const metadata = inspectCryptoEnvelope(encrypted);
// version, suite, kdf, keyId, context (for v4)
```

Metadata is readable without a key. Inspection does not authenticate a container; cryptographic verification occurs during decryption.

### Legacy compatibility — v3

```ts
import {
  encryptedDataClient,
  decryptStrict,
  type CryptoAlgorithm,
} from './crypto/index';

async function legacyExample(keys: string[]) {
  const steps: CryptoAlgorithm[] = ['GCM', 'CTR-HMAC', 'CBC-HMAC'];
  const encrypted = await encryptedDataClient({ message: 'Hello' }, keys, steps);
  return decryptStrict(encrypted, keys, {
    allowedVersions: [3],
    steps,
  });
}
```

The calls `encryptedDataClient(data, keys)` and `encryptedDataClient(data, keys, 5)` are also supported.

`decryptedDataClient()` is retained for backward compatibility: it may return plaintext values without authentication. For new protected fields, use `decryptStrict()` and explicitly allow v3 only when required.

Do not change existing v3 parameters without versioning, as this may break access to previously encrypted data. Migrate incrementally: decrypt a validated v3 container, construct a trusted record context, encrypt with v4, and persist the new container after verification.

### Server interfaces

#### Compatibility wrappers

```ts
import { quantEncryptedData, quantDecryptedData } from './crypto/server';
```

Despite their names, these functions wrap the v3 client API. They do not perform KEM operations or enforce strict decryption.

#### Separate server format v1 (experimental)

`serverQuantEncryptedData()` and `serverQuantDecryptedData()` implement a separate container format. It uses a random 256-bit AES-GCM session key, PBKDF2-SHA256 with 620,000 iterations, and a 16-round Feistel transformation for the session key. The name `deriveLatticeKey` is historical: this construction is not a standardized lattice-based algorithm.

```text
version(1) | salt(16) | IV(12) | tag(16) | wrappedKey(32) | ciphertext
```

Sizes are in bytes; the result is Base64-encoded.

Limitations: input strings are concatenated without delimiters; the selection of SHA3-256 or SHA-256 depends on runtime availability; server decryption may return plaintext values. Prefer v4 for new confidential records. The custom Feistel construction requires separate analysis before use in critical systems.

#### Optional KEM path (experimental)

`server.ts` contains `generatePostQuantumKeyPair()`, `secureEncryptData()` and `secureDecryptData()`. The code attempts to load the optional `node-oqs` module and uses the algorithm identifier `Kyber512`.

The intended design encapsulates a shared secret, derives a symmetric key using SHA-256 and encrypts the data with AES-256-GCM. The functions reject calls if the dependency is unavailable.

This path must not be treated as a verified implementation of the ML-KEM standard, a certified post-quantum system or a substitute for an authenticated key exchange protocol. The `node-oqs` API, key sizes, recipient identity and the complete protocol need separate verification. For new systems, use independently reviewed implementations of standardized protocols.

### API reference

#### `crypto/client.ts` and `crypto/index.ts`

| Export | Purpose |
| --- | --- |
| `encryptV4(data, keys, context, keyId?)` | Encrypt in v4 format |
| `decryptV4(container, keys, context)` | Strict v4 decryption |
| `encryptStrict(data, keys, context, keyId?)` | Alias for `encryptV4` |
| `decryptStrict(container, keys, options?)` | Strict decryption; only v4 allowed by default |
| `encryptedDataClient(data, keys, steps?)` | v3 encryption |
| `decryptedDataClient(container, keys, steps?)` | Legacy v3 decryption with plaintext fallback |
| `isEncryptedContainer(value)` | Format detection, not authentication |
| `inspectCryptoEnvelope(value)` | Read metadata without decryption |
| `serverEncryptedDataFromClient` | Alias for `encryptedDataClient` |
| `serverDecryptedDataFromClient` | Alias for `decryptedDataClient` |

Exported types: `ICryptoKey`, `CryptoAlgorithm`, `CryptoSteps`, `CryptoContext`, `StrictDecryptOptions`.

#### `crypto/server.ts`

| Export | Purpose |
| --- | --- |
| `quantEncryptedData(payload, key)` | Compatibility wrapper for v3 encryption |
| `quantDecryptedData(payload, key)` | Compatibility wrapper for v3 decryption |
| `serverQuantEncryptedData(data, keys)` | Experimental server format v1 |
| `serverQuantDecryptedData(container, keys)` | Decrypt server format v1 |
| `validateQuantPayload(value)` | Minimal structural validation of server v1 |
| `generatePostQuantumKeyPair()` | Experimental KEM key pair generation |
| `secureEncryptData(data, recipientPublicKey)` | Experimental KEM + AES-GCM encryption |
| `secureDecryptData(container, recipientPrivateKey)` | Experimental KEM + AES-GCM decryption |

### Limitations and security

#### Client module limits

| Limit | Value |
| --- | --- |
| UTF-8 input JSON | Up to 8 MiB |
| Decoded outer container | Up to 12 MiB when reading |
| v3 input key count | Up to 32 |
| Length of each v3 input string | Up to 4096 UTF-8 bytes |
| v3 layer count | Up to 32 |
| v4 input key | 64 hexadecimal characters (32 bytes) |
| v4 `keyId` length | 1–96 characters: `A–Z`, `a–z`, `0–9`, `.`, `_`, `-` |
| `purpose` length | Up to 120 UTF-16 code units after normalization |
| `ownerId` and `recordId` length | Up to 160 UTF-16 code units each after normalization |

These limits apply to the client module. Experimental server functions have separate validation rules. Base64 and metadata increase the final container size; this is not a streaming file encryption engine.

#### Required integration safeguards

- Generate v4 keys using a CSPRNG. Hex format validation does not guarantee key entropy.
- Store keys separately from the encrypted database, with access controls and backups. Never embed server keys in browser bundles.
- Use strict decryption for confidential data; allow v3 only where compatibility is needed.
- Construct the expected context from trusted application data, not solely from the received container.
- Do not use containers as proof of authorization or user identity.
- Use HTTPS/TLS, rate limits and input size limits; PBKDF2 can introduce significant computational overhead.
- Implement key rotation and revocation, record versioning and replay protection at the application level.
- Do not log keys, sensitive plaintext or unnecessary metadata.
- Do not store user passwords using reversible encryption; password verification requires a dedicated password hashing mechanism.

#### What this module does not guarantee

- End-to-end encryption (E2EE) on its own: this depends on who controls the keys, device authentication and key exchange.
- Protection against a compromised device, a server with access to keys or malicious application code.
- Concealment of data lengths or visible container metadata, including v4 context.
- Protection against replaying a previously valid container for the same context.
- Complete removal of secrets from the memory of a managed JavaScript runtime.
- Independent auditing, certification or guaranteed post-quantum security.

To report security issues, use [GitHub private vulnerability reporting](https://github.com/nodemodehq/crypto/security) if enabled. Do not publish secrets or user data in public issues.

### Development

Before changing formats or cryptographic parameters, preserve compatibility with existing containers and add tests.

Recommended test coverage:

- v3 and v4 round-trips, Unicode, nested objects and size boundaries.
- Rejection of incorrect keys, modified ciphertext, authentication tags and context.
- Rejection of plaintext and malformed containers by the strict API.
- All v3 modes and layer combinations, including compatibility with older containers.
- Cross-platform WebCrypto checks in browsers, Node.js and Bun.
- Application-level key management, replay protection, load limits and error handling.
- Separate verification of experimental server formats and the optional KEM dependency.

This is a recommended test plan, not a claim that CI exists or that these tests have passed.

### License

Usage terms are determined by the license published by the repository owner in the `LICENSE` file. This README does not assign a license to the project or grant additional rights to redistribute the source code.

### Author and project

- **Developer:** [RestlessByte](https://github.com/RestlessByte)
- **Organization:** [NodeMode HQ](https://github.com/nodemodehq)
- **Repository:** [nodemodehq/crypto](https://github.com/nodemodehq/crypto)
- **Website:** [nodemode.su](https://nodemode.su/)

**NodeMode Crypto Engine — a unified cryptographic core for NodeMode applications.**

[Русская версия](#русский) · [Back to top](#nodemode-crypto-engine)

---

## Русский

NodeMode Crypto Engine предоставляет версионируемые форматы зашифрованных JSON-данных, вывод ключей, проверку целостности и совместимые клиентские и серверные интерфейсы. Модуль использует стандартные криптографические примитивы Web Crypto API и Node.js Crypto.

Для новых защищённых записей рекомендуется **v4 (AES-256-GCM)**. Многослойный формат v3 сохранён для совместимости и сценариев, которым требуется его существующий интерфейс.

> [!IMPORTANT]
> Проект не заявляет о прохождении независимого криптографического аудита или сертификации. Шифрование не заменяет авторизацию, TLS, управление ключами и контроль доступа. Серверный экспериментальный формат и KEM-интеграцию не следует считать проверенной постквантовой защитой.

### Содержание

- [Возможности](#возможности)
- [Форматы шифрования](#форматы-шифрования)
- [Отличие от других протоколов](#отличие-от-других-протоколов)
- [Структура проекта](#структура-проекта)
- [Требования](#требования)
- [Подключение](#подключение)
- [Быстрый старт — v4](#быстрый-старт--v4)
- [Совместимость — v3](#совместимость--v3)
- [Серверные интерфейсы](#серверные-интерфейсы)
- [Справочник API](#справочник-api)
- [Ограничения и безопасность](#ограничения-и-безопасность)
- [Разработка](#разработка)
- [Лицензия](#лицензия)

### Возможности

- AES-256-GCM с 128-битным тегом аутентификации.
- AES-256-CTR и AES-256-CBC с HMAC-SHA256 в формате v3.
- PBKDF2-HMAC-SHA256 и HKDF-SHA256 для вывода ключевого материала.
- От 1 до 32 настраиваемых слоёв в v3.
- Криптографически случайные соли и IV/nonce.
- Привязка v4 к назначению, владельцу и идентификатору записи через контекст и AAD.
- Строгий API расшифровки без возврата открытых данных по умолчанию.
- Проверка форматов, размеров и метаданных контейнеров.
- Совместимость с ранее созданными контейнерами v3.
- Отдельные серверные интерфейсы, включая необязательную экспериментальную интеграцию KEM.

### Форматы шифрования

| Параметр | v3 — совместимый | v4 — рекомендуемый |
| --- | --- | --- |
| Шифрование | GCM, CTR-HMAC, CBC-HMAC | AES-256-GCM |
| Вывод ключей | PBKDF2-SHA256 (310 000 итераций), затем HKDF-SHA256 | HKDF-SHA256 |
| Входные ключи | 1–32 непустых строки | Один случайный 256-битный ключ в hex |
| Слои | 1–32 | 1 |
| Соль | 16 байт на контейнер и 16 байт на слой | 16 байт |
| IV / nonce | 12 байт GCM; 16 байт CTR/CBC | 12 байт |
| Тег | 16 байт GCM; 32 байта HMAC | 16 байт |
| Контекст записи | Нет | `purpose`, `ownerId`, `recordId` |
| Представление | Base64(JSON) | `nm:v4:` + Base64(JSON) |
| Основной сценарий | Совместимость | Новые защищённые записи |

#### v4: стандартное аутентифицированное шифрование

```mermaid
flowchart TD
    K[Случайный ключ 256 бит] --> D[HKDF-SHA256]
    S[Случайная соль 16 байт] --> D
    C[Контекст записи] --> D
    D --> A[AES-256-GCM]
    P[JSON-данные] --> A
    N[Nonce 12 байт] --> A
    H[Заголовок контейнера / AAD] --> A
    A --> E[Контейнер nm:v4:]
```

Контекст участвует в выводе ключа и аутентификации заголовка. При расшифровке приложение передаёт ожидаемый контекст из доверенного источника. Например, это может быть ID авторизованного пользователя и ID записи из базы данных.

#### v3: многослойная схема

```mermaid
flowchart TD
    K[Массив секретных строк] --> P[PBKDF2-SHA256]
    P --> M[Мастер-ключ 256 бит]
    M --> H[HKDF: отдельный материал для каждого слоя]
    H --> A[Слой 1: GCM]
    A --> B[Слой 2: CTR-HMAC]
    B --> C[Слой 3: CBC-HMAC]
    C --> L[Дополнительные слои при необходимости]
    L --> E[Base64-контейнер v3]
```

По умолчанию число слоёв равно числу входных ключей, а алгоритмы циклически чередуются. Опциональный аргумент `steps` позволяет задать число слоёв или их последовательность. Для CTR и CBC применяется Encrypt-then-MAC: HMAC проверяется до расшифровки.

Все слои производятся из одного 256-битного мастер-ключа. Добавление слоёв не означает линейного увеличения криптографической стойкости или размера мастер-ключа.

### Отличие от других протоколов

NodeMode Crypto Engine определяет собственные версионируемые форматы контейнеров прикладного шифрования, а не новый блочный шифр или полную реализацию стороннего протокола обмена сообщениями.

Например, [MTProto 2.0](https://core.telegram.org/mtproto/description) в Telegram использует AES-256 в режиме IGE в своём протоколе обмена сообщениями, а для секретных чатов предусмотрена [отдельная схема сквозного шифрования](https://core.telegram.org/api/end-to-end). NodeMode v4 вместо этого использует AES-256-GCM, HKDF-SHA256 и аутентифицированный контекст записи. Форматы контейнеров несовместимы с MTProto.

Эти решения предназначены для разных задач. Собственный формат контейнера не доказывает превосходства в безопасности, а NodeMode Crypto Engine сам по себе не является полноценным протоколом защищённого обмена сообщениями или сквозного шифрования.

### Структура проекта

```text
crypto/
├── client.ts   # WebCrypto: v3, v4, строгий API и метаданные
├── index.ts    # Реэкспорт клиентского API
└── server.ts   # Node.js Crypto, совместимые и экспериментальные API
```

Исходники: [client.ts](crypto/client.ts) · [index.ts](crypto/index.ts) · [server.ts](crypto/server.ts).

`crypto/index.ts` экспортирует только `client.ts`. Серверные функции необходимо импортировать непосредственно из `crypto/server.ts`; не включайте этот файл в браузерный bundle.

### Требования

- TypeScript и среда исполнения с поддержкой используемых API.
- Для браузера: безопасный контекст (HTTPS либо доверенный localhost) и Web Crypto API.
- Для серверной части: Node.js с модулем `crypto` и `Buffer`.
- Для клиентского API в серверной среде: доступные `globalThis.crypto.subtle`, `getRandomValues`, `atob`, `btoa`, `TextEncoder` и `TextDecoder`.
- Bun можно использовать для запуска TypeScript при наличии совместимых API; совместимость конкретных версий следует проверять в целевом окружении.
- `node-oqs` — необязательная зависимость только для экспериментального KEM-пути. Её наличие, поддержка выбранного алгоритма и совместимость API требуют отдельной проверки.

### Подключение

Репозиторий распространяет исходный TypeScript. README не предполагает наличие опубликованного npm-пакета или готового сборочного артефакта.

```bash
git clone https://github.com/nodemodehq/crypto.git nodemode-crypto
cd nodemode-crypto
```

Импорт из исходников, например из файла в корне клонированного репозитория:

```ts
import { encryptStrict, decryptStrict } from './crypto/index';
```

Если используете исходники внутри другого проекта, настройте пути импортов под его структуру и правила разрешения модулей.

### Быстрый старт — v4

#### Генерация ключа

```ts
const key = Array.from(
  globalThis.crypto.getRandomValues(new Uint8Array(32)),
  byte => byte.toString(16).padStart(2, '0'),
).join('');
```

Ключ генерируется при создании защищённого ключевого материала, а не при каждой расшифровке. В реальном приложении сохраните его в подходящем защищённом хранилище и извлекайте только для разрешённых операций. Не выводите ключ в консоль и не добавляйте его в Git.

#### Шифрование и строгая расшифровка

```ts
import {
  encryptStrict,
  decryptStrict,
  type CryptoContext,
} from './crypto/index';

async function example(key: string) {
  const context: CryptoContext = {
    purpose: 'document',
    ownerId: 'user-42',
    recordId: 'document-100',
  };

  const encrypted = await encryptStrict(
    { title: 'Private document', content: 'Hello, NodeMode!' },
    [key],
    context,
    'key-001',
  );

  const decrypted = await decryptStrict(encrypted, [key], { context });

  return { encrypted, decrypted };
}
```

`keyId` — идентификатор ключа в заголовке, а не секрет. Модуль не выполняет самостоятельный поиск ключей по этому идентификатору. Приложение отвечает за хранение, выбор и ротацию ключей.

При неверном ключе, ожидаемом контексте или нарушении аутентификации расшифровка завершается исключением. Не перехватывайте его с возвратом исходного контейнера в качестве доверенных данных.

#### Просмотр метаданных

```ts
import { inspectCryptoEnvelope } from './crypto/index';

const metadata = inspectCryptoEnvelope(encrypted);
// version, suite, kdf, keyId, context (для v4)
```

Метаданные доступны без ключа. Их чтение не подтверждает подлинность контейнера: криптографическая проверка происходит при расшифровке.

### Совместимость — v3

```ts
import {
  encryptedDataClient,
  decryptStrict,
  type CryptoAlgorithm,
} from './crypto/index';

async function legacyExample(keys: string[]) {
  const steps: CryptoAlgorithm[] = ['GCM', 'CTR-HMAC', 'CBC-HMAC'];
  const encrypted = await encryptedDataClient({ message: 'Hello' }, keys, steps);
  return decryptStrict(encrypted, keys, {
    allowedVersions: [3],
    steps,
  });
}
```

Также поддерживаются вызовы `encryptedDataClient(data, keys)` и `encryptedDataClient(data, keys, 5)`.

`decryptedDataClient()` сохранён для обратной совместимости: он может возвращать незашифрованные значения без проверки подлинности. Для новых защищённых полей используйте `decryptStrict()` с явным разрешением v3 только там, где это необходимо.

Не изменяйте параметры существующего формата v3 без версионирования: это может нарушить доступ к ранее зашифрованным данным. Миграцию выполняйте поэтапно: расшифруйте проверенный v3-контейнер, сформируйте доверенный контекст записи, зашифруйте v4 и сохраните новый контейнер после проверки.

### Серверные интерфейсы

#### Совместимые обёртки

```ts
import { quantEncryptedData, quantDecryptedData } from './crypto/server';
```

Несмотря на название, эти функции являются обёртками над клиентским v3 API. Они не выполняют KEM и не обеспечивают строгую расшифровку.

#### Отдельный серверный формат v1 (экспериментальный)

`serverQuantEncryptedData()` и `serverQuantDecryptedData()` реализуют собственный формат контейнера. Он использует случайный 256-битный сеансовый ключ AES-GCM, PBKDF2-SHA256 с 620 000 итераций и 16-раундовое преобразование Feistel для сеансового ключа. Название `deriveLatticeKey` историческое: эта конструкция не является стандартизированным решёточным алгоритмом.

```text
version(1) | salt(16) | IV(12) | tag(16) | wrappedKey(32) | ciphertext
```

Размеры указаны в байтах; результат кодируется в Base64.

Ограничения формата: входные строки объединяются без разделителей; выбор SHA3-256 либо SHA-256 зависит от доступных алгоритмов среды; серверная расшифровка может возвращать открытые значения. Для новых конфиденциальных записей предпочтителен v4. Собственную схему Feistel необходимо отдельно анализировать до использования в критических системах.

#### Опциональный KEM-путь (экспериментальный)

В `server.ts` присутствуют функции `generatePostQuantumKeyPair()`, `secureEncryptData()` и `secureDecryptData()`. Код пытается загрузить необязательный модуль `node-oqs` и использует идентификатор алгоритма `Kyber512`.

Схема предполагает инкапсуляцию общего секрета, вывод симметричного ключа через SHA-256 и шифрование данных AES-256-GCM. При отсутствии зависимости функции отклоняют вызов.

Этот путь не следует считать подтверждённой реализацией стандарта ML-KEM, сертифицированной постквантовой системой или заменой аутентифицированному протоколу обмена ключами. Совместимость `node-oqs`, размеры ключей, идентичность получателя и весь протокол требуют отдельной проверки. Для новых систем используйте независимо проверенные реализации стандартизированных протоколов.

### Справочник API

#### `crypto/client.ts` и `crypto/index.ts`

| Экспорт | Назначение |
| --- | --- |
| `encryptV4(data, keys, context, keyId?)` | Шифрование в формате v4 |
| `decryptV4(container, keys, context)` | Строгая расшифровка v4 |
| `encryptStrict(data, keys, context, keyId?)` | Псевдоним `encryptV4` |
| `decryptStrict(container, keys, options?)` | Строгая расшифровка; по умолчанию разрешён только v4 |
| `encryptedDataClient(data, keys, steps?)` | Шифрование v3 |
| `decryptedDataClient(container, keys, steps?)` | Совместимая расшифровка v3 с plaintext fallback |
| `isEncryptedContainer(value)` | Проверка признаков формата, не подлинности |
| `inspectCryptoEnvelope(value)` | Чтение метаданных без расшифровки |
| `serverEncryptedDataFromClient` | Псевдоним `encryptedDataClient` |
| `serverDecryptedDataFromClient` | Псевдоним `decryptedDataClient` |

Экспортируемые типы: `ICryptoKey`, `CryptoAlgorithm`, `CryptoSteps`, `CryptoContext`, `StrictDecryptOptions`.

#### `crypto/server.ts`

| Экспорт | Назначение |
| --- | --- |
| `quantEncryptedData(payload, key)` | Совместимая обёртка над шифрованием v3 |
| `quantDecryptedData(payload, key)` | Совместимая обёртка над расшифровкой v3 |
| `serverQuantEncryptedData(data, keys)` | Экспериментальный серверный формат v1 |
| `serverQuantDecryptedData(container, keys)` | Расшифровка серверного формата v1 |
| `validateQuantPayload(value)` | Минимальная структурная проверка формата v1 |
| `generatePostQuantumKeyPair()` | Экспериментальная генерация пары KEM-ключей |
| `secureEncryptData(data, recipientPublicKey)` | Экспериментальное KEM + AES-GCM шифрование |
| `secureDecryptData(container, recipientPrivateKey)` | Экспериментальная KEM + AES-GCM расшифровка |

### Ограничения и безопасность

#### Ограничения клиентского модуля

| Ограничение | Значение |
| --- | --- |
| Входной JSON в UTF-8 | До 8 МиБ |
| Декодированный внешний контейнер | До 12 МиБ при чтении |
| Количество входных ключей v3 | До 32 |
| Длина каждой входной строки v3 | До 4096 байт UTF-8 |
| Количество слоёв v3 | До 32 |
| Входной ключ v4 | 64 шестнадцатеричных символа (32 байта) |
| Длина `keyId` v4 | 1–96 символов: `A–Z`, `a–z`, `0–9`, `.`, `_`, `-` |
| Длина `purpose` | До 120 единиц UTF-16 после нормализации |
| Длина `ownerId` и `recordId` | До 160 единиц UTF-16 каждый после нормализации |

Ограничения относятся к клиентскому модулю. Серверные экспериментальные функции имеют отдельные правила валидации. Base64 и метаданные увеличивают итоговый размер контейнера; это не потоковый файловый шифратор.

#### Обязательные меры интеграции

- Генерируйте ключи v4 через CSPRNG. Проверка hex-формата не гарантирует энтропию ключа.
- Храните ключи отдельно от зашифрованной базы, с контролем доступа и резервным копированием. Не помещайте серверные ключи в браузерный bundle.
- Используйте строгую расшифровку для конфиденциальных данных; разрешайте v3 только там, где нужна совместимость.
- Формируйте ожидаемый контекст из доверенных данных приложения, а не только из полученного контейнера.
- Не используйте контейнеры как доказательство авторизации или личности пользователя.
- Используйте HTTPS/TLS, ограничение частоты запросов и размера входных данных; PBKDF2 может создавать заметную вычислительную нагрузку.
- Реализуйте ротацию и отзыв ключей, контроль версий записей и защиту от повторного воспроизведения на уровне приложения.
- Не логируйте ключи, открытые конфиденциальные данные и лишние метаданные.
- Не храните пользовательские пароли в обратимо зашифрованном виде: для проверки паролей нужен специализированный механизм хеширования паролей.

#### Что модуль не гарантирует

- Сквозное шифрование (E2EE) само по себе: оно зависит от того, кто контролирует ключи, как аутентифицируются устройства и как устроен обмен ключами.
- Защиту от компрометации устройства, сервера с доступом к ключам или вредоносного кода приложения.
- Сокрытие размеров данных и открытых метаданных контейнера, в том числе контекста v4.
- Защиту от повторной передачи ранее действительного контейнера для того же контекста.
- Полную очистку секретов из памяти управляемой среды JavaScript.
- Независимую проверку реализации, сертификацию или гарантированную постквантовую стойкость.

Для сообщения о проблемах безопасности используйте [приватное сообщение об уязвимости GitHub](https://github.com/nodemodehq/crypto/security), если эта возможность включена. Не публикуйте секреты или данные пользователей в открытых Issues.

### Разработка

Перед изменением форматов или криптографических параметров следует обеспечить совместимость с существующими контейнерами и добавить тесты.

Рекомендуемый набор проверок:

- Round-trip для v3 и v4, Unicode, вложенных объектов и предельных размеров.
- Отклонение неправильного ключа, изменённого шифротекста, тега и контекста.
- Отклонение plaintext и некорректных контейнеров строгим API.
- Все режимы и комбинации слоёв v3, включая совместимость со старыми контейнерами.
- Межплатформенные проверки WebCrypto в браузере, Node.js и Bun.
- Проверки управления ключами, повторной передачи, ограничения нагрузки и обработчиков ошибок на уровне приложения.
- Отдельная проверка экспериментальных серверных форматов и необязательной KEM-зависимости.

Этот перечень — план рекомендуемых тестов, а не заявление о наличии CI или прохождении тестов.

### Лицензия

Условия использования определяются лицензией, опубликованной владельцем репозитория в файле `LICENSE`. README не назначает проекту лицензию и не предоставляет дополнительных прав на распространение исходного кода.

### Автор и проект

- **Developer:** [RestlessByte](https://github.com/RestlessByte)
- **Organization:** [NodeMode HQ](https://github.com/nodemodehq)
- **Repository:** [nodemodehq/crypto](https://github.com/nodemodehq/crypto)
- **Website:** [nodemode.su](https://nodemode.su/)

---

**NodeMode Crypto Engine — единое криптографическое ядро для приложений NodeMode.**

[English version](#english) · [В начало](#nodemode-crypto-engine)
