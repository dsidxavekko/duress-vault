# duress-vault

Відкрита бібліотека сховища з правдоподібним запереченням для гаманців (не залежить від мережі):

- **основний PIN** відкриває справжній профіль;
- **duress PIN** відкриває приманку — повноцінний профіль із власними налаштуваннями;
- **panic PIN** тихо перезаписує справжній профіль випадковими даними й відкриває приманку.

Формат файлу описано в [docs/SPEC.md](docs/SPEC.md) (v0.1, чернетка, без аудиту).

**Що готово, ухвалені рішення й наступні кроки — [docs/STATUS.md](docs/STATUS.md).**

## Структура

| Шлях | Що там |
| --- | --- |
| `crates/duress-core` | Rust-ядро: формат, KDF, розблокування, panic, управління профілями, BIP-85 |
| `crates/duress-ffi` | Прив'язки UniFFI (Kotlin, Swift, Python, Dart), UniFFI 0.31.2 |
| `crates/duress-dart-gen` | Генератор Dart-прив'язок на uniffi-dart (закріплений коміт тегу `v0.2.1+v0.31.2`) |
| `demo/flutter` | Flutter-демо: справжній, duress і panic PIN на одному екрані; наскрізний тест на Android та iOS ([скріншоти](demo/flutter/README.md)) |
| `ios/` | Swift-пакет з XCFramework (iPhone + симулятор) і тестами; `scripts/build-ios.sh` збирає бібліотеки й генерує Swift |
| `android/` | Android-бібліотека (Gradle) з Kotlin-прив'язками й інструментальними тестами; `scripts/build-android.sh` збирає `.so` і генерує Kotlin |
| `dart/duress` | Dart-пакет: `pubspec`, build hook для Native Assets, тести; згенерований код і бібліотека не в git |
| `scripts/gen-bindings.sh` | Збирає `duress-ffi` і генерує прив'язки в `bindings/` та `dart/duress` (не в git) |
| `tests/python` | Smoke-тест згенерованих Python-прив'язок |
| `test-vectors/v1` | Тест-вектори формату для перевірки інших реалізацій (див. SPEC §11) |
| `docs/SPEC.md` | Специфікація формату й алгоритму розблокування |
| `docs/INTEGRATION.md` | Чекліст інтеграції в гаманець: секрет пристрою, метадані ОС, UI, бекапи |
| `reference/python` | Незалежна реалізація читача на чистому Python за SPEC (лише для тестів) |

Байти, що перетинають межу FFI (`secret`, `settings`, ключі), на боці Kotlin/Swift/Python — звичайні копії
й не затираються в пам'яті.

Dart-прив'язки генерує [uniffi-dart](https://github.com/Uniffi-Dart/uniffi-dart) (MIT, статус «experimental»).
Він прив'язаний до однієї версії uniffi-rs, тому `duress-ffi` закріплено на UniFFI `=0.31.2`; оновлювати обидва
разом. Build hook зараз реєструє лише бібліотеку для хост-платформи — для Android/iOS потрібні зібрані під кожну
ціль бібліотеки.

## Короткий приклад

```rust
use duress_core::{CreateOptions, FileStorage, Profile, Vault, VaultOptions};

let vault = Vault::new(FileStorage::new("files/c7"), VaultOptions {
    device_secret: Some(secret_from_keystore()), // R13: апаратний секрет пристрою
    ..Default::default()
});
let mut admin = vault.create(CreateOptions::default(), b"482915", Profile::new(real_seed, settings))?;
let decoy = admin.add_decoy(b"1379", Profile::new(decoy_seed, decoy_settings))?;
admin.add_panic(b"0000", decoy, &[])?;

let session = vault.unlock(pin)?; // сесія не повідомляє, який профіль відкрито
```

Приманку можна вивести з основної сід-фрази через BIP-85 (`duress_core::bip85`); індекси сумісні з Coldcard.

## Розробка

```bash
cargo test
```

```bash
scripts/gen-bindings.sh && python3 tests/python/test_bindings.py
```

```bash
cd dart/duress && dart pub get && dart test
```

Незалежна Python-реалізація проти тест-векторів і сумісність файлів у обидва боки:

```bash
python3 -I reference/python/check_vectors.py
```

```bash
python3 tests/python/test_interop.py
```

Перевірка генерації тест-векторів і їх повторна генерація:

```bash
cargo test -p duress-core --features insecure-test-rng
```

```bash
cargo run -p duress-core --example gen_vectors --features insecure-test-rng
```

Тести, крім звичайних, включають:
- `tests/model.rs` — модельний property-тест: випадкові послідовності дій адміністратора й розблокувань
  звіряються з еталонною моделлю (справжній профіль зникає лише після panic PIN; panic стирає рівно свої цілі);
- property-тести розбору слотів і заголовка на випадкових і пошкоджених даних (`src/format.rs`).

## Ліцензія

На вибір: [MIT](LICENSE-MIT) або [Apache-2.0](LICENSE-APACHE).
