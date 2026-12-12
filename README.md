# nuitka-unpack

Быстрый распаковщик и первичный анализатор Windows PE-файлов (`.exe` / `.dll`), собранных с помощью **Nuitka** (Onefile и Standalone), написанный на Rust без внешних зависимостей.

## Что делает программа

1. **Разбирает PE-заголовок** (`MZ` / `PE\0\0`, 32/64-bit, секции и overlay после конца PE).
2. **Ищет контейнер Nuitka Onefile (`KAX` / `KAY`)** в секциях `.rdata`, `.rsrc` или в overlay:
   - **`KAX` (несжатый поток)**: распаковывает все вложенные файлы в `<out_dir>/unpacked/`, затем автоматически находит самый крупный `.dll` или `.exe` (основной скомпилированный модуль) и сканирует его.
   - **`KAY` (сжатый `zstd` поток)**: сохраняет сырой сжатый поток в `<out_dir>/payload.kay.zst` для последующей распаковки.
   - **Без контейнера (Standalone)**: сразу сканирует переданный бинарник.
3. **Сканирует секцию `.rdata`** основного модуля и сохраняет результаты в `<out_dir>/analysis/`:
   - `rdata.bin` — сырой дамп секции `.rdata`.
   - `strings_nuitka.txt` — найденные строки с VA-адресами (маркеры `NUITKA`, `modulecode_`, `.py`, `http` и др.).
   - `scan_meta.json` — метаданные PE (`image_base`, `rdata_va`, `rdata_raw`, количество `NUITKA_PACKAGE_*`, смещения возможных Python `marshal` заголовков `__main__`).

---

## Сборка и запуск

### Сборка из исходников
```powershell
cargo build --release
```
Готовый бинарник появится в `target/release/nuitka_unpack.exe`.

### Запуск
```powershell
.\nuitka_unpack.exe <input.exe> <out_dir>
```
Пример:
```powershell
.\nuitka_unpack.exe C:\path\to\app.exe .\output
```

---

## Краткий туториал: как анализировать и декомпилировать `.exe` от Nuitka

Nuitka **компилирует Python-код в C**, а затем в нативный машинный код (`.exe` / `.dll`), поэтому классические декомпиляторы PyInstaller (`pyinstxtractor` + `uncompyle6`/`pycdc`) здесь напрямую не работают — но процесс разбора выглядит так:

### Шаг 1. Распаковка `.exe`
Запустите:
```powershell
nuitka_unpack.exe target.exe out
```
* Если внутри был **KAX**, файлы появятся в `out/unpacked/`, а анализ основного модуля — в `out/analysis/`.
* Если внутри был **KAY** (`out/payload.kay.zst`), распакуйте его через Python `zstandard` (или `zstd`):
  ```python
  import zstandard as zstd
  with open("out/payload.kay.zst", "rb") as f:
      data = zstd.ZstdDecompressor().decompress(f.read())
  with open("out/payload_kax.bin", "wb") as f:
      f.write(data)
  ```
  Полученный поток имеет формат `KAX` (UTF-16LE имя файла с `\0` + `u64` размер + данные файла).

### Шаг 2. Разведка по строкам и модулям
Откройте `out/analysis/strings_nuitka.txt` и `out/analysis/scan_meta.json`:
* Строки `NUITKA_PACKAGE_*` и `modulecode_*` показывают список всех Python-модулей, скомпилированных в бинарник.
* Смещения `marshal_main_hits` указывают на возможные встроенные Python `marshal` code-объекты (если часть кода или константы хранятся в маршализованном виде).

### Шаг 3. Декомпиляция нативного кода (`modulecode_*`)
Поскольку Nuitka компилирует логику в C:
1. Откройте основной `.exe` или `.dll` из `out/unpacked/` в **Ghidra**, **IDA Pro** или **Binary Ninja**.
2. Найдите функции, начинающиеся с `modulecode_` (например, `modulecode___main__`), или перейдите по VA-адресам из `strings_nuitka.txt` (`0x...`) через перекрёстные ссылки (XREFs).
3. Декомпилятор (F5 в IDA / Decompiler в Ghidra) покажет C-код, сгенерированный Nuitka: вызовы `CALL_FUNCTION_*`, обращения к константам и модулям из `.rdata` легко восстанавливаются обратно в логику Python.

### Шаг 4. Если нашлись `marshal`-объекты
Если `marshal_main_hits` не пустой или в `rdata.bin` есть байткод Python, его можно выгрузить по смещению из `rdata.bin` и дизассемблировать стандартным модулем `dis` или восстановить через `pycdc`.
