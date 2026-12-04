# IsoLister

[Русский](#русский) · [English](#english)

[![Release](https://img.shields.io/github/v/release/chuikoff/ISO_Lister)](https://github.com/chuikoff/ISO_Lister/releases)
[![License: MIT](https://img.shields.io/github/license/chuikoff/ISO_Lister)](LICENSE)
[![Total Commander](https://img.shields.io/badge/Total%20Commander-WLX-green.svg)](https://www.ghisler.com/)
[![Windows](https://img.shields.io/badge/Windows-x86%20%7C%20x64-lightgrey.svg)](#)

Плагин просмотра (WLX) для Total Commander: быстрый анализ образов дисков в Lister (F3 / Ctrl+Q) без монтирования, в стиле Rufus.  
Lister (WLX) plugin for [Total Commander](https://www.ghisler.com/) — fast disk image analysis in the viewer (F3 / Ctrl+Q), Rufus-style.

---

## Русский

### Назначение

**IsoLister** — плагин просмотра (Lister) для Total Commander. Анализирует образы дисков **без монтирования**: показывает тип ФС, загрузочность, редакции Windows, дистрибутив Linux, разметку raw-образов и структуру Apple DMG. Работает в полном Lister (**F3**) и в быстром просмотре (**Ctrl+Q**).

### Внешний вид

| Windows ISO | Linux ISO |
|---|---|
| ![Windows ISO](docs/windows.png) | ![Linux ISO](docs/linux.png) |
| **Тёмная тема** | **Узкое окно** |
| ![Тёмная тема](docs/dark.png) | ![Узкое окно](docs/narrow.png) |

- **Шапка** в цвете системы (Windows — синий, Ubuntu — оранжевый, Debian — красный, Alpine — тёмно-синий…, остальные — цвет по метке): название ОС/редакции или метка тома, строка «формат · размер · ФС · загрузочный», плашка с ключевым фактом (x64 · BIOS + UEFI).
- **Шесть плиток**: ОС, сборка/версия, архитектура, загрузка (BIOS/UEFI, предупреждение Secure Boot), размер, редакции/обходы Win11 (для raw-образов — разметка, разделы, ФС, неразмечено).
- **Секции в две колонки** (одна — уже 700 px), таблицы (редакции WIM, крупнейшие файлы, список файлов, Boot Catalog) — на всю ширину. Статусы ✅/❌/⚠️ — цветные точки.
- **Ctrl+A / Ctrl+C** копируют тот же текстовый отчёт, что и раньше; клик/Shift/протяжка выделяют строки, ПКМ — «Копировать значение/строку/всё».
- Поиск TC (**F7**) подсвечивает совпадение и прокручивает к нему; плитки перестраиваются 6 → 3 → 2; учитывается DPI монитора.

### Поддерживаемые форматы

| Расширение | Тип | Что определяется |
|------------|-----|------------------|
| `.iso` | ISO 9660 / UDF | Метка тома, Joliet, Rock Ridge, El Torito, UEFI/BIOS, Windows/Linux |
| `.img` | Raw-образ диска | MBR/GPT, разделы, FAT/NTFS/Ext2-4/Btrfs/XFS/Squashfs/Swap, UUID, загрузочный код |
| `.bin` | Raw dump | То же, что `.img` (MBR/GPT по сигнатурам / размеру) |
| `.vhd` / `.vhdx` | Hyper-V | Метаданные VHD; fixed VHD — разбор MBR/GPT |
| `.wim` / `.esd` | Windows Imaging | Standalone WIM/ESD: MSWIM, число образов, таблица редакций |
| `.dmg` | Apple UDIF | koly/blkx, GPT, HFS+/APFS, EFI, версия установщика macOS |

### Использование

Откройте образ в Total Commander: **F3** — полный Lister, **Ctrl+Q** — быстрый просмотр. Поиск: **Ctrl+F** / **F7**. **Ctrl+A / Ctrl+C** копируют текстовый отчёт.

### Что показывает отчёт

**Сводка (как Rufus)** — в начале отчёта:
- тип файловой системы (ISO 9660, UDF, Joliet, Rock Ridge);
- Boot Marker, UEFI bootloaders и подписи bootmgr;
- **Detected** — Windows (25H2/22H2, сборка, обходы проверок Win11), Linux (дистрибутив, архитектура);
- **Uses** — EFI, BIOS, install.wim/esd, live squashfs;
- таблица **редакций WIM** (имя, EditionID, версия, язык).

**Подробности** (полный Lister, F3):
- PVD/SVD ISO 9660, UDF NSR, El Torito Boot Catalog;
- раздел **Windows** — выпуск (25H2/22H2), ei.cfg, канал, редакции из XML WIM/ESD;
- раздел **Linux** — `/.disk/info`, casper, ядро, initrd;
- крупнейшие файлы, конфиги, опционально — полный список файлов и Boot Catalog.

В **Ctrl+Q** выводится **компактная сводка** (без PVD/UDF и технических таблиц); отключается через `CompactQuickView=0`. Настройка TC `ShrinkBitmap` («вписать в окно») на объём отчёта не влияет.

### Требования

- Total Commander **32- или 64-бит** (в архиве `IsoLister.wlx` и `IsoLister.wlx64`).
- Windows.

### Установка

1. Скачайте [последний релиз](https://github.com/chuikoff/ISO_Lister/releases): `ISO_Lister_v<версия>.zip`.
2. Откройте архив в Total Commander — появится диалог автоустановки (`pluginst.inf`).
3. Путь по умолчанию: `%COMMANDER_PATH%\Plugins\ISO_Lister\`.
4. **Полностью перезапустите Total Commander.**
5. Откройте `.iso` / `.img` / `.dmg` / `.wim` / `.esd` → **F3** или **Ctrl+Q**.

В архиве оба варианта плагина: `IsoLister.wlx` (32-bit TC) и `IsoLister.wlx64` (64-bit TC); TC выбирает нужный автоматически.

**Рекомендуется:** поставить IsoLister на **позицию 0** в списке Lister-плагинов (*Конфигурация → Плагины → Lister-плагины (.WLX)*).

### Файлы после установки

```
%COMMANDER_PATH%\Plugins\ISO_Lister\
  IsoLister.wlx      — 32-bit
  IsoLister.wlx64    — 64-bit
  README.md
  LICENSE
```

### Ограничения: `.img` и конфликт с Imagine / IrfanView

Total Commander классифицирует `.img` как **MULTIMEDIA** (картинки). Плагины без `MULTIMEDIA` в detect для таких файлов **игнорируются**.

Detect-строка в DLL (v1.1.5+):

```
EXT="ISO" | EXT="DMG" | (MULTIMEDIA & EXT="IMG" & [510]=85 & [511]=170) | ... | (MULTIMEDIA & EXT="IMG" & SIZE>50000000)
```

Сигнатуры: MBR `55 AA`, ISO9660 `CD001`, либо размер > 50 МБ. Голый `EXT="IMG"` не используется (картинки GEM/Imagine).

Если `.img` не открывается:
1. Перезапустите TC, в настройках плагина нажмите **«По умолчанию»**.
2. У **Imagine** / **IrfanView** замените голый `MULTIMEDIA` на список расширений **без** `IMG`.
3. Включите `DebugLog=1` и проверьте `%TEMP%\IsoLister.log` — должна быть строка `ListLoadW: file=...img`.

### Настройки

Файл настроек ищется в следующем порядке (приоритет сверху вниз):
1. `ISO_Lister.ini` (или `IsoLister.ini`) прямо в папке плагина рядом с DLL (`%COMMANDER_PATH%\Plugins\ISO_Lister\ISO_Lister.ini`).
2. Секция `[IsoLister]` в `%APPDATA%\GHISLER\lsplugin.ini`.
3. Секция `[IsoLister]` в `wincmd.ini`:

| Параметр | По умолчанию | Описание |
|----------|--------------|----------|
| `FullScan` | `0` | `1` — полный обход ISO9660 + UDF (медленно) |
| `Verbose` | `0` | `1` — подробный PVD/Path Table/UDF NSR и т.п. |
| `ShowFileList` | `0` | `1` — список файлов в отчёте |
| `ShowBootEntries` | `0` | `1` — все записи El Torito Boot Catalog |
| `ScanDepth` | `6` | Глубина каталогов при `FullScan=1` |
| `MaxNodes` | `40000` | Лимит узлов при полном скане |
| `MaxFileList` | `1000` | Макс. файлов в списке |
| `CompactQuickView` | `1` | `1` — компактная сводка в быстром просмотре (Ctrl+Q); `0` — полный отчёт и там |
| `DebugLog` | `0` (Release) / `1` (Debug) | `1` — писать диагностику в `%TEMP%\IsoLister.log` |
| `Language` | `auto` | Язык отчёта: `auto` (по TC), `RUS`, `ENG` |
| `Theme` | `auto` | Цветовая тема: `auto`, `light`, `dark` (приоритетнее `Dark`) |
| `Dark` | `2` | `0` — светлая, `1` — тёмная, `2` — авто (по TC) |

Язык UI: если задан параметр `Language=RUS` или `Language=ENG` в `[IsoLister]`, используется он. Иначе определяется по Total Commander: если в `wincmd.ini` `LanguageIni`/`LanguageDll` содержит **RUS** — русский отчёт; иначе **английский**.

Тёмная тема (по порядку): `[IsoLister] Theme=auto|light|dark` → прежний `Dark=0|1` (`2` = авто) → флаг тёмного режима, который передаёт TC 11+ → для старых TC прежняя эвристика (`[Configuration] DarkMode`, `[Lister] BgColor`, яркость окна Lister). Тема Windows **не** используется — у TC свой переключатель `cm_SwitchDarkMode`.

Вид: owner-drawn окно в стиле APK Lister — шапка, плитки, секции; данные те же, что в текстовом отчёте, копирование отдаёт отчёт без изменений.

Поиск в Lister: **Ctrl+F** / F7 (ListSearchText).

```ini
[IsoLister]
FullScan=0
Verbose=0
Dark=2
ShowFileList=0
ShowBootEntries=0
CompactQuickView=1
DebugLog=0
; Theme=auto|light|dark (v1.2.0+, приоритетнее Dark)
```

### Сборка

Код: `IsoLister.cpp` — анализ и текстовый отчёт; `IsoModel.cpp` — разбор отчёта для вида; `IsoView.cpp` — отрисовка; `IsoPlugin.cpp` — WLX-экспорты.

Версия: `gen_version.ps1` / `tools/gen_version.sh` пишут `version_auto.h` из `git describe` (тег `vX.Y.Z` + коммиты). Файл `VERSION` задаёт готовящийся релиз: пока он новее последнего тега, сборка получает `X.Y.Z.0`.

MinGW (Linux/WSL, кросс-компиляция): `make` → `build/IsoLister.wlx`, `build/IsoLister.wlx64`, `build/IsoListerTest.exe`, тест-хост; `make test FIXTURES=папка` — отчёты по образам под Wine; `make dist` → `dist_box/ISO_Lister_vX.Y.Z.zip`.

Visual Studio 2022, компонент «Разработка классических приложений на C++».

```bat
MSBuild IsoLister.sln /p:Configuration=Release /p:Platform=x64
MSBuild IsoLister.sln /p:Configuration=Release /p:Platform=x86
```

Упаковка ZIP: `.\installer\pack_release.ps1`

### Тесты

```powershell
.\test\run_test.ps1
```

### Лицензия

MIT — см. [LICENSE](LICENSE).

---

## English

### Overview

**IsoLister** is a Total Commander Lister (WLX) plugin. It inspects disk images **without mounting**: filesystem type, boot capability, Windows editions, Linux distro metadata, raw partition layout, and Apple DMG structure. Works in full Lister (**F3**) and Quick View (**Ctrl+Q**).

### Look

Screenshots: see the Russian section above (`docs/windows.png`, `docs/linux.png`, `docs/dark.png`, `docs/narrow.png`).

- **Hero band** in the system's colour (Windows blue, Ubuntu orange, Debian red, Alpine dark blue…, otherwise a colour derived from the label): OS/edition or volume label, "format · size · FS · bootable" line, and a pill with the key fact (x64 · BIOS + UEFI).
- **Six tiles**: OS, build/version, architecture, boot (BIOS/UEFI, Secure Boot warning), size, editions/Win11 bypasses (raw disk images: layout, partitions, file systems, unallocated).
- **Two-column sections** (one column below 700 px); tables (WIM editions, largest files, file list, Boot Catalog) span the full width. ✅/❌/⚠️ become coloured dots.
- **Ctrl+A / Ctrl+C** copy the same plain-text report as before; click/Shift/drag select rows, right-click offers copy value/line/all.
- TC search (**F7**) highlights and scrolls to the match; tiles reflow 6 → 3 → 2; per-monitor DPI aware.

### Supported formats

| Extension | Type | Detected information |
|-----------|------|----------------------|
| `.iso` | ISO 9660 / UDF | Volume label, Joliet, Rock Ridge, El Torito, UEFI/BIOS, Windows/Linux |
| `.img` | Raw disk image | MBR/GPT, partitions, FAT/NTFS/Ext2-4/Btrfs/XFS/Squashfs/Swap, UUID, boot code |
| `.bin` | Raw dump | Same as `.img` (MBR/GPT by signature / size) |
| `.vhd` / `.vhdx` | Hyper-V | VHD metadata; fixed VHD — MBR/GPT layout |
| `.wim` / `.esd` | Windows Imaging | Standalone WIM/ESD: MSWIM, image count, editions table |
| `.dmg` | Apple UDIF | koly/blkx, GPT, HFS+/APFS, EFI, macOS installer version |

### Usage

Open an image in Total Commander: **F3** — full Lister, **Ctrl+Q** — Quick View. Search: **Ctrl+F** / **F7**. **Ctrl+A / Ctrl+C** copy the text report.

### Report contents

**Summary (Rufus-style)** at the top:
- filesystem type (ISO 9660, UDF, Joliet, Rock Ridge);
- Boot Marker, UEFI bootloaders, bootmgr signatures;
- **Detected** — Windows (25H2/22H2, build, Win11 bypasses), Linux (distro, architecture);
- **Uses** — EFI, BIOS, install.wim/esd, live squashfs;
- **WIM editions** table (name, EditionID, version, language).

**Details** (full Lister, F3):
- ISO 9660 PVD/SVD, UDF NSR, El Torito Boot Catalog;
- **Windows** — release (25H2/22H2), ei.cfg, channel, editions from WIM/ESD XML;
- **Linux** — `/.disk/info`, casper, kernel, initrd;
- largest files, config hits; optional full file list and Boot Catalog.

**Ctrl+Q** shows a **compact summary** only (no PVD/UDF technical blocks); set `CompactQuickView=0` to get the full report there too. TC's `ShrinkBitmap` (fit to window) setting does not affect the report.

### Requirements

- **32- or 64-bit** Total Commander (the archive contains `IsoLister.wlx` and `IsoLister.wlx64`).
- Windows.

### Installation

1. Download the [latest release](https://github.com/chuikoff/ISO_Lister/releases): `ISO_Lister_v<version>.zip`.
2. Open the ZIP in Total Commander — auto-install dialog appears (`pluginst.inf`).
3. Default path: `%COMMANDER_PATH%\Plugins\ISO_Lister\`.
4. **Restart Total Commander completely.**
5. Open `.iso` / `.img` / `.dmg` / `.wim` / `.esd` → **F3** or **Ctrl+Q**.

The package includes both `IsoLister.wlx` (32-bit TC) and `IsoLister.wlx64` (64-bit TC); TC picks the correct one.

**Recommended:** place IsoLister at **position 0** in Lister plugins (*Configuration → Plugins → Lister plugins (.WLX)*).

### Installed files

```
%COMMANDER_PATH%\Plugins\ISO_Lister\
  IsoLister.wlx      — 32-bit
  IsoLister.wlx64    — 64-bit
  README.md
  LICENSE
```

### Limitations: `.img` vs Imagine / IrfanView

Total Commander treats `.img` as **MULTIMEDIA** (images). Plugins without `MULTIMEDIA` in the detect string are **skipped** for such files.

Built-in detect (v1.1.5+):

```
EXT="ISO" | EXT="DMG" | (MULTIMEDIA & EXT="IMG" & [510]=85 & [511]=170) | ... | (MULTIMEDIA & EXT="IMG" & SIZE>50000000)
```

Signatures: MBR `55 AA`, ISO9660 `CD001`, or size > 50 MB. Bare `EXT="IMG"` is not used (GEM/Imagine pictures).

If `.img` does not open:
1. Restart TC; in plugin settings click **Default** to reload detect from DLL.
2. Narrow **Imagine** / **IrfanView** detect to image extensions **excluding** `IMG`.
3. Set `DebugLog=1` and check `%TEMP%\IsoLister.log` — look for `ListLoadW: file=...img`.

### Settings

Settings are searched in the following order (top to bottom priority):
1. `ISO_Lister.ini` (or `IsoLister.ini`) directly in the plugin directory next to the DLL (`%COMMANDER_PATH%\Plugins\ISO_Lister\ISO_Lister.ini`).
2. Section `[IsoLister]` in `%APPDATA%\GHISLER\lsplugin.ini`.
3. Section `[IsoLister]` in `wincmd.ini`:

| Option | Default | Description |
|--------|---------|-------------|
| `FullScan` | `0` | `1` — full ISO9660 + UDF tree walk (slow) |
| `Verbose` | `0` | `1` — full PVD/Path Table/UDF NSR details |
| `ShowFileList` | `0` | `1` — file list in report |
| `ShowBootEntries` | `0` | `1` — full El Torito Boot Catalog table |
| `ScanDepth` | `6` | Directory depth when `FullScan=1` |
| `MaxNodes` | `40000` | Node limit for full scan |
| `MaxFileList` | `1000` | Max files in list |
| `CompactQuickView` | `1` | `1` — compact summary in Quick View (Ctrl+Q); `0` — full report there too |
| `DebugLog` | `0` (Release) / `1` (Debug) | `1` — write diagnostics to `%TEMP%\IsoLister.log` |
| `Language` | `auto` | UI language: `auto` (follow TC), `RUS`, `ENG` |
| `Theme` | `auto` | Color theme: `auto`, `light`, `dark` (takes precedence over `Dark`) |
| `Dark` | `2` | `0` — force light, `1` — force dark, `2` — auto (follow TC) |

UI language: if `Language=RUS` or `Language=ENG` is set under `[IsoLister]`, it is used directly. Otherwise follows Total Commander: if `wincmd.ini` `LanguageIni`/`LanguageDll` contains **RUS** → Russian report; otherwise **English**.

Dark theme (in order): `[IsoLister] Theme=auto|light|dark` → legacy `Dark=0|1` (`2` = auto) → the dark-mode flag TC 11+ passes to the plugin → for older TC the previous heuristic (`[Configuration] DarkMode`, `[Lister] BgColor`, Lister window brightness). The Windows theme is **not** used — TC has its own `cm_SwitchDarkMode`.

View: owner-drawn window in the APK Lister style — hero, tiles, sections; the data is exactly the text report, and copying returns that report unchanged.

Search in Lister: **Ctrl+F** / F7 (`ListSearchText`).

```ini
[IsoLister]
FullScan=0
Verbose=0
Dark=2
ShowFileList=0
ShowBootEntries=0
CompactQuickView=1
DebugLog=0
; Theme=auto|light|dark (v1.2.0+, overrides Dark)
```

### Build

Code: `IsoLister.cpp` — analysis and the text report; `IsoModel.cpp` — parses the report for the view; `IsoView.cpp` — drawing; `IsoPlugin.cpp` — WLX exports.

Version: `gen_version.ps1` / `tools/gen_version.sh` write `version_auto.h` from `git describe` (tag `vX.Y.Z` + commits). The `VERSION` file names the release being prepared: while it is newer than the last tag, builds are `X.Y.Z.0`.

MinGW (Linux/WSL cross-compile): `make` → `build/IsoLister.wlx`, `build/IsoLister.wlx64`, `build/IsoListerTest.exe`, test host; `make test FIXTURES=dir` — reports for images under Wine; `make dist` → `dist_box/ISO_Lister_vX.Y.Z.zip`.

Visual Studio 2022 with «Desktop development with C++».

```bat
MSBuild IsoLister.sln /p:Configuration=Release /p:Platform=x64
MSBuild IsoLister.sln /p:Configuration=Release /p:Platform=x86
```

Package ZIP: `.\installer\pack_release.ps1`

### Tests

```powershell
.\test\run_test.ps1
```

### License

MIT — see [LICENSE](LICENSE).

---

## Support / Поддержка

Если модуль помог — можно поддержать автора на Boosty.  
If this module helped you, you can support the author on Boosty:

**[Поддержать на Boosty / Support on Boosty](https://boosty.to/chuikoff)**
