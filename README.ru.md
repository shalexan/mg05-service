# mg05-service

[English](README.md)

Утилита диагностики и анализа прошивки Toshiba **MG05ACA800E**. В исследованном GX1A ошибка одного бита в заводском блоке `010Ch/DN` останавливала загрузку Media FW и блокировала запись. Восстановление исходного бита через SATA в Windows вернуло запись после перезапуска.

- [Архитектура прошивки](docs/firmware-architecture.md) — адреса Flash и RAM, сервисные ATA-команды, загрузка Media FW, состояния `7788h`, `99AAh`, `3344h`, `BBCCh` и диагностические коды.
- [Формат внутренней телеметрии](docs/telemetry.md) — RC4, разметка A2, форматы `FREE`, `UART`, `ERRL`, `GETP` и `TSLD`.
- [Разбор ремонта GX1A](docs/gx1a-dn-case.md) — причинная цепочка, проверка считанной Flash и результат на диске.

## Диагностика

Запуск из корня репозитория с Python 3.10 или новее. Живые команды рассчитаны на Linux с прямым SATA и правами на ATA pass-through. `/dev/sdX` обозначает диск целиком.

```sh
sudo python3 -m mg05_service collect /dev/sdX --out capture.zip
python3 -m mg05_service decode-logs capture.zip --out timeline.txt
python3 -m mg05_service diagnose --capture capture.zip
```

`collect` сохраняет сырые ATA-ответы и журналы, разобранные секции и ошибки захвата. `decode-logs --json` выдаёт структурированные данные. `diagnose DEVICE` собирает подтверждения с диска, а `--rom IMAGE` добавляет проверку образа Flash. Исторический UART и последний TSLD-старт учитываются отдельно.

## Flash и заводские параметры

| Команда | Назначение |
| --- | --- |
| `read-rom DEVICE --serial SERIAL --out DIR` | Два независимых чтения Flash с проверкой совпадения. |
| `read-flash DEVICE --serial SERIAL --out DIR --region factory` | Чтение области параметров. Доступны `image`, `factory`, `tail` и диапазон `--offset` / `--length` внутри известного окна 1 МиБ. |
| `read-cp DEVICE --serial SERIAL --out DIR` | Сервисный экспорт `020Ch/CS`. |
| `inspect-rom IMAGE` / `inspect-cp IMAGE` | Проверки кода и таблица CP с адресами, XOR и уровнем достоверности назначения. |
| `compare-rom ROM1 ROM2` | Поиск различий в коде, заводских параметрах, калибровке и неизвестных областях. |
| `make-dn-candidate ROM1 ROM2 --out FILE` | Подготовка отдельного образа для известного дефекта `010Ch/DN`. |
| `program-rom DEVICE` | Экспериментальное восстановление GX1A. Первый запуск готовит план, применение требует этого плана и повторной сверки. [Порядок работы](README.md#experimental-programming) |

`010Ch/DN` хранит коэффициенты фильтра позиционирования головок. `020Ch/CS` — отдельный заводской параметр, на котором подтверждён сервисный экспорт. Подробности сверки и алгоритмы XOR приведены в [документации прошивки](docs/firmware-architecture.md#factory-parameters-and-service-commands).

Для эмуляции на собственных образах доступен [офлайн-прогон GX0B/GX1A](docs/firmware-architecture.md#offline-replay). Сервисные команды Linux имеют экспериментальный статус. Архивы и образы содержат данные конкретного диска.

## Лицензия

Copyright (c) 2026 shalexan

Код и документация распространяются под [GNU General Public License](LICENSE) версии 2 или любой более поздней версии (`GPL-2.0-or-later`).
