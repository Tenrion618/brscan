# помощь

Инструмент на чистом C с несколькими POSIX-вызовами. Единственная внешняя
библиотека — libbrotlidec, она нужна `probe` и `scan`. Сборка — один Makefile.

## сборка и тесты

    make
    make check

Тестам нужны `curl`, `python3` и `sha256sum`. Сборка с санитайзерами:

    make clean
    make CFLAGS="-O1 -g -fsanitize=address,undefined" \
         LDFLAGS="-fsanitize=address,undefined"
    make check

Если в дистрибутиве libbrotli 1.2.0 или более старая, `probe` сообщит, что
локальная сборка уязвима. Это ожидаемо; тесты сервера всё равно проходят.

## коммиты

Одно изменение на коммит. Пишите, что изменилось и зачем, а не какие файлы
тронули. Примеры:

    server: keep the hold queue sorted by deadline
    probe: bound connect and the whole run with a deadline
    readme: fix the Apple versions and the bandwidth table

## pull request

- опишите баг и как его воспроизвести
- для багов, зависящих от таймингов, укажите версии libbrotli и ядра
- не добавляйте зависимость там, где хватает стандартной библиотеки
- не переформатируйте код, который не относится к делу

English version: [CONTRIBUTING.md](CONTRIBUTING.md).
