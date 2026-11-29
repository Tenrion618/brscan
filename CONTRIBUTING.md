# contributing

The tool is plain C with a few POSIX calls. The only library dependency is
libbrotlidec for `probe` and `scan`; the build is a single Makefile.

## build and test

    make
    make check

The tests need `curl`, `python3` and `sha256sum`. For a sanitizer build:

    make clean
    make CFLAGS="-O1 -g -fsanitize=address,undefined" \
         LDFLAGS="-fsanitize=address,undefined"
    make check

If your distro ships brotli 1.2.0 or older, `probe` will report the local build
as vulnerable. That is expected; the server tests still run.

## commits

One change per commit. Say what changed and why, not which files you touched.
Examples:

    server: keep the hold queue sorted by deadline
    probe: bound connect and the whole run with a deadline
    readme: fix the Apple versions and the bandwidth table

## pull requests

- describe the bug and how you reproduced it
- mention the libbrotli and kernel versions if the change is timing related
- do not add a dependency for something the standard library can do
- do not reformat unrelated code

Русская версия: [CONTRIBUTING.ru.md](CONTRIBUTING.ru.md).
