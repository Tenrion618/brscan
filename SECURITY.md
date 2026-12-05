# security

brscan triggers a memory corruption bug on purpose. Treat every run as a
potentially crashing, potentially exploitable action.

## reporting

Open a private security advisory on GitHub or mail the maintainer. Do not open a
public issue for a bug that can crash the scanner or leak memory. Include the
version, the platform, the libbrotli version and a reproducer if you have one.

## scope

- the HTTP server, the probe and the payload generator in this repository
- the default routes `/oob`, `/report`, `/brscan.js`, `/stats`, `/healthz` and `/`
- the build and deployment files

The CVE itself is upstream: report decoder bugs to the Brotli project. Apple
platform bugs go to Apple.

## supported versions

The latest release and `main`. Older tags get fixes only when the bug is
trivial to backport.

## deploying

Do not expose `/oob` to the open internet without a rate limit and a traffic
budget. A request of about a hundred bytes produces a 23 MB response. The
built-in limits are a floor, not a substitute for an edge proxy. Keep `/stats`
and `/report` private if the counters matter to you; client reports are
unauthenticated by design.

Русская версия: [SECURITY.ru.md](SECURITY.ru.md).
