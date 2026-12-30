# Runtime image advisory comparison

The previous Alpine 3.24 image produced these 11 Docker Scout results. Package and fix information below are scanner output, not an exploitability assessment.

| CVE | Package and version | Severity | Scanner fixed version |
| --- | --- | --- | --- |
| CVE-2026-38753 | pkg:apk/alpine/busybox@1.37.0-r35?os_name=alpine&os_version=3.24 | UNSPECIFIED | 1.38.0-r10 |
| CVE-2026-38754 | pkg:apk/alpine/busybox@1.37.0-r35?os_name=alpine&os_version=3.24 | UNSPECIFIED | 1.38.0-r2 |
| CVE-2026-38755 | pkg:apk/alpine/busybox@1.37.0-r35?os_name=alpine&os_version=3.24 | UNSPECIFIED | 1.38.0-r13 |
| CVE-2026-56392 | pkg:apk/alpine/coreutils@9.11-r0?os_name=alpine&os_version=3.24 | LOW | not fixed |
| CVE-2016-2781 | pkg:apk/alpine/coreutils@9.11-r0?os_name=alpine&os_version=3.24 | MEDIUM | not fixed |
| CVE-2026-56391 | pkg:apk/alpine/coreutils@9.11-r0?os_name=alpine&os_version=3.24 | MEDIUM | not fixed |
| CVE-2025-60876 | pkg:apk/alpine/busybox@1.37.0-r35?os_name=alpine&os_version=3.24 | MEDIUM | 1.38.0-r11 |
| CVE-2026-124747 | pkg:apk/alpine/busybox@1.37.0-r35?os_name=alpine&os_version=3.24 | HIGH | 1.38.0-r12 |
| CVE-2026-107891 | pkg:apk/alpine/musl@1.2.6-r3?os_name=alpine&os_version=3.24 | HIGH | 1.2.6-r6 |
| CVE-2026-119586 | pkg:apk/alpine/sqlite@3.54.1-r1?os_name=alpine&os_version=3.24 | HIGH | 3.55.0-r0 |
| CVE-2026-140044 | pkg:apk/alpine/busybox@1.37.0-r35?os_name=alpine&os_version=3.24 | HIGH | 1.38.0-r9 |

The replacement copies the musl-compatible Temurin 21 JRE onto Alpine 3.25, installs runtime libraries and CA certificates, and excludes the previous coreutils and SQLite packages. A fresh Docker Scout scan of `noor-reviewer-alpine325:local` reported zero matches. This is a point-in-time scanner result, not proof that the JRE or its dependencies have no vulnerabilities. Maven tests: 41 passed. ARM64 container checks: health, non-root UID 10001, read-only root, 768 MiB memory, 2 CPUs, signature rejection and persistent replay after restart passed. Earlier Ubuntu and distroless trials reported advisories and were not adopted.
