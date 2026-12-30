#!/usr/bin/env bash
set -euo pipefail
umask 077
unset CLASSPATH JAVA_TOOL_OPTIONS _JAVA_OPTIONS JDK_JAVA_OPTIONS
exec python3 -B launcher/study.py "$@"
