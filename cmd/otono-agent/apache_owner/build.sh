#!/bin/sh
# Builds mod_otono_owner.so next to its source. Needs gcc and httpd-devel, on the oldest system served.
set -eu
cd "$(dirname "$0")"
gcc -std=gnu11 -O2 -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers -Werror -fPIC -shared \
	-fstack-protector-strong -Wl,-z,relro,-z,now,--build-id=none -s \
	$(apr-1-config --cppflags --includes) $(apu-1-config --includes) -I/usr/include/httpd \
	-o mod_otono_owner.so mod_otono_owner.c
