#!/bin/sh

set -e

apk update
apk upgrade
apk add gcc make coreutils musl-dev glib-dev readline-dev libeconf-dev
apk add glib-static readline-static ncurses-static zlib-static util-linux-static pcre2-static libeconf-static
apk cache purge

build_dir=../build
cd /keepassxc-unlock/src
make all-static BUILD_DIR=$build_dir PRODUCT_ID="$1" PRODUCT_LCASE="$2" PRODUCT_VERSION="$3" \
     STATIC_LIBS="-ltinfo -lpcre2-8 -lffi -lz -lintl -lmount -lblkid -leconf" \
     EXTRA_DEFINES="-DSTATIC_MUSL_BUILD=1"
strip -g $build_dir/*-all-`uname -m`-static
chown --no-dereference --reference unlock.c $build_dir/*-static
