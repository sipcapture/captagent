#!/bin/bash
set -euo pipefail
#
# Captagent - Rocky Linux 10 Builder
#

VERSION_MAJOR="6.4"
VERSION_MINOR="5"
PROJECT_NAME="captagent"
OS="rocky"
VERSION_OS="el10"

export CODE_VERSION="${VERSION_MAJOR}.${VERSION_MINOR}"
export TMP_DIR=/tmp/build

# pkgconfig
dnf -y install pkgconfig

dnf -y install dnf-plugins-core
# CRB (CodeReady Builder) provides the -devel packages (libuv-devel, ...)
dnf -y config-manager --set-enabled crb

dnf -y update

# gcc - make
dnf -y install gcc make autoconf automake libtool m4

# flex (libfl/flex-devel not needed: configure uses AC_PROG_LEX([noyywrap]))
dnf -y install flex

# libuv
dnf -y install libuv libuv-devel

# git
dnf -y install git

# ruby - fpm
dnf -y install ruby ruby-devel rpm-build rubygems
gem install --no-document fpm -v 1.17.0

# openssl
dnf -y install openssl-devel

# various
dnf -y install json-c-devel expat-devel libpcap-devel bison

# Only the libraries the binaries actually link (see readelf -d)
DEPENDENCY="expat,json-c,libpcap,libuv";

cp -Rp ${TMP_DIR}/captagent_build .
cd captagent_build

# BUILD
./build.sh

# CONFIGURE
./configure

# Create dir for Captagent
TMP_CAPT=/tmp/captagent
mkdir -p ${TMP_CAPT}

# MAKE and MAKE INSTALL
make
make DESTDIR=${TMP_CAPT} install

# clean set
rm -rf  ${TMP_CAPT}/usr/local/captagent/etc/captagent/*
# copy configs
cp -Rp ${TMP_DIR}/captagent_build/conf/* ${TMP_CAPT}/usr/local/captagent/etc/captagent/

# Configs
mkdir -p ${TMP_CAPT}/etc/systemd/system/
mkdir -p ${TMP_CAPT}/etc/init.d/
mkdir -p ${TMP_CAPT}/etc/sysconfig/

# Service
cp init/el/captagent.service ${TMP_CAPT}/etc/systemd/system/
cp init/el/captagent.sysconfig ${TMP_CAPT}/etc/sysconfig/captagent
cp init/el/captagent.init ${TMP_CAPT}/etc/init.d/captagent
chmod +x ${TMP_CAPT}/etc/init.d/captagent

# FPM CAPTAGENT
fpm -s dir -t rpm -C ${TMP_CAPT} \
        --name ${PROJECT_NAME} --version ${CODE_VERSION} \
        -p "captagent-${VERSION_MAJOR}.${VERSION_MINOR}.${VERSION_OS}.${OS}.x86_64.rpm" \
        --config-files /usr/local/${PROJECT_NAME}/etc/${PROJECT_NAME} --config-files /etc/sysconfig/${PROJECT_NAME} \
        --iteration 10 --depends ${DEPENDENCY} --description "${PROJECT_NAME} ${CODE_VERSION}" .


ls -alF *.rpm
cp -v *.rpm ${TMP_DIR}
rm -rf captagent_build
echo "done!"
