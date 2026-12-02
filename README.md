<img src="https://user-images.githubusercontent.com/1423657/55069501-8348c400-5084-11e9-9931-fefe0f9874a7.png" width=200/>


CaptAgent
=========

### The Next-Generation HEP Capture Agent for [Homer](https://github.com/sipcapture/homer)
-------------
![HEP](https://img.shields.io/badge/proto-hep_eep-blue.svg)
![HEP](https://img.shields.io/badge/proto-sip-brightgreen.svg)
![HEP](https://img.shields.io/badge/proto-rtcp-brightgreen.svg)
![HEP](https://img.shields.io/badge/proto-rtcp_xr-brightgreen.svg)
![HEP](https://img.shields.io/badge/proto-rtp_stats-brightgreen.svg)
![HEP](https://img.shields.io/badge/proto-ss7_isup-brightgreen.svg)
![HEP](https://img.shields.io/badge/proto-epan-orange.svg)
![HEP](https://img.shields.io/badge/proto-diameter-orange.svg)
![HEP](https://img.shields.io/badge/proto-tls_rsa-orange.svg)

Captagent is a powerful, flexible, completely modular HEP packet capture and mirroring framework for RTC, ready for _(virtually)_ any kind of IP protocol and encapsulation method - past, present - and future.

### Status
[![Build Packages](https://github.com/sipcapture/captagent/actions/workflows/build.yml/badge.svg)](https://github.com/sipcapture/captagent/actions/workflows/build.yml)
[![Latest Release](https://img.shields.io/github/v/release/sipcapture/captagent)](https://github.com/sipcapture/captagent/releases/latest)

### Get Started
Setup & Configuration instructions are available on the Project [Wiki](https://github.com/sipcapture/captagent/wiki/Installation)

### Install from Packages
Prebuilt `.deb` and `.rpm` packages are attached to every [release](https://github.com/sipcapture/captagent/releases/latest) for:
- Debian 12 (bookworm) and Debian 13 (trixie): `captagent_<version>.<codename>.amd64.deb`
- Rocky Linux 8, 9 and 10: `captagent-<version>.el<N>.rocky.x86_64.rpm`

Install the file for your system with your package manager so runtime dependencies are pulled in, for example:

```
sudo apt install ./captagent_<version>.bookworm.amd64.deb
sudo dnf install ./captagent-<version>.el9.rocky.x86_64.rpm
```

### Build Dependencies (DEB/RPM)

For local builds, install the required development tools and libraries first.

Debian/Ubuntu packages:
- m4
- automake
- autoconf
- libtool
- make
- gcc
- flex
- libfl-dev
- bison
- libexpat-dev
- libpcap-dev
- libjson-c-dev
- libuv1-dev

RHEL/Fedora packages:
- m4
- automake
- autoconf
- libtool
- make
- gcc
- flex
- flex-devel
- bison
- expat-devel
- libpcap-devel
- json-c-devel
- libuv-devel

Optional auto-install helper:
- The build script supports an opt-in dependency bootstrap for DEB/RPM systems.
- Run with AUTO_INSTALL_DEPS=1 to let build.sh install Flex and libfl/flex-devel automatically before autoreconf.
- Example: AUTO_INSTALL_DEPS=1 ./build.sh

-------------

### Support
If you found a bug or issue with the code, please raise an Issue on the project tracker.

If you want to send a PR, please make sure to indent your code using our [format script](https://github.com/sipcapture/captagent/blob/master/format_code.sh)

If you have specific questions or require professional support please contact us at support@sipcapture.org

![HomerFlow](http://i.imgur.com/U7UBI.png)


### Developers
Contributions to our project are always welcome! If you intend to participate and help us improve CAPTAGENT, we kindly ask you to sign a [CLA (Contributor License Agreement)](https://cla-assistant.io/sipcapture/captagent) and coordinate at best with the existing team via the [homer-dev](http://groups.google.com/group/homer-dev) mailing list.


----------

##### If you use CAPTAGENT in production, please consider supporting us with a [donation](https://www.paypal.com/cgi-bin/webscr?cmd=_donations&business=donation%40sipcapture%2eorg&lc=US&item_name=SIPCAPTURE&no_note=0&currency_code=EUR&bn=PP%2dDonationsBF%3abtn_donateCC_LG%2egif%3aNonHostedGuest)

[![Donate](https://www.paypalobjects.com/en_US/i/btn/btn_donateCC_LG.gif)](https://www.paypal.com/cgi-bin/webscr?cmd=_donations&business=donation%40sipcapture%2eorg&lc=US&item_name=SIPCAPTURE&no_note=0&currency_code=EUR&bn=PP%2dDonationsBF%3abtn_donateCC_LG%2egif%3aNonHostedGuest)
