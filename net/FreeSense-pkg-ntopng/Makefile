# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
PORTNAME=	FreeSense-pkg-ntopng
DISTVERSION=	0
CATEGORIES=	net
DISTFILES=

MAINTAINER=	dev@freesense.org
COMMENT=	Configure ntopng traffic analysis on FreeSense
WWW=		https://www.ntop.org/
LICENSE=	APACHE20

USES=		php:cli,flavors
FLAVORS=	php86
IGNORE_WITH_PHP=	82 83 84 85
USE_PHP=	dom
RUN_DEPENDS=	${LOCALBASE}/libexec/freesense-daemon-exec:sysutils/FreeSense-native \
		${LOCALBASE}/bin/ntopng:net/ntopng \
		${LOCALBASE}/bin/redis-server:databases/redis \
		${LOCALBASE}/bin/curl:ftp/curl \
		${LOCALBASE}/share/fonts/webfonts/arial.ttf:x11-fonts/webfonts \
		${LOCALBASE}/bin/acyclic:graphics/graphviz
LIB_DEPENDS=	libmaxminddb.so:net/libmaxminddb
NO_ARCH=	yes
NO_BUILD=	yes
NO_CONFIGURE=	yes
WRKSRC=		${WRKDIR}
SUB_FILES=	pkg-post-install pkg-pre-deinstall
PKGPOSTINSTALL=	${WRKDIR}/pkg-post-install
PKGPREDEINSTALL=	${WRKDIR}/pkg-pre-deinstall

.include "../../Mk/bsd.freesense-package.mk"

do-install:
.for file in FreeSense/lib/Packages/Ntopng/NtopngPolicy.php \
		FreeSense/lib/Packages/Ntopng/Settings.php \
		FreeSense/lib/Packages/Ntopng/NtopngConfiguration.php \
		FreeSense/lib/Packages/Ntopng/NtopngSecrets.php \
		FreeSense/lib/Packages/Ntopng/NtopngGeoIp.php \
		FreeSense/lib/Packages/Ntopng/NtopngRuntime.php \
		FreeSense/lib/Packages/Ntopng/NtopngService.php \
		share/FreeSense/web-packages/ntopng.json share/FreeSense/lang/ntopng/de_DE.json share/FreeSense/lang/ntopng/da_DK.json \
		www/assets/packages/ntopng/page.js
	${MKDIR} ${STAGEDIR}${PREFIX}/${file:H}
	${INSTALL_DATA} ${FILESDIR}/usr/local/${file} ${STAGEDIR}${PREFIX}/${file}
.endfor
.for file in sbin/freesense-ntopng etc/rc.d/freesense_ntopng
	${MKDIR} ${STAGEDIR}${PREFIX}/${file:H}
	${INSTALL_SCRIPT} -m 0555 ${FILESDIR}/usr/local/${file} ${STAGEDIR}${PREFIX}/${file}
.endfor

.include <bsd.port.mk>
