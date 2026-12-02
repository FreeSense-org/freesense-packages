# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
PORTNAME=	FreeSense-pkg-bind
DISTVERSION=	0
CATEGORIES=	dns
DISTFILES=

MAINTAINER=	dev@freesense.org
COMMENT=	Configure scoped authoritative BIND DNS on FreeSense
WWW=		https://www.isc.org/bind/
LICENSE=	APACHE20

USES=		php:cli,flavors
FLAVORS=	php86
IGNORE_WITH_PHP=	82 83 84 85
USE_PHP=	dom
RUN_DEPENDS=	${LOCALBASE}/libexec/freesense-daemon-exec:sysutils/FreeSense-native \
		bind920>=9.20.2:dns/bind920
NO_ARCH=	yes
NO_BUILD=	yes
NO_CONFIGURE=	yes
WRKSRC=		${WRKDIR}
SUB_FILES=	pkg-post-install pkg-pre-deinstall
PKGPOSTINSTALL=	${WRKDIR}/pkg-post-install
PKGPREDEINSTALL=	${WRKDIR}/pkg-pre-deinstall

.include "../../Mk/bsd.freesense-package.mk"

do-install:
.for file in FreeSense/lib/Packages/Bind/BindConfiguration.php FreeSense/lib/Packages/Bind/BindPolicy.php \
		FreeSense/lib/Packages/Bind/BindRecords.php FreeSense/lib/Packages/Bind/BindRuntime.php \
		FreeSense/lib/Packages/Bind/BindService.php FreeSense/lib/Packages/Bind/BindSockets.php \
		FreeSense/lib/Packages/Bind/BindWorkspace.php FreeSense/lib/Packages/Bind/BindZone.php FreeSense/lib/Packages/Bind/Settings.php \
		share/FreeSense/web-packages/bind.json share/FreeSense/lang/bind/de_DE.json share/FreeSense/lang/bind/da_DK.json www/assets/packages/bind/page.js
	${MKDIR} ${STAGEDIR}${PREFIX}/${file:H}
	${INSTALL_DATA} ${FILESDIR}/usr/local/${file} ${STAGEDIR}${PREFIX}/${file}
.endfor
.for file in sbin/freesense-bind etc/rc.d/freesense_bind
	${MKDIR} ${STAGEDIR}${PREFIX}/${file:H}
	${INSTALL_SCRIPT} -m 0555 ${FILESDIR}/usr/local/${file} ${STAGEDIR}${PREFIX}/${file}
.endfor

.include <bsd.port.mk>
