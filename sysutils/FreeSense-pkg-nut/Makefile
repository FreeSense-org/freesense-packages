# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
PORTNAME=	FreeSense-pkg-nut
DISTVERSION=	0
CATEGORIES=	sysutils
DISTFILES=

MAINTAINER=	dev@freesense.org
COMMENT=	Network UPS Tools management for FreeSense
WWW=		https://networkupstools.org/
LICENSE=	APACHE20

USES=		php:cli,flavors
FLAVORS=	php86
IGNORE_WITH_PHP=	82 83 84 85
USE_PHP=	dom
RUN_DEPENDS=	${LOCALBASE}/FreeSense/lib/System/SupervisedDaemon.php:security/FreeSense-system@php86 \
		nut>=2.8.5:sysutils/nut
NO_ARCH=	yes
NO_BUILD=	yes
NO_CONFIGURE=	yes
WRKSRC=		${WRKDIR}
SUB_FILES=	pkg-post-install pkg-pre-deinstall
PKGPOSTINSTALL=	${WRKDIR}/pkg-post-install
PKGPREDEINSTALL=	${WRKDIR}/pkg-pre-deinstall

.include "../../Mk/bsd.freesense-package.mk"

do-install:
	${MKDIR} ${STAGEDIR}${PREFIX}/FreeSense/lib/Packages/Nut ${STAGEDIR}${PREFIX}/etc/rc.d ${STAGEDIR}${PREFIX}/sbin \
		${STAGEDIR}${PREFIX}/www/assets/packages/nut ${STAGEDIR}${PREFIX}/share/FreeSense/web-packages
.for file in Settings.php StatusPage.php UpsConfig.php UpsService.php UpsStatus.php
	${INSTALL_DATA} ${FILESDIR}/usr/local/FreeSense/lib/Packages/Nut/${file} ${STAGEDIR}${PREFIX}/FreeSense/lib/Packages/Nut/
.endfor
.for name in nut nut-settings
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/web-packages/${name}.json ${STAGEDIR}${PREFIX}/share/FreeSense/web-packages/
.endfor
.for name in freesense-ups freesense-ups-power
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/sbin/${name} ${STAGEDIR}${PREFIX}/sbin/
.endfor
	${INSTALL_DATA} ${FILESDIR}/usr/local/www/assets/packages/nut/page.js ${STAGEDIR}${PREFIX}/www/assets/packages/nut/
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/etc/rc.d/freesense_ups ${STAGEDIR}${PREFIX}/etc/rc.d/
	${MKDIR} ${STAGEDIR}${PREFIX}/share/FreeSense/lang/nut
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/lang/nut/de_DE.json ${STAGEDIR}${PREFIX}/share/FreeSense/lang/nut/
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/lang/nut/da_DK.json ${STAGEDIR}${PREFIX}/share/FreeSense/lang/nut/

.include <bsd.port.mk>
