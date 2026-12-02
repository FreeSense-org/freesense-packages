# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
PORTNAME=	FreeSense-pkg-Avahi
DISTVERSION=	0
CATEGORIES=	net
DISTFILES=

MAINTAINER=	dev@freesense.org
COMMENT=	Publish and reflect mDNS services on reviewed internal FreeSense networks
WWW=		https://avahi.org/
LICENSE=	APACHE20

USES=		php:cli,flavors
FLAVORS=	php86
IGNORE_WITH_PHP=	82 83 84 85
USE_PHP=	dom
RUN_DEPENDS=	${LOCALBASE}/FreeSense/lib/System/SupervisedDaemon.php:security/FreeSense-system@php86 \
		avahi-app>=0.8:net/avahi-app
NO_ARCH=	yes
NO_BUILD=	yes
NO_CONFIGURE=	yes
WRKSRC=		${WRKDIR}
SUB_FILES=	pkg-post-install pkg-pre-deinstall
PKGPOSTINSTALL=	${WRKDIR}/pkg-post-install
PKGPREDEINSTALL=	${WRKDIR}/pkg-pre-deinstall

.include "../../Mk/bsd.freesense-package.mk"

do-install:
	${MKDIR} ${STAGEDIR}${PREFIX}/FreeSense/lib/Packages/Avahi ${STAGEDIR}${PREFIX}/www/assets/packages/avahi \
		${STAGEDIR}${PREFIX}/share/FreeSense/web-packages ${STAGEDIR}${PREFIX}/etc/rc.d ${STAGEDIR}${PREFIX}/sbin
.for file in AvahiPolicy.php AvahiService.php Settings.php
	${INSTALL_DATA} ${FILESDIR}/usr/local/FreeSense/lib/Packages/Avahi/${file} \
		${STAGEDIR}${PREFIX}/FreeSense/lib/Packages/Avahi/
.endfor
	${INSTALL_DATA} ${FILESDIR}/usr/local/www/assets/packages/avahi/page.js ${STAGEDIR}${PREFIX}/www/assets/packages/avahi/
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/web-packages/avahi.json ${STAGEDIR}${PREFIX}/share/FreeSense/web-packages/
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/sbin/freesense-avahi ${STAGEDIR}${PREFIX}/sbin/
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/etc/rc.d/freesense_avahi ${STAGEDIR}${PREFIX}/etc/rc.d/
	${MKDIR} ${STAGEDIR}${PREFIX}/share/FreeSense/lang/avahi
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/lang/avahi/de_DE.json ${STAGEDIR}${PREFIX}/share/FreeSense/lang/avahi/
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/lang/avahi/da_DK.json ${STAGEDIR}${PREFIX}/share/FreeSense/lang/avahi/

.include <bsd.port.mk>
