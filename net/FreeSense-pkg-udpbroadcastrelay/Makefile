# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
PORTNAME=	FreeSense-pkg-udpbroadcastrelay
DISTVERSION=	0
CATEGORIES=	net
DISTFILES=

MAINTAINER=	dev@freesense.org
COMMENT=	Relay selected IPv4 UDP broadcasts between internal FreeSense networks
LICENSE=	APACHE20

USES=		php:cli,flavors
FLAVORS=	php86
IGNORE_WITH_PHP=	82 83 84 85
USE_PHP=	dom
RUN_DEPENDS=	${LOCALBASE}/FreeSense/lib/System/SupervisedDaemon.php:security/FreeSense-system@php86 \
		udpbroadcastrelay>=1.1:net/udpbroadcastrelay
NO_ARCH=	yes
NO_BUILD=	yes
NO_CONFIGURE=	yes
WRKSRC=		${WRKDIR}
SUB_FILES=	pkg-post-install pkg-pre-deinstall
PKGPOSTINSTALL=	${WRKDIR}/pkg-post-install
PKGPREDEINSTALL=	${WRKDIR}/pkg-pre-deinstall

.include "../../Mk/bsd.freesense-package.mk"

do-install:
	${MKDIR} ${STAGEDIR}${PREFIX}/FreeSense/lib/Packages/UdpRelay \
		${STAGEDIR}${PREFIX}/share/FreeSense/web-packages ${STAGEDIR}${PREFIX}/etc/rc.d ${STAGEDIR}${PREFIX}/sbin
.for file in RelayCatalog.php RelayService.php RelaySlot.php Settings.php
	${INSTALL_DATA} ${FILESDIR}/usr/local/FreeSense/lib/Packages/UdpRelay/${file} \
		${STAGEDIR}${PREFIX}/FreeSense/lib/Packages/UdpRelay/
.endfor
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/web-packages/udp-broadcast-relay.json ${STAGEDIR}${PREFIX}/share/FreeSense/web-packages/
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/sbin/freesense-udp-relay ${STAGEDIR}${PREFIX}/sbin/
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/etc/rc.d/freesense_udp_relay ${STAGEDIR}${PREFIX}/etc/rc.d/
	${MKDIR} ${STAGEDIR}${PREFIX}/share/FreeSense/lang/udpbroadcastrelay
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/lang/udpbroadcastrelay/de_DE.json ${STAGEDIR}${PREFIX}/share/FreeSense/lang/udpbroadcastrelay/
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/lang/udpbroadcastrelay/da_DK.json ${STAGEDIR}${PREFIX}/share/FreeSense/lang/udpbroadcastrelay/

.include <bsd.port.mk>
