# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
PORTNAME=	FreeSense-pkg-mcast-bridge
DISTVERSION=	0
CATEGORIES=	net
DISTFILES=

MAINTAINER=	dev@freesense.org
COMMENT=	Bridge selected IPv4 and IPv6 multicast channels between internal networks
LICENSE=	APACHE20

USES=		php:cli,flavors
FLAVORS=	php86
IGNORE_WITH_PHP=	82 83 84 85
USE_PHP=	dom
RUN_DEPENDS=	${LOCALBASE}/FreeSense/lib/System/SupervisedDaemon.php:security/FreeSense-system@php86 \
		freesense-mcast-bridge>=1.7.0:net/freesense-mcast-bridge
NO_ARCH=	yes
NO_BUILD=	yes
NO_CONFIGURE=	yes
WRKSRC=		${WRKDIR}
SUB_FILES=	pkg-post-install pkg-pre-deinstall
PKGPOSTINSTALL=	${WRKDIR}/pkg-post-install
PKGPREDEINSTALL=	${WRKDIR}/pkg-pre-deinstall

.include "../../Mk/bsd.freesense-package.mk"

do-install:
	${MKDIR} ${STAGEDIR}${PREFIX}/FreeSense/lib/Packages/MulticastBridge \
		${STAGEDIR}${PREFIX}/share/FreeSense/web-packages ${STAGEDIR}${PREFIX}/etc/rc.d ${STAGEDIR}${PREFIX}/sbin
.for file in BridgeChannel.php BridgePolicy.php BridgeService.php ChannelCatalog.php Settings.php
	${INSTALL_DATA} ${FILESDIR}/usr/local/FreeSense/lib/Packages/MulticastBridge/${file} \
		${STAGEDIR}${PREFIX}/FreeSense/lib/Packages/MulticastBridge/
.endfor
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/web-packages/mcast-bridge.json ${STAGEDIR}${PREFIX}/share/FreeSense/web-packages/
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/sbin/freesense-mcast-bridge ${STAGEDIR}${PREFIX}/sbin/
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/etc/rc.d/freesense_mcast_bridge ${STAGEDIR}${PREFIX}/etc/rc.d/
	${MKDIR} ${STAGEDIR}${PREFIX}/share/FreeSense/lang/mcast-bridge
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/lang/mcast-bridge/de_DE.json ${STAGEDIR}${PREFIX}/share/FreeSense/lang/mcast-bridge/
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/lang/mcast-bridge/da_DK.json ${STAGEDIR}${PREFIX}/share/FreeSense/lang/mcast-bridge/

.include <bsd.port.mk>
