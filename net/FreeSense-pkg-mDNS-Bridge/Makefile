# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
PORTNAME=	FreeSense-pkg-mDNS-Bridge
DISTVERSION=	0
CATEGORIES=	net
DISTFILES=

MAINTAINER=	dev@freesense.org
COMMENT=	Relay selected mDNS services between assigned FreeSense networks
WWW=		https://github.com/dennypage/mdns-bridge
LICENSE=	APACHE20

USES=		php:cli,flavors
FLAVORS=	php86
IGNORE_WITH_PHP=	82 83 84 85
USE_PHP=	dom
RUN_DEPENDS=	${LOCALBASE}/FreeSense/lib/System/SupervisedDaemon.php:security/FreeSense-system@php86 \
		mdns-bridge>=2.2.0:net/mdns-bridge
NO_ARCH=	yes
NO_BUILD=	yes
NO_CONFIGURE=	yes
WRKSRC=		${WRKDIR}
SUB_FILES=	pkg-post-install pkg-pre-deinstall
PKGPOSTINSTALL=	${WRKDIR}/pkg-post-install
PKGPREDEINSTALL=	${WRKDIR}/pkg-pre-deinstall

.include "../../Mk/bsd.freesense-package.mk"

do-install:
	${MKDIR} ${STAGEDIR}${PREFIX}/FreeSense/lib/Packages/MdnsBridge \
		${STAGEDIR}${PREFIX}/share/FreeSense/web-packages ${STAGEDIR}${PREFIX}/etc/rc.d ${STAGEDIR}${PREFIX}/sbin
.for file in BridgePolicy.php BridgeService.php Settings.php
	${INSTALL_DATA} ${FILESDIR}/usr/local/FreeSense/lib/Packages/MdnsBridge/${file} \
		${STAGEDIR}${PREFIX}/FreeSense/lib/Packages/MdnsBridge/
.endfor
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/web-packages/mdns-bridge.json ${STAGEDIR}${PREFIX}/share/FreeSense/web-packages/
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/sbin/freesense-mdns-bridge ${STAGEDIR}${PREFIX}/sbin/
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/etc/rc.d/freesense_mdns_bridge ${STAGEDIR}${PREFIX}/etc/rc.d/
	${MKDIR} ${STAGEDIR}${PREFIX}/share/FreeSense/lang/mdns-bridge
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/lang/mdns-bridge/de_DE.json ${STAGEDIR}${PREFIX}/share/FreeSense/lang/mdns-bridge/
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/lang/mdns-bridge/da_DK.json ${STAGEDIR}${PREFIX}/share/FreeSense/lang/mdns-bridge/

.include <bsd.port.mk>
