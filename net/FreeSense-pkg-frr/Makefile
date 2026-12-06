# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
PORTNAME=	FreeSense-pkg-frr
DISTVERSION=	0
CATEGORIES=	net
DISTFILES=

MAINTAINER=	dev@freesense.org
COMMENT=	Dynamic routing (BGP, OSPF, OSPF6, RIP, BFD) with FRR for FreeSense
LICENSE=	APACHE20

USES=		php:cli,flavors
FLAVORS=	php86
IGNORE_WITH_PHP=	82 83 84 85
USE_PHP=	dom
RUN_DEPENDS=	${LOCALBASE}/FreeSense/lib/System/SupervisedDaemon.php:security/FreeSense-system@php86 \
		frr10>=0:net/frr10 \
		frr10-pythontools>=0:net/frr10-pythontools
NO_ARCH=	yes
NO_BUILD=	yes
NO_CONFIGURE=	yes
WRKSRC=		${WRKDIR}
SUB_FILES=	pkg-pre-deinstall
PKGPREDEINSTALL=	${WRKDIR}/pkg-pre-deinstall

.include "../../Mk/bsd.freesense-package.mk"

do-install:
	${MKDIR} ${STAGEDIR}${PREFIX}/FreeSense/lib/Packages/Frr \
		${STAGEDIR}${PREFIX}/share/FreeSense/web-packages ${STAGEDIR}${PREFIX}/www/assets/packages/frr \
		${STAGEDIR}${PREFIX}/share/FreeSense/lang/frr
.for file in BfdPage BgpPage Context Editor FormPage GlobalPage Ospf6Page OspfPage Raw Renderer RipPage Rules Service Spec StatusPage Store
	${INSTALL_DATA} ${FILESDIR}/usr/local/FreeSense/lib/Packages/Frr/${file}.php ${STAGEDIR}${PREFIX}/FreeSense/lib/Packages/Frr/
.endfor
.for id in frr frr-bfd frr-bgp frr-ospf frr-ospf6 frr-rip frr-status
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/web-packages/${id}.json ${STAGEDIR}${PREFIX}/share/FreeSense/web-packages/
.endfor
	${INSTALL_DATA} ${FILESDIR}/usr/local/www/assets/packages/frr/page.js ${STAGEDIR}${PREFIX}/www/assets/packages/frr/
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/lang/frr/de_DE.json ${STAGEDIR}${PREFIX}/share/FreeSense/lang/frr/
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/lang/frr/da_DK.json ${STAGEDIR}${PREFIX}/share/FreeSense/lang/frr/

.include <bsd.port.mk>
