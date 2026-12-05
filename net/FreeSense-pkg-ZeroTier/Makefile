# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
PORTNAME=	FreeSense-pkg-ZeroTier
DISTVERSION=	0
CATEGORIES=	net
DISTFILES=

MAINTAINER=	dev@freesense.org
COMMENT=	Manage ZeroTier networks, route consent and peers on FreeSense
WWW=		https://www.zerotier.com/
LICENSE=	APACHE20

USES=		php:cli,flavors
FLAVORS=	php86
IGNORE_WITH_PHP=	82 83 84 85
RUN_DEPENDS=	${LOCALBASE}/FreeSense/lib/System/GuardedCommand.php:security/FreeSense-system@php86 \
		zerotier>=1.16.0:net/zerotier
NO_ARCH=	yes
NO_BUILD=	yes
NO_CONFIGURE=	yes
WRKSRC=		${WRKDIR}
SUB_FILES=	pkg-post-install pkg-pre-deinstall
PKGPOSTINSTALL=	${WRKDIR}/pkg-post-install
PKGPREDEINSTALL=	${WRKDIR}/pkg-pre-deinstall

.include "../../Mk/bsd.freesense-package.mk"

do-install:
	${MKDIR} ${STAGEDIR}${PREFIX}/FreeSense/lib/Packages/ZeroTier ${STAGEDIR}${PREFIX}/www/assets/packages/zerotier \
		${STAGEDIR}${PREFIX}/share/FreeSense/web-packages ${STAGEDIR}${PREFIX}/etc/rc.d ${STAGEDIR}${PREFIX}/sbin
.for file in PeersPage.php Settings.php ZeroTierCli.php ZeroTierPolicy.php ZeroTierService.php
	${INSTALL_DATA} ${FILESDIR}/usr/local/FreeSense/lib/Packages/ZeroTier/${file} \
		${STAGEDIR}${PREFIX}/FreeSense/lib/Packages/ZeroTier/
.endfor
	${INSTALL_DATA} ${FILESDIR}/usr/local/www/assets/packages/zerotier/page.js ${STAGEDIR}${PREFIX}/www/assets/packages/zerotier/
.for file in zerotier.json zerotier-peers.json
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/web-packages/${file} ${STAGEDIR}${PREFIX}/share/FreeSense/web-packages/
.endfor
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/sbin/freesense-zerotier ${STAGEDIR}${PREFIX}/sbin/
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/etc/rc.d/freesense_zerotier ${STAGEDIR}${PREFIX}/etc/rc.d/
	${MKDIR} ${STAGEDIR}${PREFIX}/share/FreeSense/lang/zerotier
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/lang/zerotier/de_DE.json ${STAGEDIR}${PREFIX}/share/FreeSense/lang/zerotier/
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/lang/zerotier/da_DK.json ${STAGEDIR}${PREFIX}/share/FreeSense/lang/zerotier/

.include <bsd.port.mk>
