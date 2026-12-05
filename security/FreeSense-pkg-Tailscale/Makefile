# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
PORTNAME=	FreeSense-pkg-Tailscale
DISTVERSION=	0
CATEGORIES=	security
DISTFILES=

MAINTAINER=	dev@freesense.org
COMMENT=	Manage the Tailscale node, authentication, routes and status on FreeSense
WWW=		https://tailscale.com/
LICENSE=	APACHE20

USES=		php:cli,flavors
FLAVORS=	php86
IGNORE_WITH_PHP=	82 83 84 85
RUN_DEPENDS=	${LOCALBASE}/FreeSense/lib/System/SupervisedDaemon.php:security/FreeSense-system@php86 \
		tailscale>0:security/tailscale
NO_ARCH=	yes
NO_BUILD=	yes
NO_CONFIGURE=	yes
WRKSRC=		${WRKDIR}
SUB_FILES=	pkg-post-install pkg-pre-deinstall
PKGPOSTINSTALL=	${WRKDIR}/pkg-post-install
PKGPREDEINSTALL=	${WRKDIR}/pkg-pre-deinstall

.include "../../Mk/bsd.freesense-package.mk"

do-install:
	${MKDIR} ${STAGEDIR}${PREFIX}/FreeSense/lib/Packages/Tailscale ${STAGEDIR}${PREFIX}/www/assets/packages/tailscale \
		${STAGEDIR}${PREFIX}/share/FreeSense/web-packages ${STAGEDIR}${PREFIX}/etc/rc.d ${STAGEDIR}${PREFIX}/sbin
.for file in AuthPage.php Settings.php StatusPage.php Subnet.php TailscaleCommands.php TailscaleConfig.php TailscalePolicy.php TailscaleRuntime.php
	${INSTALL_DATA} ${FILESDIR}/usr/local/FreeSense/lib/Packages/Tailscale/${file} \
		${STAGEDIR}${PREFIX}/FreeSense/lib/Packages/Tailscale/
.endfor
	${INSTALL_DATA} ${FILESDIR}/usr/local/www/assets/packages/tailscale/page.js ${STAGEDIR}${PREFIX}/www/assets/packages/tailscale/
.for file in tailscale.json tailscale-auth.json tailscale-status.json
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/web-packages/${file} ${STAGEDIR}${PREFIX}/share/FreeSense/web-packages/
.endfor
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/sbin/freesense-tailscale ${STAGEDIR}${PREFIX}/sbin/
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/etc/rc.d/freesense_tailscaled ${STAGEDIR}${PREFIX}/etc/rc.d/
	${MKDIR} ${STAGEDIR}${PREFIX}/share/FreeSense/lang/tailscale
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/lang/tailscale/de_DE.json ${STAGEDIR}${PREFIX}/share/FreeSense/lang/tailscale/
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/lang/tailscale/da_DK.json ${STAGEDIR}${PREFIX}/share/FreeSense/lang/tailscale/

.include <bsd.port.mk>
