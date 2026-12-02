# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
PORTNAME=	FreeSense-pkg-Status_Traffic_Totals
DISTVERSION=	0
CATEGORIES=	net
DISTFILES=

MAINTAINER=	dev@freesense.org
COMMENT=	Historical traffic reports on assigned FreeSense interfaces
WWW=		https://humdi.net/vnstat/
LICENSE=	APACHE20

USES=		php:cli,flavors
FLAVORS=	php86
IGNORE_WITH_PHP=	82 83 84 85
USE_PHP=	dom
RUN_DEPENDS=	FreeSense-system>=0:security/FreeSense-system@php86 \
		vnstat>=2.14:net/vnstat
NO_ARCH=	yes
NO_BUILD=	yes
NO_CONFIGURE=	yes
WRKSRC=		${WRKDIR}
SUB_FILES=	pkg-post-install pkg-pre-deinstall
PKGPOSTINSTALL=	${WRKDIR}/pkg-post-install
PKGPREDEINSTALL=	${WRKDIR}/pkg-pre-deinstall

.include "../../Mk/bsd.freesense-package.mk"

do-install:
	${MKDIR} ${STAGEDIR}${PREFIX}/FreeSense/lib/Packages/TrafficTotals ${STAGEDIR}${PREFIX}/www/assets/packages/traffic-totals \
		${STAGEDIR}${PREFIX}/share/FreeSense/web-packages ${STAGEDIR}${PREFIX}/etc/rc.d ${STAGEDIR}${PREFIX}/sbin
.for file in Collector.php Database.php History.php Settings.php
	${INSTALL_DATA} ${FILESDIR}/usr/local/FreeSense/lib/Packages/TrafficTotals/${file} \
		${STAGEDIR}${PREFIX}/FreeSense/lib/Packages/TrafficTotals/
.endfor
	${INSTALL_DATA} ${FILESDIR}/usr/local/www/assets/packages/traffic-totals/page.js ${STAGEDIR}${PREFIX}/www/assets/packages/traffic-totals/
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/web-packages/traffic-totals.json ${STAGEDIR}${PREFIX}/share/FreeSense/web-packages/
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/sbin/freesense-traffic-totals ${STAGEDIR}${PREFIX}/sbin/
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/etc/rc.d/freesense_traffic_totals ${STAGEDIR}${PREFIX}/etc/rc.d/
	${MKDIR} ${STAGEDIR}${PREFIX}/share/FreeSense/package-services
	${ECHO_CMD} freesense_traffic_totals > ${STAGEDIR}${PREFIX}/share/FreeSense/package-services/${PORTNAME}
	${MKDIR} ${STAGEDIR}${PREFIX}/share/FreeSense/lang/status-traffic-totals
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/lang/status-traffic-totals/de_DE.json ${STAGEDIR}${PREFIX}/share/FreeSense/lang/status-traffic-totals/
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/lang/status-traffic-totals/da_DK.json ${STAGEDIR}${PREFIX}/share/FreeSense/lang/status-traffic-totals/

.include <bsd.port.mk>
