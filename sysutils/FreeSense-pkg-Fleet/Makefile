# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
PORTNAME=	FreeSense-pkg-Fleet
DISTVERSION=	0
CATEGORIES=	sysutils
DISTFILES=

MAINTAINER=	dev@freesense.org
COMMENT=	Enroll a FreeSense monitor node from a Fleet Factory handoff
WWW=		https://freesense.org/
LICENSE=	APACHE20

USES=		php:cli,flavors
FLAVORS=	php86
IGNORE_WITH_PHP=	82 83 84 85
USE_PHP=	dom filter sodium
RUN_DEPENDS=	${LOCALBASE}/FreeSense/lib/Fleet/FactorySeed.php:security/FreeSense-system@php86 \
		nginx-lite>0:www/nginx-lite
NO_ARCH=	yes
SUB_FILES=	pkg-pre-deinstall
PKGPREDEINSTALL=	${WRKDIR}/pkg-pre-deinstall
NO_BUILD=	yes
NO_CONFIGURE=	yes
WRKSRC=		${WRKDIR}

.include "../../Mk/bsd.freesense-package.mk"

do-install:
	${MKDIR} ${STAGEDIR}${PREFIX}/etc/rc.d ${STAGEDIR}${PREFIX}/libexec ${STAGEDIR}${PREFIX}/www/assets/packages/fleet-controller ${STAGEDIR}${PREFIX}/www/assets/packages/fleet-dashboard
	${MKDIR} ${STAGEDIR}${PREFIX}/FreeSense/lib/Packages/Fleet \
		${STAGEDIR}${PREFIX}/www/assets/packages/fleet ${STAGEDIR}${PREFIX}/share/FreeSense/web-packages ${STAGEDIR}${PREFIX}/sbin
.for file in ControllerCatalog.php ControllerDashboard.php ControllerEndpoint.php ControllerHttp.php ControllerKeys.php ControllerPage.php ControllerTransport.php ControllerVault.php EnrollmentReply.php EnrollmentServer.php JoinProof.php MonitorAccess.php NodeEnrollment.php NodeFiles.php NodeJoin.php PinnedController.php Status.php
	${INSTALL_DATA} ${FILESDIR}/usr/local/FreeSense/lib/Packages/Fleet/${file} ${STAGEDIR}${PREFIX}/FreeSense/lib/Packages/Fleet/
.endfor
	${INSTALL_DATA} ${FILESDIR}/usr/local/www/assets/packages/fleet/page.js ${STAGEDIR}${PREFIX}/www/assets/packages/fleet/
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/web-packages/fleet.json ${STAGEDIR}${PREFIX}/share/FreeSense/web-packages/
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/sbin/freesense-fleet ${STAGEDIR}${PREFIX}/sbin/

.for page in fleet-controller fleet-dashboard
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/web-packages/${page}.json ${STAGEDIR}${PREFIX}/share/FreeSense/web-packages/
	${INSTALL_DATA} ${FILESDIR}/usr/local/www/assets/packages/${page}/page.js ${STAGEDIR}${PREFIX}/www/assets/packages/${page}/
.endfor
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/libexec/freesense-fleet-enrollment ${STAGEDIR}${PREFIX}/libexec/
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/sbin/freesense-fleet-controller ${STAGEDIR}${PREFIX}/sbin/
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/etc/rc.d/freesense_fleet_controller ${STAGEDIR}${PREFIX}/etc/rc.d/

.include <bsd.port.mk>
