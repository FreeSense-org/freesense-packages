# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
PORTNAME=	FreeSense-pkg-ANDwatch
DISTVERSION=	0
CATEGORIES=	net-mgmt
DISTFILES=

MAINTAINER=	dev@freesense.org
COMMENT=	Monitor address changes on assigned internal interfaces
WWW=		https://www.freesense.org/
LICENSE=	APACHE20

USES=		php:cli,flavors
FLAVORS=	php86
IGNORE_WITH_PHP=	82 83 84 85
USE_PHP=	dom
RUN_DEPENDS=	${LOCALBASE}/FreeSense/lib/Http/Packages/PackageQueryPage.php:security/FreeSense-system@php86 \
		andwatch>=2.1.0:net-mgmt/andwatch
NO_ARCH=	yes
NO_BUILD=	yes
NO_CONFIGURE=	yes
WRKSRC=		${WRKDIR}
SUB_FILES=	pkg-post-install pkg-pre-deinstall
PKGPOSTINSTALL=	${WRKDIR}/pkg-post-install
PKGPREDEINSTALL=	${WRKDIR}/pkg-pre-deinstall

.include "../../Mk/bsd.freesense-package.mk"

do-install:
.for file in FreeSense/lib/Packages/Andwatch/CaptureOptions.php FreeSense/lib/Packages/Andwatch/MonitorPolicy.php \
		FreeSense/lib/Packages/Andwatch/MonitorApproval.php FreeSense/lib/Packages/Andwatch/MonitorRuntime.php \
		FreeSense/lib/Packages/Andwatch/MonitorService.php FreeSense/lib/Packages/Andwatch/MonitorWorker.php \
		FreeSense/lib/Packages/Andwatch/MonitorStorage.php \
		FreeSense/lib/Packages/Andwatch/Records.php FreeSense/lib/Packages/Andwatch/Settings.php FreeSense/lib/Packages/Andwatch/Status.php \
		share/FreeSense/web-packages/andwatch.json share/FreeSense/lang/andwatch/de_DE.json share/FreeSense/lang/andwatch/da_DK.json share/FreeSense/web-packages/andwatch-status.json www/assets/packages/andwatch/page.js
	${MKDIR} ${STAGEDIR}${PREFIX}/${file:H}
	${INSTALL_DATA} ${FILESDIR}/usr/local/${file} ${STAGEDIR}${PREFIX}/${file}
.endfor
.for file in sbin/freesense-andwatch etc/rc.d/freesense_andwatch
	${MKDIR} ${STAGEDIR}${PREFIX}/${file:H}
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/${file} ${STAGEDIR}${PREFIX}/${file}
.endfor

.include <bsd.port.mk>
