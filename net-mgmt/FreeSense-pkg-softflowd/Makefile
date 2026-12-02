# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
PORTNAME=	FreeSense-pkg-softflowd
DISTVERSION=	0
CATEGORIES=	net-mgmt
DISTFILES=

MAINTAINER=	dev@freesense.org
COMMENT=	Configure NetFlow and IPFIX export on assigned firewall interfaces
WWW=		https://github.com/irino/softflowd
LICENSE=	APACHE20

USES=		php:cli,flavors
FLAVORS=	php86
IGNORE_WITH_PHP=	82 83 84 85
USE_PHP=	dom
RUN_DEPENDS=	${LOCALBASE}/libexec/freesense-daemon-exec:sysutils/FreeSense-native \
		softflowd>=1.0.0:net-mgmt/softflowd
NO_ARCH=	yes
NO_BUILD=	yes
NO_CONFIGURE=	yes
WRKSRC=		${WRKDIR}
SUB_FILES=	pkg-post-install pkg-pre-deinstall
PKGPOSTINSTALL=	${WRKDIR}/pkg-post-install
PKGPREDEINSTALL=	${WRKDIR}/pkg-pre-deinstall

.include "../../Mk/bsd.freesense-package.mk"

do-install:
.for file in FreeSense/lib/Packages/Softflowd/FlowPolicy.php FreeSense/lib/Packages/Softflowd/Settings.php \
		FreeSense/lib/Packages/Softflowd/FlowRuntime.php FreeSense/lib/Packages/Softflowd/FlowService.php FreeSense/lib/Packages/Softflowd/FlowWorker.php \
		share/FreeSense/web-packages/softflowd.json share/FreeSense/lang/softflowd/de_DE.json share/FreeSense/lang/softflowd/da_DK.json www/assets/packages/softflowd/page.js
	${MKDIR} ${STAGEDIR}${PREFIX}/${file:H}
	${INSTALL_DATA} ${FILESDIR}/usr/local/${file} ${STAGEDIR}${PREFIX}/${file}
.endfor
.for file in sbin/freesense-softflowd etc/rc.d/freesense_softflowd
	${MKDIR} ${STAGEDIR}${PREFIX}/${file:H}
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/${file} ${STAGEDIR}${PREFIX}/${file}
.endfor

.include <bsd.port.mk>
