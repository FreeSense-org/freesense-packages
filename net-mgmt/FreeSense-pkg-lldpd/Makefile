# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0

PORTNAME=	FreeSense-pkg-lldpd
DISTVERSION=	1.0.0
CATEGORIES=	net-mgmt
DISTFILES=

MAINTAINER=	dev@freesense.org
COMMENT=	Manage LLDP discovery and inspect link neighbors on FreeSense
WWW=		https://lldpd.github.io/
LICENSE=	APACHE20

USES=		php:cli,flavors
USE_PHP=	dom
FLAVORS=	php86
IGNORE_WITH_PHP=	82 83 84 85
RUN_DEPENDS=	${LOCALBASE}/sbin/lldpd:net-mgmt/lldpd \
		${LOCALBASE}/FreeSense/lib/Http/Packages/PackagePage.php:security/FreeSense-system@php86
NO_ARCH=	yes
NO_BUILD=	yes
NO_CONFIGURE=	yes
WRKSRC=		${WRKDIR}

SUB_FILES=	pkg-pre-deinstall pkg-post-install
PKGPREDEINSTALL=	${WRKDIR}/pkg-pre-deinstall
PKGPOSTINSTALL=	${WRKDIR}/pkg-post-install

.include "../../Mk/bsd.freesense-package.mk"

do-install:
.for file in FreeSense/lib/Packages/Lldp/LldpLinks.php FreeSense/lib/Packages/Lldp/LldpPolicy.php FreeSense/lib/Packages/Lldp/LldpProtocols.php FreeSense/lib/Packages/Lldp/LldpRuntime.php FreeSense/lib/Packages/Lldp/LldpService.php FreeSense/lib/Packages/Lldp/Settings.php FreeSense/lib/Packages/Lldp/Status.php share/FreeSense/web-packages/lldp.json share/FreeSense/lang/lldpd/de_DE.json share/FreeSense/lang/lldpd/da_DK.json share/FreeSense/web-packages/lldp-settings.json www/assets/packages/lldp/page.js
	${MKDIR} ${STAGEDIR}${PREFIX}/${file:H}
	${INSTALL_DATA} ${FILESDIR}${PREFIX}/${file} ${STAGEDIR}${PREFIX}/${file}
.endfor
.for file in etc/rc.d/freesense_lldp sbin/freesense-lldp
	${MKDIR} ${STAGEDIR}${PREFIX}/${file:H}
	${INSTALL_SCRIPT} ${FILESDIR}${PREFIX}/${file} ${STAGEDIR}${PREFIX}/${file}
.endfor

.include <bsd.port.mk>
