# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
PORTNAME=	FreeSense-pkg-WireGuard
DISTVERSION=	0
CATEGORIES=	net
DISTFILES=

MAINTAINER=	dev@freesense.org
COMMENT=	Configure WireGuard peers and tunnels on FreeSense
LICENSE=	APACHE20

USES=		php:cli,flavors
FLAVORS=	php86
IGNORE_WITH_PHP=	82 83 84 85
USE_PHP=	dom
RUN_DEPENDS=	${LOCALBASE}/FreeSense/lib/Http/Packages/ConfirmedPackagePage.php:security/FreeSense-system@php86
NO_ARCH=	yes
NO_BUILD=	yes
NO_CONFIGURE=	yes
WRKSRC=		${WRKDIR}
SUB_FILES=	pkg-post-install pkg-pre-deinstall
PKGPOSTINSTALL=	${WRKDIR}/pkg-post-install
PKGPREDEINSTALL=	${WRKDIR}/pkg-pre-deinstall

.include "../../Mk/bsd.freesense-package.mk"

do-install:
	while IFS= read -r file; do \
		${MKDIR} "${STAGEDIR}${PREFIX}/$${file%/*}" || exit 1; \
		case "$$file" in etc/rc.d/*|sbin/*) install_cmd='${INSTALL_SCRIPT}';; *) install_cmd='${INSTALL_DATA}';; esac; \
		$$install_cmd "${FILESDIR}/usr/local/$$file" "${STAGEDIR}${PREFIX}/$$file" || exit 1; \
	done < "${PLIST}"

.include <bsd.port.mk>
