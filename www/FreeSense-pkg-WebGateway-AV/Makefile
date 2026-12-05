# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
PORTNAME=	FreeSense-pkg-WebGateway-AV
DISTVERSION=	0
CATEGORIES=	www
DISTFILES=

MAINTAINER=	dev@freesense.org
COMMENT=	Local antivirus for the Web Gateway: ClamAV through c-icap and squidclamav
WWW=		https://freesense.org
LICENSE=	APACHE20

USES=		php:cli,flavors
FLAVORS=	php86
IGNORE_WITH_PHP=	82 83 84 85
USE_PHP=	dom
RUN_DEPENDS=	${LOCALBASE}/sbin/freesense-webgateway:www/FreeSense-pkg-WebGateway@php86 \
		${LOCALBASE}/bin/clamdscan:security/clamav \
		${LOCALBASE}/bin/c-icap:www/c-icap \
		${LOCALBASE}/lib/c_icap/squidclamav.so:www/squidclamav
NO_ARCH=	yes
NO_BUILD=	yes
NO_CONFIGURE=	yes
WRKSRC=		${WRKDIR}

.include "../../Mk/bsd.freesense-package.mk"

do-install:
.for file in FreeSense/lib/Packages/WebGatewayAv/Companion.php
	${MKDIR} ${STAGEDIR}${PREFIX}/${file:H}
	${INSTALL_DATA} ${FILESDIR}/usr/local/${file} ${STAGEDIR}${PREFIX}/${file}
.endfor
.for file in sbin/freesense-webgateway-av etc/rc.d/freesense_webgateway_av
	${MKDIR} ${STAGEDIR}${PREFIX}/${file:H}
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/${file} ${STAGEDIR}${PREFIX}/${file}
.endfor

.include <bsd.port.mk>
