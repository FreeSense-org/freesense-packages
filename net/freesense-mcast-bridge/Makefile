# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0

PORTNAME=	mcast-bridge
DISTVERSIONPREFIX=	v
DISTVERSION=	1.7.0
CATEGORIES=	net
PKGNAMEPREFIX=	freesense-

MAINTAINER=	coreteam@freesense.org
COMMENT=	Multicast relay with direction-aware interface activation for FreeSense
WWW=		https://github.com/dennypage/mcast-bridge

LICENSE=	BSD2CLAUSE
LICENSE_FILE=	${WRKSRC}/LICENSE

USE_GITHUB=	yes
GH_ACCOUNT=	dennypage
ALL_TARGET=	mcast-bridge
PLIST_FILES=	libexec/freesense/mcast-bridge

do-install:
	@${MKDIR} ${STAGEDIR}${PREFIX}/libexec/freesense
	${INSTALL_PROGRAM} ${WRKSRC}/mcast-bridge ${STAGEDIR}${PREFIX}/libexec/freesense/

.include <bsd.port.mk>
