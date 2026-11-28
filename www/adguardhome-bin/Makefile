# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0

PORTNAME=	adguardhome-bin
DISTVERSION=	0.107.79
PORTREVISION=	1
CATEGORIES=	www dns
MASTER_SITES=	https://github.com/AdguardTeam/AdGuardHome/releases/download/v${DISTVERSION}/
DISTNAME=	AdGuardHome_freebsd_${ARCH:S/aarch64/arm64/}
DIST_SUBDIR=	${PORTNAME}/${DISTVERSION}

MAINTAINER=	coreteam@freesense.org
COMMENT=	AdGuard Home DNS server from the official FreeBSD binary release
WWW=		https://github.com/AdguardTeam/AdGuardHome
LICENSE=	GPLv3
LICENSE_FILE=	${WRKSRC}/LICENSE.txt

ONLY_FOR_ARCHS=		aarch64 amd64
CONFLICTS_INSTALL=	adguardhome
NO_BUILD=		yes
NO_MTREE=		yes
WRKSRC=			${WRKDIR}/AdGuardHome
PLIST_FILES=		bin/AdGuardHome

do-install:
	@${SH} "${FILESDIR}/check-abi.sh" "${ARCH}" "${WRKSRC}/AdGuardHome"
	@${MKDIR} "${STAGEDIR}${PREFIX}/bin"
	${INSTALL_SCRIPT} "${WRKSRC}/AdGuardHome" "${STAGEDIR}${PREFIX}/bin/AdGuardHome"

.include <bsd.port.mk>
