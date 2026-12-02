# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0

PORTNAME=	FreeSense-pkg-Open-VM-Tools
DISTVERSION=	1.0.0
PORTREVISION=	1
CATEGORIES=	emulators
DISTFILES=

MAINTAINER=	dev@freesense.org
COMMENT=	Integrate the FreeBSD VMware guest tools with FreeSense
WWW=		https://github.com/vmware/open-vm-tools
LICENSE=	APACHE20

ONLY_FOR_ARCHS=	aarch64 amd64
USES=		php:cli,flavors
USE_PHP=	dom
FLAVORS=	php86
IGNORE_WITH_PHP=	82 83 84 85
RUN_DEPENDS=	open-vm-tools-nox11>=0:emulators/open-vm-tools@nox11 \
		FreeSense-system>=0:security/FreeSense-system@php86
NO_ARCH=	yes
NO_BUILD=	yes
NO_CONFIGURE=	yes
WRKSRC=		${WRKDIR}

SUB_FILES=	pkg-post-install pkg-pre-deinstall
PKGPOSTINSTALL=	${WRKDIR}/pkg-post-install
PKGPREDEINSTALL=	${WRKDIR}/pkg-pre-deinstall

.include "../../Mk/bsd.freesense-package.mk"

do-install:
	${MKDIR} ${STAGEDIR}${PREFIX}/share/vmware-tools
	${INSTALL_DATA} ${FILESDIR}/tools.conf.freesense.sample ${STAGEDIR}${PREFIX}/share/vmware-tools/
.for file in FreeSense/lib/Packages/OpenVmTools/Status.php share/FreeSense/web-packages/open-vm-tools.json share/FreeSense/lang/open-vm-tools/de_DE.json share/FreeSense/lang/open-vm-tools/da_DK.json www/assets/packages/open-vm-tools/page.js
	${MKDIR} ${STAGEDIR}${PREFIX}/${file:H}
	${INSTALL_DATA} ${FILESDIR}${PREFIX}/${file} ${STAGEDIR}${PREFIX}/${file}
.endfor
	${MKDIR} ${STAGEDIR}${PREFIX}/share/FreeSense/package-services
	{ ${ECHO_CMD} vmware-kmod; ${ECHO_CMD} vmware-guestd; } > ${STAGEDIR}${PREFIX}/share/FreeSense/package-services/${PORTNAME}

.include <bsd.port.mk>
