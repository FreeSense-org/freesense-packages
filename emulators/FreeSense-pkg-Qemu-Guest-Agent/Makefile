# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0

PORTNAME=	FreeSense-pkg-Qemu-Guest-Agent
DISTVERSION=	1.0.0
PORTREVISION=	1
CATEGORIES=	emulators
DISTFILES=

MAINTAINER=	dev@freesense.org
COMMENT=	Run the FreeBSD QEMU guest agent on its host-provided virtio channel
WWW=		https://www.qemu.org/docs/master/interop/qemu-ga.html
LICENSE=	APACHE20

RUN_DEPENDS=	qemu-guest-agent>=0:emulators/qemu@guestagent
NO_ARCH=	yes
NO_BUILD=	yes
NO_CONFIGURE=	yes
WRKSRC=		${WRKDIR}

SUB_FILES=	freesense.conf pkg-pre-install pkg-post-install pkg-post-deinstall
SUB_LIST=	GUEST_CHANNEL=/dev/vtcon/org.qemu.guest_agent.0
PKGPREINSTALL=	${WRKDIR}/pkg-pre-install
PKGPOSTINSTALL=	${WRKDIR}/pkg-post-install
PKGPOSTDEINSTALL=	${WRKDIR}/pkg-post-deinstall

.include "../../Mk/bsd.freesense-package.mk"

do-install:
	${MKDIR} ${STAGEDIR}${PREFIX}/etc/rc.conf.d/qemu_guest_agent
	${INSTALL_DATA} ${WRKDIR}/freesense.conf ${STAGEDIR}${PREFIX}/etc/rc.conf.d/qemu_guest_agent/50-freesense.conf
	${MKDIR} ${STAGEDIR}${PREFIX}/share/FreeSense/package-services
	${ECHO_CMD} qemu-guest-agent > ${STAGEDIR}${PREFIX}/share/FreeSense/package-services/${PORTNAME}

.include <bsd.port.mk>
