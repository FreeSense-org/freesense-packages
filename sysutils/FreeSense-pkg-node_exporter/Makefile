# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
PORTNAME=	FreeSense-pkg-node_exporter
DISTVERSION=	0
CATEGORIES=	sysutils
DISTFILES=

MAINTAINER=	dev@freesense.org
COMMENT=	Manage the Prometheus node exporter on the FreeSense loopback interface
WWW=		https://prometheus.io/
LICENSE=	APACHE20

USES=		php:cli,flavors
FLAVORS=	php86
IGNORE_WITH_PHP=	82 83 84 85
USE_PHP=	dom
RUN_DEPENDS=	FreeSense-system>=0:security/FreeSense-system@php86 \
		FreeSense-native>=0:sysutils/FreeSense-native \
		node_exporter>=1.11:sysutils/node_exporter
NO_ARCH=	yes
NO_BUILD=	yes
NO_CONFIGURE=	yes
WRKSRC=		${WRKDIR}
SUB_FILES=	pkg-pre-deinstall pkg-post-install
PKGPREDEINSTALL=	${WRKDIR}/pkg-pre-deinstall
PKGPOSTINSTALL=	${WRKDIR}/pkg-post-install

.include "../../Mk/bsd.freesense-package.mk"

do-install:
	${MKDIR} ${STAGEDIR}${PREFIX}/FreeSense/lib/Packages/NodeExporter \
		${STAGEDIR}${PREFIX}/share/FreeSense/web-packages ${STAGEDIR}${PREFIX}/etc/rc.d ${STAGEDIR}${PREFIX}/sbin
.for file in Settings.php ExporterPolicy.php ExporterService.php
	${INSTALL_DATA} ${FILESDIR}/usr/local/FreeSense/lib/Packages/NodeExporter/${file} \
		${STAGEDIR}${PREFIX}/FreeSense/lib/Packages/NodeExporter/
.endfor
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/web-packages/node-exporter.json ${STAGEDIR}${PREFIX}/share/FreeSense/web-packages/
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/sbin/freesense-node-exporter ${STAGEDIR}${PREFIX}/sbin/
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/etc/rc.d/freesense_node_exporter ${STAGEDIR}${PREFIX}/etc/rc.d/
	${MKDIR} ${STAGEDIR}${PREFIX}/share/FreeSense/package-services
	${ECHO_CMD} freesense_node_exporter > ${STAGEDIR}${PREFIX}/share/FreeSense/package-services/${PORTNAME}
	${MKDIR} ${STAGEDIR}${PREFIX}/share/FreeSense/lang/node-exporter
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/lang/node-exporter/de_DE.json ${STAGEDIR}${PREFIX}/share/FreeSense/lang/node-exporter/
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/lang/node-exporter/da_DK.json ${STAGEDIR}${PREFIX}/share/FreeSense/lang/node-exporter/

.include <bsd.port.mk>
