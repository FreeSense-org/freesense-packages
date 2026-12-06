# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
PORTNAME=	FreeSense-pkg-haproxy
DISTVERSION=	0
CATEGORIES=	net
DISTFILES=

MAINTAINER=	dev@freesense.org
COMMENT=	HAProxy load balancer and reverse proxy for FreeSense
WWW=		https://freesense.org
LICENSE=	APACHE20

USES=		php:cli,flavors
FLAVORS=	php86
IGNORE_WITH_PHP=	82 83 84 85
USE_PHP=	dom openssl
RUN_DEPENDS=	${LOCALBASE}/FreeSense/lib/System/SupervisedDaemon.php:security/FreeSense-system@php86 \
		${LOCALBASE}/libexec/freesense-daemon-exec:sysutils/FreeSense-native \
		${LOCALBASE}/sbin/haproxy:net/haproxy
NO_ARCH=	yes
NO_BUILD=	yes
NO_CONFIGURE=	yes
WRKSRC=		${WRKDIR}
SUB_FILES=	pkg-post-install pkg-pre-deinstall
PKGPOSTINSTALL=	${WRKDIR}/pkg-post-install
PKGPREDEINSTALL=	${WRKDIR}/pkg-pre-deinstall

.include "../../Mk/bsd.freesense-package.mk"

do-install:
	${MKDIR} ${STAGEDIR}${PREFIX}/FreeSense/lib/Packages/Haproxy \
		${STAGEDIR}${PREFIX}/share/FreeSense/web-packages ${STAGEDIR}${PREFIX}/www/assets/packages/haproxy \
		${STAGEDIR}${PREFIX}/share/FreeSense/lang/haproxy ${STAGEDIR}${PREFIX}/etc/rc.d ${STAGEDIR}${PREFIX}/etc/cron.d ${STAGEDIR}${PREFIX}/sbin
.for file in BackendsPage Catalog Context Editor FilesPage FrontendsPage HaproxyPage Manifest Material Paths Raw RawTrust Rendered Renderer Rules Service SettingsPage Spec StatsPage Store Templates TemplatesPage
	${INSTALL_DATA} ${FILESDIR}/usr/local/FreeSense/lib/Packages/Haproxy/${file}.php ${STAGEDIR}${PREFIX}/FreeSense/lib/Packages/Haproxy/
.endfor
.for id in haproxy haproxy-backends haproxy-files haproxy-frontends haproxy-stats haproxy-templates
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/web-packages/${id}.json ${STAGEDIR}${PREFIX}/share/FreeSense/web-packages/
.endfor
	${INSTALL_DATA} ${FILESDIR}/usr/local/www/assets/packages/haproxy/page.js ${STAGEDIR}${PREFIX}/www/assets/packages/haproxy/
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/lang/haproxy/de_DE.json ${STAGEDIR}${PREFIX}/share/FreeSense/lang/haproxy/
	${INSTALL_DATA} ${FILESDIR}/usr/local/share/FreeSense/lang/haproxy/da_DK.json ${STAGEDIR}${PREFIX}/share/FreeSense/lang/haproxy/
	${INSTALL_DATA} ${FILESDIR}/usr/local/etc/cron.d/freesense-haproxy ${STAGEDIR}${PREFIX}/etc/cron.d/
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/sbin/freesense-haproxy ${STAGEDIR}${PREFIX}/sbin/
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/etc/rc.d/freesense_haproxy ${STAGEDIR}${PREFIX}/etc/rc.d/

.include <bsd.port.mk>
