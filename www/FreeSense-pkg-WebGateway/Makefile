# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
PORTNAME=	FreeSense-pkg-WebGateway
DISTVERSION=	0
CATEGORIES=	www
DISTFILES=

MAINTAINER=	dev@freesense.org
COMMENT=	Web proxy with Squid: transparent and explicit proxying, TLS inspection, policies, authentication and feeds
WWW=		https://freesense.org
LICENSE=	APACHE20

USES=		php:cli,flavors
FLAVORS=	php86
IGNORE_WITH_PHP=	82 83 84 85
USE_PHP=	dom
RUN_DEPENDS=	${LOCALBASE}/sbin/squid:www/squid \
		${LOCALBASE}/bin/curl:ftp/curl \
		${LOCALBASE}/libexec/freesense-daemon-exec:sysutils/FreeSense-native
NO_ARCH=	yes
NO_BUILD=	yes
NO_CONFIGURE=	yes
WRKSRC=		${WRKDIR}
SUB_FILES=	pkg-post-install pkg-pre-deinstall
PKGPOSTINSTALL=	${WRKDIR}/pkg-post-install
PKGPREDEINSTALL=	${WRKDIR}/pkg-pre-deinstall

.include "../../Mk/bsd.freesense-package.mk"

do-install:
.for file in FreeSense/lib/Packages/WebGateway/CachePage.php \
		FreeSense/lib/Packages/WebGateway/Context.php \
		FreeSense/lib/Packages/WebGateway/DiagnosticsPage.php \
		FreeSense/lib/Packages/WebGateway/Editor.php \
		FreeSense/lib/Packages/WebGateway/Feeds.php \
		FreeSense/lib/Packages/WebGateway/Raw.php \
		FreeSense/lib/Packages/WebGateway/FeedsPage.php \
		FreeSense/lib/Packages/WebGateway/FormPage.php \
		FreeSense/lib/Packages/WebGateway/Gateway.php \
		FreeSense/lib/Packages/WebGateway/Hook.php \
		FreeSense/lib/Packages/WebGateway/IdentityPage.php \
		FreeSense/lib/Packages/WebGateway/ListenersPage.php \
		FreeSense/lib/Packages/WebGateway/PoliciesPage.php \
		FreeSense/lib/Packages/WebGateway/ProxyProcess.php \
		FreeSense/lib/Packages/WebGateway/Renderer.php \
		FreeSense/lib/Packages/WebGateway/Rules.php \
		FreeSense/lib/Packages/WebGateway/Service.php \
		FreeSense/lib/Packages/WebGateway/Simulator.php \
		FreeSense/lib/Packages/WebGateway/Spec.php \
		FreeSense/lib/Packages/WebGateway/SquidProcess.php \
		FreeSense/lib/Packages/WebGateway/StatusPage.php \
		FreeSense/lib/Packages/WebGateway/Store.php \
		FreeSense/lib/Packages/WebGateway/ThreatPage.php \
		FreeSense/lib/Packages/WebGateway/TlsPage.php \
		etc/cron.d/freesense-webgateway \
		share/FreeSense/lang/webgateway/da_DK.json \
		share/FreeSense/lang/webgateway/de_DE.json \
		share/FreeSense/web-packages/webgateway-cache.json \
		share/FreeSense/web-packages/webgateway-diagnostics.json \
		share/FreeSense/web-packages/webgateway-feeds.json \
		share/FreeSense/web-packages/webgateway-identity.json \
		share/FreeSense/web-packages/webgateway-policies.json \
		share/FreeSense/web-packages/webgateway-status.json \
		share/FreeSense/web-packages/webgateway-threat.json \
		share/FreeSense/web-packages/webgateway-tls.json \
		share/FreeSense/web-packages/webgateway.json \
		www/assets/packages/webgateway-cache/page.js \
		www/assets/packages/webgateway-diagnostics/page.js \
		www/assets/packages/webgateway-feeds/page.js \
		www/assets/packages/webgateway-identity/page.js \
		www/assets/packages/webgateway-policies/page.js \
		www/assets/packages/webgateway-status/page.js \
		www/assets/packages/webgateway-threat/page.js \
		www/assets/packages/webgateway-tls/page.js \
		www/assets/packages/webgateway/page.js
	${MKDIR} ${STAGEDIR}${PREFIX}/${file:H}
	${INSTALL_DATA} ${FILESDIR}/usr/local/${file} ${STAGEDIR}${PREFIX}/${file}
.endfor
.for file in etc/rc.d/freesense_webgateway sbin/freesense-webgateway
	${MKDIR} ${STAGEDIR}${PREFIX}/${file:H}
	${INSTALL_SCRIPT} ${FILESDIR}/usr/local/${file} ${STAGEDIR}${PREFIX}/${file}
.endfor

.include <bsd.port.mk>
