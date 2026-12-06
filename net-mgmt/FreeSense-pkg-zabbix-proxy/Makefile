# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
PORTNAME=	FreeSense-pkg-zabbix-proxy
DISTVERSION=	0
CATEGORIES=	net-mgmt
DISTFILES=

MAINTAINER=	dev@freesense.org
COMMENT=	Configure a Zabbix 7 proxy on FreeSense
WWW=		https://www.zabbix.com/
LICENSE=	APACHE20

USES=		php:cli,flavors
FLAVORS=	php86
IGNORE_WITH_PHP=	82 83 84 85
USE_PHP=	dom
RUN_DEPENDS=	${LOCALBASE}/libexec/freesense-daemon-exec:sysutils/FreeSense-native \
		${LOCALBASE}/sbin/zabbix_proxy:net-mgmt/zabbix7-proxy \
		${LOCALBASE}/sbin/fping:net/fping
NO_ARCH=	yes
NO_BUILD=	yes
NO_CONFIGURE=	yes
WRKSRC=		${WRKDIR}
SUB_FILES=	pkg-post-install pkg-pre-deinstall
PKGPOSTINSTALL=	${WRKDIR}/pkg-post-install
PKGPREDEINSTALL=	${WRKDIR}/pkg-pre-deinstall

.include "../../Mk/bsd.freesense-package.mk"

do-install:
.for file in FreeSense/lib/Packages/ZabbixProxy/ProxyPolicy.php \
		FreeSense/lib/Packages/ZabbixProxy/Raw.php \
		FreeSense/lib/Packages/ZabbixProxy/Settings.php \
		FreeSense/lib/Packages/ZabbixProxy/ProxyConfiguration.php \
		FreeSense/lib/Packages/ZabbixProxy/ProxyMaterial.php \
		FreeSense/lib/Packages/ZabbixProxy/ProxyRuntime.php \
		FreeSense/lib/Packages/ZabbixProxy/ProxySockets.php \
		FreeSense/lib/Packages/ZabbixProxy/ProxyService.php \
		share/FreeSense/web-packages/zabbix-proxy.json share/FreeSense/lang/zabbix-proxy/de_DE.json share/FreeSense/lang/zabbix-proxy/da_DK.json \
		www/assets/packages/zabbix-proxy/page.js
	${MKDIR} ${STAGEDIR}${PREFIX}/${file:H}
	${INSTALL_DATA} ${FILESDIR}/usr/local/${file} ${STAGEDIR}${PREFIX}/${file}
.endfor
.for file in sbin/freesense-zabbix-proxy etc/rc.d/freesense_zabbix_proxy
	${MKDIR} ${STAGEDIR}${PREFIX}/${file:H}
	${INSTALL_SCRIPT} -m 0555 ${FILESDIR}/usr/local/${file} ${STAGEDIR}${PREFIX}/${file}
.endfor

.include <bsd.port.mk>
