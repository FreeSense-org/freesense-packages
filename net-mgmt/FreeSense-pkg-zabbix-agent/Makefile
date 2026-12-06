# Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0
PORTNAME=	FreeSense-pkg-zabbix-agent
DISTVERSION=	0
CATEGORIES=	net-mgmt
DISTFILES=

MAINTAINER=	dev@freesense.org
COMMENT=	Configure a scoped passive Zabbix agent on FreeSense
WWW=		https://www.zabbix.com/
LICENSE=	APACHE20

USES=		php:cli,flavors
FLAVORS=	php86
IGNORE_WITH_PHP=	82 83 84 85
USE_PHP=	dom
RUN_DEPENDS=	${LOCALBASE}/libexec/freesense-daemon-exec:sysutils/FreeSense-native \
		${LOCALBASE}/sbin/zabbix_agentd:net-mgmt/zabbix7-agent
NO_ARCH=	yes
NO_BUILD=	yes
NO_CONFIGURE=	yes
WRKSRC=		${WRKDIR}
SUB_FILES=	pkg-post-install pkg-pre-deinstall
PKGPOSTINSTALL=	${WRKDIR}/pkg-post-install
PKGPREDEINSTALL=	${WRKDIR}/pkg-pre-deinstall

.include "../../Mk/bsd.freesense-package.mk"

do-install:
.for file in FreeSense/lib/Packages/ZabbixAgent/AgentPolicy.php \
		FreeSense/lib/Packages/ZabbixAgent/Settings.php \
		FreeSense/lib/Packages/ZabbixAgent/Raw.php \
		FreeSense/lib/Packages/ZabbixAgent/AgentConfiguration.php \
		FreeSense/lib/Packages/ZabbixAgent/AgentMaterial.php \
		FreeSense/lib/Packages/ZabbixAgent/AgentRuntime.php \
		FreeSense/lib/Packages/ZabbixAgent/AgentSockets.php \
		FreeSense/lib/Packages/ZabbixAgent/AgentService.php \
		share/FreeSense/web-packages/zabbix-agent.json share/FreeSense/lang/zabbix-agent/de_DE.json share/FreeSense/lang/zabbix-agent/da_DK.json \
		www/assets/packages/zabbix-agent/page.js
	${MKDIR} ${STAGEDIR}${PREFIX}/${file:H}
	${INSTALL_DATA} ${FILESDIR}/usr/local/${file} ${STAGEDIR}${PREFIX}/${file}
.endfor
.for file in sbin/freesense-zabbix-agent etc/rc.d/freesense_zabbix_agent
	${MKDIR} ${STAGEDIR}${PREFIX}/${file:H}
	${INSTALL_SCRIPT} -m 0555 ${FILESDIR}/usr/local/${file} ${STAGEDIR}${PREFIX}/${file}
.endfor

.include <bsd.port.mk>
