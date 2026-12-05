/* Copyright (c) 2026 The FreeSense Project. SPDX-License-Identifier: Apache-2.0 */
// Generated from the 1.2 package pages: the sections of each page in order, and the option names of its selections.
export const sections = {
	"users": [
		{
			"title": "General Configuration",
			"fields": [
				"varusersusername",
				"varuserspassword",
				"varuserspasswordencryption"
			]
		},
		{
			"title": "Miscellaneous Configuration",
			"fields": [
				"varuserswisprredirectionurl",
				"varuserssimultaneousconnect",
				"description"
			]
		},
		{
			"title": "IPv4 Network Configuration",
			"fields": [
				"varusersframedipaddress",
				"varusersframedipnetmask",
				"varusersframedroute"
			]
		},
		{
			"title": "IPv6 Network Configuration",
			"fields": [
				"varusersframedip6address",
				"varusersframedip6route"
			]
		},
		{
			"title": "VLAN Configuration",
			"fields": [
				"varusersvlanid"
			]
		},
		{
			"title": "Time Configuration",
			"fields": [
				"varusersexpiration",
				"varuserssessiontimeout",
				"varuserslogintime",
				"varusersamountoftime",
				"varuserspointoftime"
			]
		},
		{
			"title": "Traffic and Bandwidth",
			"fields": [
				"varusersmaxbandwidthdown",
				"varusersmaxbandwidthup",
				"varusersacctinteriminterval"
			]
		},
		{
			"title": "Advanced Configuration",
			"fields": [
				"varuserstopadditionaloptions",
				"varuserscheckitemsadditionaloptions",
				"varusersreplyitemsadditionaloptions"
			]
		}
	],
	"macs": [
		{
			"title": "General Configuration",
			"fields": [
				"varmacsaddress"
			]
		},
		{
			"title": "Miscellaneous Configuration",
			"fields": [
				"varmacsswisprredirectionurl",
				"varmacssimultaneousconnect",
				"description"
			]
		},
		{
			"title": "IPv4 Network Configuration",
			"fields": [
				"varmacsframedipaddress",
				"varmacsframedipnetmask",
				"varmacsframedroute"
			]
		},
		{
			"title": "IPv6 Network Configuration",
			"fields": [
				"varmacsframedip6address",
				"varmacsframedip6route"
			]
		},
		{
			"title": "VLAN Configuration",
			"fields": [
				"varmacsvlanid"
			]
		},
		{
			"title": "Time Configuration",
			"fields": [
				"varmacsexpiration",
				"varmacssessiontimeout",
				"varmacslogintime",
				"varmacsamountoftime",
				"varmacspointoftime"
			]
		},
		{
			"title": "Traffic and Bandwidth",
			"fields": [
				"varmacsmaxbandwidthdown",
				"varmacsmaxbandwidthup",
				"varmacsacctinteriminterval"
			]
		},
		{
			"title": "Advanced Configuration",
			"fields": [
				"varmacstopadditionaloptions",
				"varmacscheckitemsadditionaloptions",
				"varmacsreplyitemsadditionaloptions"
			]
		}
	],
	"clients": [
		{
			"title": "General Configuration",
			"fields": [
				"varclientip",
				"varclientipversion",
				"varclientshortname",
				"varclientsharedsecret"
			]
		},
		{
			"title": "Miscellaneous Configuration",
			"fields": [
				"varclientproto",
				"varclientnastype",
				"varrequiremessageauthenticator",
				"varclientmaxconnections",
				"varclientlogininput",
				"varclientpasswordinput",
				"description"
			]
		}
	],
	"interfaces": [
		{
			"title": "General Configuration",
			"fields": [
				"varinterfaceip",
				"varinterfaceport",
				"varinterfacetype",
				"varinterfaceipversion",
				"description"
			]
		}
	],
	"settings": [
		{
			"title": "General Configuration",
			"fields": [
				"varsettingsmaxrequests",
				"varsettingsmaxrequesttime",
				"varsettingscleanupdelay",
				"varsettingsallowcoredumps",
				"varsettingsregularexpressions",
				"varsettingsextendedexpressions",
				"keep_settings"
			]
		},
		{
			"title": "Logging Configuration",
			"fields": [
				"varsettingslogdir",
				"varsettingsauth",
				"varsettingsauthbadpass",
				"varsettingsauthbadpassmessage",
				"varsettingsauthgoodpass",
				"varsettingsauthgoodpassmessage",
				"varsettingsstrippednames",
				"varsettingshostnamelookups"
			]
		},
		{
			"title": "Security Configuration",
			"fields": [
				"varsettingsmaxattributes",
				"varsettingsrejectdelay"
			]
		},
		{
			"title": "Thread Pool Configuration",
			"fields": [
				"varsettingsstartservers",
				"varsettingsmaxservers",
				"varsettingsminspareservers",
				"varsettingsmaxspareservers",
				"varsettingsmaxqueuesize",
				"varsettingsmaxrequestsperserver"
			]
		},
		{
			"title": "Miscellaneous Configuration",
			"fields": [
				"varsettingsenablemacauth",
				"varsettingsenableacctunique"
			]
		}
	],
	"eap": [
		{
			"title": "EAP",
			"fields": [
				"vareapconfdisableweakeaptypes",
				"vareapconfdefaulteaptype",
				"vareapconftimerexpire",
				"vareapconfignoreunknowneaptypes",
				"vareapconfciscoaccountingusernamebug",
				"vareapconfmaxsessions",
				"vareapconftlsminversion"
			]
		},
		{
			"title": "Certificates for TLS",
			"fields": [
				"ssl_ca_cert",
				"ssl_ca_crl",
				"ssl_server_cert"
			]
		},
		{
			"title": "EAP-TLS",
			"fields": [
				"vareapconfincludelength",
				"vareapconffragmentsize",
				"vareapconfenablecheckcertissuer",
				"vareapconfcasubject",
				"vareapconfenablecheckcertcn"
			]
		},
		{
			"title": "EAP-TLS Cache",
			"fields": [
				"vareapconfcacheenablecache",
				"vareapconfcachelifetime",
				"vareapconfcachemaxentries"
			]
		},
		{
			"title": "EAP-TLS with OCSP support",
			"fields": [
				"vareapconfocspenable",
				"vareapconfocspoverridecerturl",
				"vareapconfocspurl"
			]
		},
		{
			"title": "EAP-TTLS",
			"fields": [
				"vareapconfttlsdefaulteaptype",
				"vareapconfttlscopyrequesttotunnel",
				"vareapconfttlsusetunneledreply",
				"vareapconfttlsincludelength"
			]
		},
		{
			"title": "EAP-PEAP",
			"fields": [
				"vareapconfpeapdefaulteaptype",
				"vareapconfpeapcopyrequesttotunnel",
				"vareapconfpeapusetunneledreply",
				"vareapconfpeapsohenable"
			]
		}
	],
	"sql": [
		{
			"title": "Enable SQL Database - Server 1",
			"fields": [
				"varsqlconfincludeenable",
				"varsqlconfenableauthorize",
				"varsqlconfenableaccounting",
				"varsqlconfenablesession",
				"varsqlconfenablepostauth"
			]
		},
		{
			"title": "SQL Database Configuration - Server 1",
			"fields": [
				"varsqlconfdatabase",
				"varsqlconfserver",
				"varsqlconfport",
				"varsqlconflogin",
				"varsqlconfpassword",
				"varsqlconfradiusdb",
				"varsqlconfaccttable1",
				"varsqlconfaccttable2",
				"varsqlconfpostauthtable",
				"varsqlconfauthchecktable",
				"varsqlconfauthreplytable",
				"varsqlconfgroupchecktable",
				"varsqlconfgroupreplytable",
				"varsqlconfusergrouptable",
				"varsqlconfreadgroups",
				"varsqlconfdeletestalesessions",
				"varsqlconfsqltrace",
				"varsqlconfnumsqlsocks",
				"varsqlconfconnectfailureretrydelay",
				"varsqlconflifetime",
				"varsqlconfmaxqueries",
				"varsqlconfreadclients",
				"varsqlconfnastable"
			]
		},
		{
			"title": "Enable Redundant SQL Database Support",
			"fields": [
				"varsqlconf2failover"
			]
		},
		{
			"title": "Enable SQL Database - Server 2",
			"fields": [
				"varsqlconf2includeenable",
				"varsqlconf2enableauthorize",
				"varsqlconf2enableaccounting",
				"varsqlconf2enablesession",
				"varsqlconf2enablepostauth"
			]
		},
		{
			"title": "SQL Database Configuration - Server 2",
			"fields": [
				"varsqlconf2database",
				"varsqlconf2server",
				"varsqlconf2port",
				"varsqlconf2login",
				"varsqlconf2password",
				"varsqlconf2radiusdb",
				"varsqlconf2accttable1",
				"varsqlconf2accttable2",
				"varsqlconf2postauthtable",
				"varsqlconf2authchecktable",
				"varsqlconf2authreplytable",
				"varsqlconf2groupchecktable",
				"varsqlconf2groupreplytable",
				"varsqlconf2usergrouptable",
				"varsqlconf2readgroups",
				"varsqlconf2deletestalesessions",
				"varsqlconf2sqltrace",
				"varsqlconf2numsqlsocks",
				"varsqlconf2connectfailureretrydelay",
				"varsqlconf2lifetime",
				"varsqlconf2maxqueries",
				"varsqlconf2readclients",
				"varsqlconf2nastable"
			]
		}
	],
	"ldap": [
		{
			"title": "Enable LDAP Support - Server 1",
			"fields": [
				"varmodulesldapenableauthorize",
				"varmodulesldapenableauthenticate"
			]
		},
		{
			"title": "General Configuration - Server 1",
			"fields": [
				"varmodulesldapserver",
				"varmodulesldapserverport",
				"varmodulesldapidentity",
				"varmodulesldappassword",
				"varmodulesldapbasedn",
				"varmodulesldapfilter",
				"varmodulesldapbasefilter",
				"varmodulesldapldapconnectionsnumber",
				"varmodulesldaptimeout",
				"varmodulesldaptimelimit",
				"varmodulesldapnettimeout"
			]
		},
		{
			"title": "Miscellaneous Configuration - Server 1",
			"fields": [
				"varmodulesldapmsadcompatibilityenable",
				"varmodulesldapdmiscenable",
				"varmodulesldapdefaultprofile",
				"varmodulesldapprofileattribute",
				"varmodulesldapaccessattr"
			]
		},
		{
			"title": "Group Membership Options - Server 1",
			"fields": [
				"varmodulesldapgroupenable",
				"varmodulesldapgroupnameattribute",
				"varmodulesldapgroupmembershipfilter",
				"varmodulesldapgroupmembershipattribute",
				"varmodulesldapcomparecheckitems",
				"varmodulesldapdoxlat",
				"varmodulesldapaccessattrusedforallow"
			]
		},
		{
			"title": "KeepAlive Configuration - Server 1",
			"fields": [
				"varmodulesldapkeepaliveidle",
				"varmodulesldapkeepaliveprobes",
				"varmodulesldapkeepaliveinterval"
			]
		},
		{
			"title": "LDAP TLS Support - Server 1",
			"fields": [
				"varmodulesldapenabletlssupport",
				"varmodulesldapenablestarttls",
				"ssl_ca_cert1",
				"ssl_server_cert1",
				"varmodulesldaprequirecert"
			]
		}
	],
	"ldap2": [
		{
			"title": "Enable Redundant LDAP Server Support",
			"fields": [
				"varmodulesldap2failover"
			]
		},
		{
			"title": "Enable LDAP Support - Server 2",
			"fields": [
				"varmodulesldap2enableauthorize",
				"varmodulesldap2enableauthenticate"
			]
		},
		{
			"title": "General Configuration - Server 2",
			"fields": [
				"varmodulesldap2server",
				"varmodulesldap2serverport",
				"varmodulesldap2identity",
				"varmodulesldap2password",
				"varmodulesldap2basedn",
				"varmodulesldap2filter",
				"varmodulesldap2basefilter",
				"varmodulesldap2ldapconnectionsnumber",
				"varmodulesldap2timeout",
				"varmodulesldap2timelimit",
				"varmodulesldap2nettimeout"
			]
		},
		{
			"title": "Miscellaneous Configuration - Server 2",
			"fields": [
				"varmodulesldap2msadcompatibilityenable",
				"varmodulesldap2dmiscenable",
				"varmodulesldap2defaultprofile",
				"varmodulesldap2profileattribute",
				"varmodulesldap2accessattr"
			]
		},
		{
			"title": "Group Membership Options - Server 2",
			"fields": [
				"varmodulesldap2groupenable",
				"varmodulesldap2groupnameattribute",
				"varmodulesldap2groupmembershipfilter",
				"varmodulesldap2groupmembershipattribute",
				"varmodulesldap2comparecheckitems",
				"varmodulesldap2doxlat",
				"varmodulesldap2accessattrusedforallow"
			]
		},
		{
			"title": "KeepAlive Configuration - Server 2",
			"fields": [
				"varmodulesldap2keepaliveidle",
				"varmodulesldap2keepaliveprobes",
				"varmodulesldap2keepaliveinterval"
			]
		},
		{
			"title": "LDAP TLS Support - Server 2",
			"fields": [
				"varmodulesldap2enabletlssupport",
				"varmodulesldap2enablestarttls",
				"ssl_ca_cert2",
				"ssl_server_cert2",
				"varmodulesldap2requirecert"
			]
		}
	]
};
export const optionNames = {
	"varuserspasswordencryption": {
		"Cleartext-Password": "Cleartext-Password",
		"MD5-Password": "MD5-Password",
		"MD5-Password-hashed": "MD5-Password (pre-hashed)",
		"NT-Password-hashed": "NT-Password (pre-hashed)"
	},
	"varuserspointoftime": {
		"Daily": "Daily",
		"Weekly": "Weekly",
		"Monthly": "Monthly",
		"Forever": "Forever"
	},
	"varmacspointoftime": {
		"Daily": "Daily",
		"Weekly": "Weekly",
		"Monthly": "Monthly",
		"Forever": "Forever"
	},
	"varclientipversion": {
		"ipaddr": "IPv4",
		"ipv6addr": "IPv6"
	},
	"varclientproto": {
		"udp": "UDP",
		"tcp": "TCP"
	},
	"varclientnastype": {
		"cisco": "CISCO Systems",
		"cvx": "Aptis",
		"computone": "Computone PowerRack",
		"digitro": "Digitro BXS",
		"livingston": "Livingston PortMaster",
		"juniper": "Juniper JunosE E-Series BRAS",
		"max40xx": "Ascend Max 4000 family",
		"mikrotik": "MikroTik (telnet)",
		"mikrotik_snmp": "MikroTik (SNMP)",
		"multitech": "Multitech CommPlete Server",
		"netserver": "3Com/USR NetServer",
		"pathras": "Cyclades PathRAS",
		"pr3000": "Cyclades PR3000",
		"pr4000": "Cyclades PR4000",
		"patton": "Patton 2800 family",
		"portslave": "Cistron PortSlave",
		"redback": "RedBack",
		"tc": "3Com/USR TotalControl",
		"usrhiper": "3Com/USR Hiper Arc Total Control",
		"versanet": "Versanet",
		"dot1x": "IEEE 802.1X MIB",
		"other": "other"
	},
	"varrequiremessageauthenticator": {
		"no": "No",
		"yes": "Yes"
	},
	"varinterfacetype": {
		"auth": "Authentication",
		"acct": "Accounting",
		"proxy": "Proxy",
		"detail": "Detail",
		"status": "Status",
		"coa": "CoA"
	},
	"varinterfaceipversion": {
		"ipaddr": "IPv4",
		"ipv6addr": "IPv6"
	},
	"varsettingsallowcoredumps": {
		"no": "Disable",
		"yes": "Enable"
	},
	"varsettingsregularexpressions": {
		"no": "Disable",
		"yes": "Enable"
	},
	"varsettingsextendedexpressions": {
		"no": "Disable",
		"yes": "Enable"
	},
	"varsettingslogdir": {
		"files": "/var/log/radius.log",
		"syslog": "System Logs"
	},
	"varsettingsauth": {
		"no": "Disable",
		"yes": "Enable"
	},
	"varsettingsauthbadpass": {
		"no": "No",
		"yes": "Log"
	},
	"varsettingsauthgoodpass": {
		"no": "No",
		"yes": "Log"
	},
	"varsettingsstrippednames": {
		"no": "No",
		"yes": "Log"
	},
	"varsettingshostnamelookups": {
		"no": "Disable",
		"yes": "Enable"
	},
	"vareapconfdefaulteaptype": {
		"md5": "MD5 (weak)",
		"gtc": "GTC (weak)",
		"leap": "LEAP (weak)",
		"tls": "TLS",
		"ttls": "TTLS",
		"peap": "PEAP",
		"mschapv2": "MSCHAPv2"
	},
	"vareapconfignoreunknowneaptypes": {
		"no": "No",
		"yes": "Yes"
	},
	"vareapconfciscoaccountingusernamebug": {
		"no": "No",
		"yes": "Yes"
	},
	"vareapconftlsminversion": {
		"1.0": "1.0",
		"1.1": "1.1",
		"1.2": "1.2"
	},
	"vareapconfincludelength": {
		"yes": "Yes",
		"no": "No"
	},
	"vareapconfcacheenablecache": {
		"yes": "Enable",
		"no": "Disable"
	},
	"vareapconfocspenable": {
		"no": "Disable",
		"yes": "Enable"
	},
	"vareapconfocspoverridecerturl": {
		"no": "No",
		"yes": "Yes"
	},
	"vareapconfttlsdefaulteaptype": {
		"md5": "MD5",
		"gtc": "GTC",
		"otp": "OTP",
		"tls": "TLS",
		"mschapv2": "MSCHAPv2"
	},
	"vareapconfttlscopyrequesttotunnel": {
		"no": "No",
		"yes": "Yes"
	},
	"vareapconfttlsusetunneledreply": {
		"no": "No",
		"yes": "Yes"
	},
	"vareapconfttlsincludelength": {
		"yes": "Yes",
		"no": "No"
	},
	"vareapconfpeapdefaulteaptype": {
		"md5": "MD5",
		"gtc": "GTC",
		"otp": "OTP",
		"tls": "TLS",
		"mschapv2": "MSCHAPv2"
	},
	"vareapconfpeapcopyrequesttotunnel": {
		"no": "No",
		"yes": "Yes"
	},
	"vareapconfpeapusetunneledreply": {
		"no": "No",
		"yes": "Yes"
	},
	"vareapconfpeapsohenable": {
		"Disable": "Disable",
		"Enable": "Enable"
	},
	"varsqlconfenableauthorize": {
		"Disable": "Disable",
		"Enable": "Enable"
	},
	"varsqlconfenableaccounting": {
		"Disable": "Disable",
		"Enable": "Enable"
	},
	"varsqlconfenablesession": {
		"Disable": "Disable",
		"Enable": "Enable"
	},
	"varsqlconfenablepostauth": {
		"Disable": "Disable",
		"Enable": "Enable"
	},
	"varsqlconfdatabase": {
		"mysql": "MySQL",
		"postgresql": "PostgreSQL"
	},
	"varsqlconfreadgroups": {
		"yes": "Yes",
		"no": "No"
	},
	"varsqlconfdeletestalesessions": {
		"yes": "Yes",
		"no": "No"
	},
	"varsqlconfsqltrace": {
		"yes": "Yes",
		"no": "No"
	},
	"varsqlconfreadclients": {
		"yes": "Yes",
		"no": "No"
	},
	"varsqlconf2failover": {
		"redundant": "Redundant",
		"load-balance": "Load-Balance",
		"redundant-load-balance": "Redundant-Load-Balance"
	},
	"varsqlconf2enableauthorize": {
		"Disable": "Disable",
		"Enable": "Enable"
	},
	"varsqlconf2enableaccounting": {
		"Disable": "Disable",
		"Enable": "Enable"
	},
	"varsqlconf2enablesession": {
		"Disable": "Disable",
		"Enable": "Enable"
	},
	"varsqlconf2enablepostauth": {
		"Disable": "Disable",
		"Enable": "Enable"
	},
	"varsqlconf2database": {
		"mysql": "MySQL",
		"postgresql": "PostgreSQL"
	},
	"varsqlconf2readgroups": {
		"yes": "Yes",
		"no": "No"
	},
	"varsqlconf2deletestalesessions": {
		"yes": "Yes",
		"no": "No"
	},
	"varsqlconf2sqltrace": {
		"yes": "Yes",
		"no": "No"
	},
	"varsqlconf2readclients": {
		"yes": "Yes",
		"no": "No"
	},
	"varmodulesldapmsadcompatibilityenable": {
		"Disable": "Disable",
		"Enable": "Enable"
	},
	"varmodulesldapcomparecheckitems": {
		"yes": "Yes",
		"no": "No"
	},
	"varmodulesldapdoxlat": {
		"yes": "Yes",
		"no": "No"
	},
	"varmodulesldapaccessattrusedforallow": {
		"yes": "Yes",
		"no": "No"
	},
	"varmodulesldaprequirecert": {
		"never": "Never",
		"allow": "Allow",
		"demand": "Demand"
	},
	"varmodulesldap2failover": {
		"redundant": "Redundant",
		"load-balance": "Load-Balance",
		"redundant-load-balance": "Redundant-Load-Balance"
	},
	"varmodulesldap2msadcompatibilityenable": {
		"Disable": "Disable",
		"Enable": "Enable"
	},
	"varmodulesldap2comparecheckitems": {
		"yes": "Yes",
		"no": "No"
	},
	"varmodulesldap2doxlat": {
		"yes": "Yes",
		"no": "No"
	},
	"varmodulesldap2accessattrusedforallow": {
		"yes": "Yes",
		"no": "No"
	},
	"varmodulesldap2requirecert": {
		"never": "Never",
		"allow": "Allow",
		"demand": "Demand"
	}
};
