# Fleet enrollment and management

The node agent ships with System. Install the Fleet Optional Package on the controller. Enrollment currently requires a configured static LAN IPv4 address. The guided installer can stage a version 1 Factory invitation on first boot. Open **System > Central Management** or run `freesense-fleet status` to check for **Factory seed ready**. The menu requires the node's Central Management page grant. A scoped API credential also needs `packages.fleet:read`.

1. For an unattended Factory seed, run `freesense-fleet request` at the local root console. For an attended or PIN seed, pass the separate join key or Factory PIN on protected standard input, for example `freesense-fleet request < /root/fleet-input` with a root-only input file. Keep the input file under the operator's existing credential-handling procedure.
2. Run `freesense-fleet compare` and compare the six digits with the controller operator over an independent channel. Approve the matching monitor request at the controller. The Factory invitation determines whether its controller also accepts approval bound to the appliance's serial or instance ID.
3. Run `freesense-fleet resume`. If the controller is still waiting, the command reports **Awaiting approval**. After a network interruption or restart, repeat it. If a completion response was lost, the node presents the same one-time completion credential.
4. The console and web page show **Enrolled**. The controller reports **Transport pending** until its first callback poll. This slice registers the monitor and provides its read-only status credential. Configure the management transport below to start authenticated polling. Fleet leaves firewall policy, interfaces, hostnames, backups and service configuration under local control.

`freesense-fleet cancel` aborts a waiting controller request and retains the original seed for another attempt. Use `resume` to reconcile a lost completion reply. When the controller is unavailable and you choose to abandon an uncommitted enrollment, `freesense-fleet discard` retires the local request, matching private identity and seed. Withdraw the outstanding invitation or node record at the controller.

`freesense-fleet leave` revokes the local monitor key and retires its identity. On the controller, use the Remove action beside the firewall under Add and approve. This retires its callback, WireGuard peer and inventory references. The node's local TLS certificate stays in its protected appliance directory. Restoring an earlier System XML backup cannot reactivate the retired monitor. For loss of the private identity, restore the matching private appliance backup under administrative control or reprovision the node and issue a fresh invitation.

The node verifies the exact leaf certificate fingerprint from the Factory link on each HTTPS connection. Root-only files in `/cf/conf/fleet/` hold the invitation, pending exchange and enrolled identity as appropriate. System configuration stores the public membership record and API verifier. The Optional Package requires the PHP 8.6 sodium extension. PIN seeds also require native AES-GCM support.

## Hosting a Fleet enrollment controller

A new controller opens **Add and approve > Setup guide** for an operator who can configure it. Save the listener, review the exact LAN source, destination and TCP/UDP ports, then apply the listener after confirming the packet-filter rules. The enrollment step appears after a fresh listener observation reports **Listening**. It shows pending approvals, enrolled nodes and verified management connections. **Controller settings** remains available for manual configuration and can reopen the guide.

1. On the controller appliance, open **System > FreeSense Fleet**. Select **Enable enrollment listener**, set the comma-separated list of permitted IPv4 addresses of the enrolling firewalls on the static LAN and choose a TCP port from 1024 to 65535. Save the listener. Keep its IPv4 address, peer and port distinct from existing services.
2. In the System firewall, confirm an ordinary LAN IPv4 TCP pass from each exact peer to the controller's LAN address and enrollment port. Place it before any overlapping LAN decision. A floating or group decision overlapping the same ingress flow must also be resolved. Choose **Apply listener**. The page reports **Listening** after the native process, socket, LAN address and confirmed PF policy match. For local administration, `freesense-fleet-controller configure PEER PORT` and `start` apply the same settings.
3. Run `freesense-fleet-controller invite LABEL HOURS [SERIAL [INSTANCE]]` at the controller console. The lifetime is 1 to 720 hours. The command reports the path of a private Factory seed. Transfer it using your trusted provisioning procedure, then retire the export copy. The invite command requests the monitor role. Optional machine identifiers constrain the requesting node, and the standard invitation requires separate operator approval.
4. Start the node's enrollment, then exchange its local comparison number with the controller operator over a separate channel. Under **Pending approvals**, enter those six digits and choose **Approve monitor**. Choose **Reject enrollment** for an unexpected device. An open invitation can be withdrawn before completion. On the node, run `freesense-fleet resume`.
5. **Status > FreeSense Fleet** lists enrolled firewalls with their management transport state. The dashboard grant `page-status-fleet-dashboard` and scope `packages.fleet-dashboard:read` provide inventory access. **System > FreeSense Fleet** has its own grant `page-system-fleet-controller`. Approval, rejection, withdrawal and listener changes also require a credential permitted to write `packages.fleet-controller`.

The listener serves the five enrollment protocol operations. Nginx restricts the actual client address and forwards accepted traffic to a private Unix socket. The backend verifies the saved binding and active firewall generation for every request. If a permit is withdrawn, reapply the reviewed rule to resume enrollment. A service restart preserves pending requests and enrolled nodes. Invitations cap at 256 retained records, pending and recently terminal requests at 512 and enrolled monitors at 256. Old invitation records retire 24 hours after their expiry.

Applying the listener records the approved interface, address, peers and ports. At boot and once per minute the controller verifies this binding against the saved configuration and active PF policy, recovers its listener and reconciles enrolled WireGuard peers. Saving a different binding requires another **Apply listener**. **Stop listener** and disabling the controller clear the approval, including across reboots.

For controller backup, stop the listener, quiesce administrative changes and take a consistent private filesystem snapshot of `/cf/conf/`, including the encrypted controller vault, its master and signing keys, TLS identity and matching System configuration. Protect the snapshot as a credential backup. Restore those files and their original private root permissions together before starting the listener. Package removal stops its processes and leaves the appliance's private state available for recovery.

## Factory enrollment

The **Deployment Factory** tab creates an invitation for one approved peer. Its dedicated grant is `page-system-fleet-factory`. Read access to `packages.fleet-factory` includes the credentials in active browser-created exports and belongs only to provisioning operators. Write access permits invitation creation and withdrawal of the waiting members of a batch. Choose a role, mode, lifetime and any serial or instance binding. Download the FAT image directly, or rename the installer seed to `fleet-join.conf` or the cloud file to `user-data` on delivery. Deliver the operator code separately. The page stops serving exports at withdrawal, expiry or completion. Console-created exports stay under local console custody.

For a single approved LAN peer, use `freesense-fleet-controller factory MODE LABEL HOURS [SERIAL [INSTANCE]]`. For a listener with multiple peers, use `freesense-fleet-controller factory-for PEER MODE LABEL HOURS [SERIAL [INSTANCE]]` so each invitation is bound to one approved source. Choose `attended`, `pin`, `unattended` or `automatic`. Automatic enrollment requires a serial or instance binding and runs when the node has usable networking and synchronized time. A cancelled request stays paused for that seed. Other modes require the operator to start the join. The command returns local paths.

Transfer **only** the generated `fleet-join.conf` to installer media, or use `user-data` as cloud-init user data. To create a FAT image, run `freesense-fleet-controller media EXPORT_DIRECTORY_NAME` with the generated `factory-*` directory name and transfer the returned image. Deliver `operator-code` separately to the intended operator for attended and PIN enrollment. Protect and retire each private export after use.

### Factory batches

On Deployment Factory, choose **Create Factory batch**. Select one role, lifetime and enrollment mode for the batch, then paste device rows or load a UTF-8 CSV file. Use the header below. Each row names one device and one of the listener's approved IPv4 peers. Serial and instance are optional for attended enrollment. Automatic monitor enrollment requires at least one of them for every device.

~~~csv
label,peer,serial,instance
Branch North,192.0.2.2,lab-north,
Branch South,192.0.2.3,,lab-south
~~~

Review the parsed rows before issuing up to 16 invitations in one transaction. Duplicate device names or bindings and unapproved peers invalidate the batch. Monitor and managed invites preserve the same local approval rules as single-device creation. Search the export list by batch name to find the individual installer seeds, cloud-init files, media and separate operator codes. Withdraw an unused invitation from the controller inventory.

Under **Deployment Factory > Open batches**, review the firewalls still waiting and withdraw their invitations together. Each issuance has its own identity, including runs with the same batch name. If a firewall joins after the list opens, refresh and review the remaining invitations before confirming. Already enrolled nodes keep their connection.

## Fleet connections

The controller's **System > Fleet connections** page selects the path for each enrolled node. A saved preference takes effect on its next poll. View the last successful authenticated heartbeat on the status dashboard. An enrolled node keeps its certificate identity when its route changes.

**WireGuard.** Enable the management overlay in controller listener settings, approve the required UDP permit and apply the listener. Fleet uses its own controller and node interfaces and an IPv6 host address for each peer. Confirm the node firewall's callback permit before activating its transport. Operator VPNs have separate identities and interfaces.

**Direct TLS and Tailscale.** On the enrolled firewall, open **System > Central Management > Direct TLS or Tailscale listener**. For Direct TLS, select the firewall's configured static LAN IPv4 address and the address from which the controller connects. For Tailscale, both addresses must belong to the tailnet IPv4 range. Bring up the existing tailnet connection first and allow the controller to reach the node on TCP 8444 in the tailnet policy. Fleet verifies that the node address is assigned to `tailscale0` and that the controller routes the selected destination through `tailscale0`. [Tailscale IP addressing](https://tailscale.com/docs/concepts/tailscale-ip-addresses)

1. Choose whether this listener admits managed DNS operations. That option requires a managed enrollment. Save the listener, then review and confirm the System firewall policy. The permit names the interface, the one controller source, the local IPv4 destination and TCP 8444.
2. On the controller's **Fleet connections** page, select the same network and enter the node IPv4 address. Check the last verified path after the next heartbeat. TLS authentication uses the enrolled certificate and canonical Fleet authority on either network.
3. To stop the listener, use **Disable network listener** on the firewall and confirm the updated firewall policy. The controller's connection preference can then be changed independently.

The local console equivalents are `freesense-fleet network-configure direct LOCAL_IPV4 CONTROLLER_IPV4 monitor` or `freesense-fleet network-configure tailscale LOCAL_IPV4 CONTROLLER_IPV4 managed`. Either network accepts the explicit `monitor` or `managed` scope. The minute job reconciles the listener after policy confirmation. `freesense-fleet network-reconcile` checks it immediately and `freesense-fleet network-disable` removes it. Tailnet authentication, key renewal and ACLs are operated separately.

**Cloudflare Tunnel.** Configure one Cloudflare Access application hostname per origin. These instructions use a dashboard-created tunnel with a TCP published application and a Service Auth policy for the controller.

1. On the enrolled node run `freesense-fleet origin-enable`. The Fleet TLS heartbeat origin listens on `127.0.0.1:18444`. Run the origin-side `cloudflared` connector on that appliance and point the tunnel's TCP service to `tcp://127.0.0.1:18444`. For cloudflared 2025.4.0 or later, the service can read the dashboard-issued tunnel token from a protected file with `cloudflared tunnel run --token-file /path/to/tunnel-token`. Store the token file outside the Fleet export directories. [Cloudflare tunnel run parameters](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/configure-tunnels/run-parameters/)
2. On the controller, run the Access TCP client for that hostname with a dedicated loopback listener. For example, `cloudflared access tcp --hostname branch.example.org --url 127.0.0.1:19210`. Supply the Access service token through the process manager's protected `TUNNEL_SERVICE_TOKEN_ID` and `TUNNEL_SERVICE_TOKEN_SECRET` environment. Give each simultaneously configured node a different port.
3. On **Fleet connections**, select the enrolled firewall, choose Cloudflare and save its local Access TCP port. The client verifies the enrolled appliance certificate over the tunnel before sending the Fleet bearer. Check the dashboard for the next successful poll.
4. To withdraw access, disable the origin with `freesense-fleet origin-disable`, revoke the Access service token or policy as appropriate, and stop the corresponding connector. To resume WireGuard polling, select WireGuard on the connections page.

The operator provisions and supervises both Cloudflare processes. A live Cloudflare account and an appliance-to-appliance tunnel are required to qualify the complete path. [Cloudflare TCP applications](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/non-http/cloudflared-authentication/arbitrary-tcp/) | [Access service tokens](https://developers.cloudflare.com/cloudflare-one/access-controls/service-credentials/service-tokens/)


## Managed enrollment and settings templates

Issue a managed invitation with `freesense-fleet-controller managed-for PEER MODE LABEL HOURS [SERIAL [INSTANCE]]`. Choose attended, PIN or unattended media. The node operator must explicitly request managed access using Central Management or `freesense-fleet request-managed`. Compare the displayed number and review the requested role on the controller. Automatic approval is available for bound monitor enrollment only.

Under **Fleet templates**, select DNS servers and the target group or firewalls. Preview the current values and ownership on a managed firewall before applying the template. Verify the resulting server list on that firewall. Use `freesense-fleet dns-release` locally to release ownership. For managed DNS over a dashboard-created Cloudflare Tunnel the node operator must separately allow the managed origin with `freesense-fleet origin-enable-managed`. The ordinary `origin-enable` setting exposes only the heartbeat.


### Time templates

Open System > Fleet > Templates > Time templates to choose an installed time zone and one to five ordered upstream servers. Preview each managed firewall before applying. Schedules can check time drift. The node administrator releases local time ownership with `freesense-fleet time-release`. Existing per-peer overrides require local review. Service enablement and the remaining NTP settings are managed locally in Services > NTP.

## Audit policies

The **Policies** tab audits enrolled firewalls. In **View > Policies**, save a named policy for all firewalls, groups or individual firewalls. Select any combination of SSH disabled or key-only, a minimum System package version, a pinned version, the update channel and the maximum age of an archived backup. The SSH rule reads the node's saved Admin Access setting from its authenticated heartbeat. The version and channel rules use the node's current catalog observation. The backup rule reads the newest configuration archive retained on the controller.

In **View > Compliance**, each rule shows its results across the selected firewalls. A node-specific setting takes precedence over a group setting. A group setting takes precedence over the fleet default. Different values at the same specificity produce a conflict. An SSH observation needs an online heartbeat, and a catalog sample expires after one hour. In **View > Exceptions**, record a reason and UTC through-date for one firewall and rule. The exception covers a failing result through that date and can be ended at any time. Audit policies report results without changing the node.

## Update inventory

The **Updates** tab reports the installed System package, the version offered by the node's local signed repository catalog, its channel and the observation time. An enrolled node reads the on-disk catalogs every ten minutes. Samples older than an hour show as unknown. A local operator can collect a sample immediately with `freesense-fleet catalog`. Select a firewall to inspect the local package plan summary, including install/change/removal counts, downgrade or System-removal flags, automatic boot environment and rollback settings, and expected restart. A missing or expired plan is shown explicitly. Refreshing the controller page reads its latest observations.

## Managed configuration backup

On the managed firewall, a full administrator can enable backup export for its enrolled controller in **Diagnostics > Backup & Restore > Fleet controller backup access**. The root console equivalents are `freesense-fleet backup-enable` and `freesense-fleet backup-disable`. **System > Central Management** shows the current permission. Disabling it takes effect on the next request. Leaving Fleet retires that permission.

A managed connection can retrieve the full System configuration, including credentials stored in XML, after the administrator enables export. Fleet verifies the TLS pin, enrollment, source and current permission before each download. The limit is 4 MiB of configuration XML. SSH host key files, DHCP leases, and private Fleet identity files stay on the appliance. Source and destination compare the enrolled node identifier, document format, exact byte length and SHA-256 digest. The resulting XML opens through the normal System restore flow.


Under **System > Fleet backups**, open **Backup collection** to collect an approved firewall or review its last result. Identical configurations reuse the latest verified copy. The archive encrypts each snapshot under the controller's private vault key. Keep the vault and its backup files together for controller recovery.

Retention starts at the latest 10 captures per firewall, plus the latest capture in each of the last 14 UTC days, 8 weeks and 12 months. A pin keeps a capture outside these limits. Changing retention removes expired captures. The newest enrolled firewall backup is protected. The controller stops admitting new captures at 2,048 retained files or 512 MiB of configuration data. **Fleet backups** has its own page and API grant for metadata and operations. Downloading full configuration XML additionally requires an unrestricted all-pages administrator.

Open **Backup sets** to assign alternate retention to all managed firewalls, named firewalls or groups. If two sets target a firewall, each can keep versions that the other would expire. Firewalls with no matching set use the controller default. Removing a firewall leaves its archive available for manual recovery.

For an unrestricted administrator, **Compare backups** opens two retained versions of the same firewall. The controller decrypts both files locally and reports which configuration areas were added, removed or changed. Common System settings, including DNS servers and user accounts, have separate rows. Private XML values and unrecognized element names stay out of the report.

Under **Fleet connections**, a direct TLS, Tailscale or Cloudflare Access TCP primary can use the enrolled WireGuard overlay as its fallback. The default has no alternate path. Both paths use the same enrolled callback credential and certificate pin. A successful poll reports the path that returned the authenticated heartbeat. If a primary is unreachable, a read can move to the fallback. Before a managed write with fallback enabled, the controller verifies the node and role with a heartbeat, then sends the write once on that route. A peer refusal ends the request. A lost write response leaves the outcome unconfirmed and requires a fresh preview.

Under Backups, **Preview restore** verifies an archived configuration against a fresh export from its enrolled managed firewall. It requires full administrator access and the node's current backup-export consent. The preview lists changed configuration areas. Restoring settings and validating service startup or recovery require a separate workflow.

## Scheduled work

Under **Fleet schedules**, create a configuration backup or DNS template audit on one or more weekdays for one managed firewall, a group or all managed firewalls. The schedule records the controller's configured time zone when saved. Run now queues the current targets. The worker runs one firewall at a time, verifies it still belongs to the target, and stops on failure or a lost worker lease. An audit reads remote DNS state and leaves interactive previews intact. The status shows missed runs after a delay over fifteen minutes. Pausing discards the remaining queue. A disabled or explicitly stopped controller does not start scheduled work.

## Managed local accounts

In System > Central Management, a full administrator on a managed firewall must enable Fleet account access. Under System > Fleet > Users, select a firewall, preview one name beginning with `fleet-user-`, and review the desired description and disabled state. Creating the account requires an initial password. The controller does not retain it. Apply consumes the preview. If delivery is uncertain, preview again.

Accounts are ordinary local users without page privileges, shell access, extra groups, or SSH keys. Fleet can update the description and enabled state of an account it created. A matching local account, an inherited privilege, or a local account edit blocks further writes. To return an account to local administration, run `freesense-fleet users-release NAME` on the firewall. Turning off account access prevents future comparisons and changes. Leaving Fleet releases ownership and preserves the local accounts.

Under **Add and approve > Controller settings**, enable **Send Fleet alerts to System notifications** to forward connection loss, recovery and operations needing attention to the appliance inbox and its configured notification channels. Forwarded notices contain the event type. Firewall names, configuration data and detailed results remain on the Fleet Activity page. Disabling delivery discards queued notices.

### Account comparison by firewall group

On Fleet Users select **Group comparisons**, choose a firewall group, and enter the desired account name, description and enabled state. Fleet compares each managed firewall individually and skips monitor members. The group view lists the outcome, the last observation time and the current owned account details when available. Leaving the page stops new probes. **Continue comparison** resumes the remaining members. A single-firewall refresh renews that member's review.

A comparison never provisions an account by itself. Select one firewall, review its current and desired values, then enter an initial password only if it needs a new account. Changing group membership cancels that group's review and outstanding approvals. Clearing a comparison discards the controller's comparison record and approvals while preserving the node accounts.

Under **Fleet schedules > Maintenance windows**, define the permitted weekdays, start and elapsed duration (30?1440 minutes) in controller local time. Assign a window to a schedule to restrict when each firewall operation may start. If the window closes during a group run, the current operation finishes and the worker stops before the next firewall. An assigned window must be removed from its schedules before it can be deleted.

## HA pairs

**Fleet > HA pairs** compares live CARP observations from two selected enrolled firewalls. The pair list shows each configured VIP and VHID, both member roles and the most recent sample time for each firewall. A healthy pair requires current authenticated observations and one MASTER and one BACKUP per shared address. Pairing and removal update controller records. Local System continues to own CARP and PF state synchronization. Grant readers `page-status-fleet-ha` and `packages.fleet-ha:read`. Pair changes also require the corresponding write access.

## Resource history

In the Fleet dashboard, open a firewall and select **History** under **System resources** to review one-minute load, memory use and root filesystem use. The controller keeps the latest sample in each half-hour interval for 24 hours. An absent measurement appears as unknown. Returning to the inventory preserves its group and search.

## Wall display

**Status > Fleet wall display** shows aggregate counts and the last poll time. The screen refreshes every minute while visible and clears the counts if the controller cannot refresh them. Full screen is available in supported browsers. Give a display account the dedicated `page-status-fleet-display` privilege. A scoped API key also needs `packages.fleet-display:read`. This page returns counts only. Unattended kiosk keys with per-screen network restrictions remain on the parity checklist.

## Emergency suspension on a managed firewall

A local full administrator can open System > Central Management > Emergency suspension, enter a reason and select 1 to 24 hours. Previously approved controller changes resume at expiry according to the firewall clock or when a local full administrator explicitly resumes them. The controller can still check heartbeat, preview permitted accounts, read DNS and time configuration, and collect backups if the node previously authorized export. A pause preserves account ownership, local changes and all consent settings. Leaving Fleet removes the local pause.

The node shows the operator, local reason and expiry. The Fleet firewall overview displays the pause and expiry observed at the last authenticated poll. Activity records the first observed suspension and subsequent resumption. A suspension enters the existing controller alert queue when Fleet notifications are enabled. A damaged local pause record keeps writes closed until a local administrator reviews and resets it. At a root console, use `freesense-fleet change-status` to review the current revision, then `freesense-fleet pause-changes HOURS REVISION` and enter a reason on standard input. To resume early use `freesense-fleet resume-changes REVISION` with the current paused revision.

## Losing the controller

Fleet keeps what a replacement controller needs on other firewalls. Everything stored there is sealed with the controller's master key, so a firewall holding it cannot read it.

1. On each managed firewall that should hold copies, run `freesense-fleet replicas-enable` at its root console. A copy store holds at most 64 MiB. `freesense-fleet replicas-disable` stops new copies.
2. On the controller open **System > Fleet > Recovery**. Choose **Create recovery key** and write down the `FRK-` key. It is shown once and only its sealed envelope is stored. A new key replaces the old one once the copies are synced. Choose **Choose firewalls** to select the managed firewalls or groups that hold copies.
3. The controller makes a sealed backup of its own state daily and syncs every chosen firewall every 15 minutes (`freesense-fleet-controller replicas`). Each run is bounded and resumes where the last one stopped. The page shows the last sync, its result and the space used per firewall.

To rebuild a lost controller, install the Fleet package on a new controller that has no Fleet state. On any firewall that held copies run `freesense-fleet replicas-export /root/fleet-copies.fsfa` and move the archive to the new controller. There run `freesense-fleet-controller recover /root/fleet-copies.fsfa` and type the recovery key on standard input. The command refuses a wrong key, a damaged archive and a controller that already has Fleet state. Then configure and apply the controller listener and check each firewall on the Fleet dashboard. Delete the archive afterwards.
