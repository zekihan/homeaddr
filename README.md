# homeaddr

Keeps firewall rules, DNS records and IP lists pointed at the home network's
public address, which the ISP changes without notice. Each run detects each
configured address family once. Failed detection leaves that family's sinks
untouched. Any failure exits non-zero. Successful changes remain in place,
so the next run can retry unfinished work from the current state.

## Detection

The public IPv4 address comes from every configured source, and must be the
same from all of them. The defaults are Cloudflare's trace endpoint
(`https://1.1.1.1/cdn-cgi/trace`) and `https://api.ipify.org`. Private, shared
(CGNAT), documentation and other non-public addresses are rejected.

The IPv6 address comes from `https://[2606:4700:4700::1111]/cdn-cgi/trace` and
`https://api6.ipify.org`, which must agree on the /64; only global unicast
addresses count. The two families are detected and written independently.

## Sinks

**OCI network security group.** The group is dedicated to this tool. It ends
up holding exactly one rule: stateful ingress TCP to one port from the home
`/32`. The new rule must appear in the group before the old rule is removed.
The group is read back after cleanup to verify the result.

**Cloudflare AAAA record.** One AAAA record is kept inside the home /64. It is
rewritten only when its address leaves the prefix, so an address chosen
elsewhere in the same /64 stays. Before the record moves to a new prefix, an
informational `HomeIPv6PrefixChanged` alert goes to Alertmanager; if that
fails, the record is not moved and the next run tries both again.

**Cloudflare A record.** One A record is kept at the home IPv4 address.

**Cloudflare IP list.** One account IP list keeps the home IPv4 address. Only
items whose comment matches `-cloudflare-list-managed` belong to the sink
(`managed-by-homeaddr` by default; widen it to adopt another updater's items).
The address is added with that comment unless some item already holds it.
Once the address is visible in the list, managed items holding any other
address are removed and the list is read back to verify it. Other items,
such as static addresses kept by Terraform, are never touched.

## Running

```sh
homeaddr -oci-nsg-id ocid1.networksecuritygroup... -oci-private-key-file /key.pem
```

| Setting | Flag | Environment |
|---|---|---|
| Address sources, comma-separated | `-sources` | `HOMEADDR_SOURCES` |
| Network security group OCID | `-oci-nsg-id` | `HOMEADDR_OCI_NSG_ID` |
| TCP port to open | `-oci-port` (22) | |
| API signing key file | `-oci-private-key-file` | `OCI_PRIVATE_KEY_FILE` |
| Tenancy, user, key fingerprint, region | | `OCI_TENANCY`, `OCI_USER`, `OCI_FINGERPRINT`, `OCI_REGION` |
| IPv6 sources, comma-separated | `-sources6` | `HOMEADDR_SOURCES6` |
| AAAA record name | `-cloudflare-aaaa` | `HOMEADDR_CF_AAAA_NAME` |
| Its Cloudflare zone | `-cloudflare-zone` | `HOMEADDR_CF_ZONE` |
| A record name | `-cloudflare-a` | `HOMEADDR_CF_A_NAME` |
| IP list account ID and name | `-cloudflare-account`, `-cloudflare-list` | `HOMEADDR_CF_ACCOUNT`, `HOMEADDR_CF_LIST` |
| Comments of the list items it owns (regular expression) | `-cloudflare-list-managed` | `HOMEADDR_CF_LIST_MANAGED` |
| Cloudflare API token (zone read, DNS edit, account filter lists edit) | | `CLOUDFLARE_API_TOKEN` |
| Alertmanager for prefix changes | `-alertmanager-url` | `HOMEADDR_ALERTMANAGER_URL` |

Each sink runs only when configured: the OCI group needs `-oci-nsg-id`, the
AAAA record `-cloudflare-aaaa`, the A record `-cloudflare-a` and the IP list
`-cloudflare-list`. `-dry-run` detects the addresses and reads the group
without changing anything.

The OCI user needs only `manage network-security-groups` in the group's
compartment. Run it on a schedule (a Kubernetes CronJob every few minutes) and
alert when it has not succeeded for longer than you can be locked out.

## Development

```sh
make lint test test/race build container-test
```

Licensed under the GNU Affero General Public License v3.0 only.
