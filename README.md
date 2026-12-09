# homeaddr

Keeps firewall rules pointed at the home network's public address, which the
ISP changes without notice. Each run detects the address once and reconciles
every sink; a run that cannot do both safely exits non-zero and changes nothing.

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
`/32`. A new address is added before the old rule is removed, and the group is
read back afterwards to verify the result.

**Cloudflare AAAA record.** One AAAA record is kept inside the home /64. It is
rewritten only when its address leaves the prefix, so an address chosen
elsewhere in the same /64 stays. Before the record moves to a new prefix, an
informational `HomeIPv6PrefixChanged` alert goes to Alertmanager; if that
fails, the record is not moved and the next run tries both again.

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
| Cloudflare API token (zone read, DNS edit) | | `CLOUDFLARE_API_TOKEN` |
| Alertmanager for prefix changes | `-alertmanager-url` | `HOMEADDR_ALERTMANAGER_URL` |

Each sink runs only when configured: the OCI group needs `-oci-nsg-id`, the
AAAA record needs `-cloudflare-aaaa`. `-dry-run` detects the addresses and reads
the group without changing anything.

The OCI user needs only `manage network-security-groups` in the group's
compartment. Run it on a schedule (a Kubernetes CronJob every few minutes) and
alert when it has not succeeded for longer than you can be locked out.

## Development

```sh
make lint test test/race build container-test
```

Licensed under the GNU Affero General Public License v3.0 only.
