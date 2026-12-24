# Log and file formats

Everything in this kit was exported by the Ghatpath IT team (fictional) for the hunt window **Monday 16 November 2026 00:00 IST to Sunday 22 November 2026 23:59 IST**.

## How the data was made safe to share

- Every public domain name was replaced by a made-up name ending in **`.example`**. Treat `<name>.example` as the registered domain. For example, the registered domain of `img.fastcdn.example` is `fastcdn.example`.
- Internal names end in **`.gcl.internal`**.
- Public IP addresses come from the ranges reserved for documentation (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`). Internal addresses are in `10.0.0.0/8`.
- None of these names or addresses lead anywhere real. Do not try to visit or look them up anyway (see the rules in `HUNT-BRIEF.md`).

## The network in one table

| Site | Subnet | DNS resolver |
| --- | --- | --- |
| Head office, Kolhapur | `10.10.0.0/16` (laptops `10.10.1.x`, call centre `10.10.2.x`, servers `10.10.5.x`, printers `10.10.9.x`) | `dns-hq` (10.10.5.53) |
| Kolhapur depot | `10.21.0.0/24` | `dns-depots` (10.20.0.53) |
| Pune depot | `10.22.0.0/24` | `dns-depots` |
| Belagavi depot | `10.23.0.0/24` | `dns-depots` |
| Panaji depot | `10.24.0.0/24` | `dns-depots` |

## `logs/dns-hq.jsonl.gz` — head-office resolver

Gzip-compressed JSON Lines: one JSON object per line.

```json
{"ts":"2026-11-16T07:18:07.400Z","client":"10.10.1.189","qname":"static.fastcdn.example","qtype":"A","rcode":"NOERROR","answers":["198.51.100.190"],"resp_len":78}
```

| Field | Meaning |
| --- | --- |
| `ts` | Time the query arrived, **UTC** (the `Z` at the end), millisecond precision. |
| `client` | IP address of the device that asked. |
| `qname` | The name that was asked for. |
| `qtype` | Record type: `A`, `AAAA`, `TXT`, `SRV`. |
| `rcode` | Result: `NOERROR` (name exists), `NXDOMAIN` (name does not exist), `SERVFAIL`. |
| `answers` | List of answers (addresses, TXT strings or SRV targets). Can be empty. |
| `resp_len` | Size of the response in bytes. |

## `logs/dns-depots.log.gz` — depot resolver

Gzip-compressed plain text, one query per line, `key=value` fields after the timestamp:

```
2026-11-16 00:00:11.000 client=10.21.0.50 qtype=A qname=time.camvault.example rcode=NOERROR ancount=1 resp_len=77
```

| Part | Meaning |
| --- | --- |
| timestamp | Time the query arrived. This resolver is an older appliance set to **local time (IST, UTC+05:30)**. There is no time-zone marker in the line. |
| `client` | IP address of the device that asked. |
| `qtype`, `qname`, `rcode` | As above. The appliance logs `qname` **exactly as the device sent it**, so upper/lower case and a trailing dot can vary. DNS names are not case-sensitive. |
| `ancount` | Number of answers. The answers themselves are not logged. |
| `resp_len` | Size of the response in bytes. |

## `network/dhcp_leases.csv` — who had which IP, and when

| Column | Meaning |
| --- | --- |
| `lease_start_utc`, `lease_end_utc` | The lease interval in **UTC**. The device held the IP from the start time up to (but not including) the end time. |
| `ip`, `mac`, `hostname` | The address, the device's network card and its name. |

Laptops, call centre PCs, depot counter PCs and depot office PCs get their addresses from DHCP, so **an IP address can belong to different devices at different times**. Servers, printers, kiosks and CCTV recorders have fixed addresses, listed in `assets.csv`; they are not in the lease file.

## `network/assets.csv`

`hostname, mac, site, device_type, used_by, ip_assignment, static_ip, dns_resolver` for all 87 devices that use the two resolvers.

## `network/known_services.csv`

The IT team's list of services the company knows about and expects to see, with the expected behaviour (`domain, owner, used_by, expected_behaviour`). A domain on this list can still be abused, but behaviour that matches the description is normal.

## `network/change_log.csv`

IT changes made just before and during the hunt window (`change_id, when_ist, title, systems, details`).
