# Nmap service inventory

> Observations only. Open ports and version banners do not establish a vulnerability.

- Hosts represented: 2
- Explicit port records: 4
- Open port records: 2
- Input SHA-256: `4eb06aa9e72f530a61f6aaba96c42131eabc559888547e64cb8b9b66c572d293`

| Address | Host state | Port | State | Service | Product / version | Detection |
| --- | --- | --- | --- | --- | --- | --- |
| 192.0.2.11 | up | 22/tcp | open | ssh | not reported | table; confidence=3 |
| 192.0.2.11 | up | 80/tcp | closed | http | not reported | table; confidence=3 |
| 192.0.2.11 | up | 443/tcp | open | https | Example Web Server 1.0 | probed; confidence=10 |
| 192.0.2.12 | up | 53/udp | open&#124;filtered | domain | not reported | table; confidence=3 |

## Interpretation limits

- Service observations are not confirmed vulnerabilities.
- Only explicit host/ports/port entries are listed; extraports are omitted.
- This tool does not run scans, resolve names or fetch external XML resources.
- Addresses and banners can be sensitive: review before sharing.
