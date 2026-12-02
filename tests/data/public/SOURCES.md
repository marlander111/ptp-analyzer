# Public PTP samples — sources, licences, checksums

Used only as decoder/compatibility vectors (no incidents inside). Retrieved 2026-12-02.

## tcpdump test suite (`tcpdump/`)

- Upstream: https://github.com/the-tcpdump-group/tcpdump, `tests/`, pinned commit `3541bd5d38635e208d7dd47cc6ea2af00dd7ef0c`
- URL pattern: `https://raw.githubusercontent.com/the-tcpdump-group/tcpdump/3541bd5d38635e208d7dd47cc6ea2af00dd7ef0c/tests/<file>`
- Licence: BSD 3-clause (tcpdump `LICENSE`, copied as `tcpdump/LICENSE.tcpdump`). The `.out` files are tcpdump's expected decodes (TESTLIST options: `ptp_ethernet` uses `-e`, others none) and serve as an independent reference decode.

| File | Frames | Content | SHA-256 |
|---|---|---|---|
| ptp.pcap | 5 | UDPv4 E2E, Delay_Req/Resp, Announce, Sync, Follow_Up | 620d75af99d5219914f915a6ad68ac3ac05812756c6b0bdcda893dcec87e6fe1 |
| ptp.out | — | expected decode | 9b34bb1f2f6091583f5e9b4afa8b8e7cd67424279dbb75faf66eeb95901e7d1b |
| ptp_ethernet.pcap | 205 | PTP over L2 (EtherType 0x88F7) | 36274ef245c37b11c6caa813ff9c7550189e5baee8c1c4b93b0ed6ddf6202036 |
| ptp_ethernet.out | — | expected decode (`-e`) | be07eccbb18a9164d7aa446eb1c7d4cb738528e4df555fc4c2cbe52aae7ee22f |
| ptp_corrections.pcap | 3 | non-zero correctionField (ns + sub-ns) | c4810f8793fdde5472a13167405919b73dcf7846f7117957571bcc44d61b449a |
| ptp_corrections.out | — | expected decode | df00dcb39344fb0186048860a3ca10ca90a416f8590212d8b08683e6fc1a4246 |
| ptp_management.pcap | 10 | Management messages + TLVs | 46d6d530fcb9b027e88a8ab020364461bbbf0a58bfb2332b1e0f3c247720928f |
| ptp_management.out | — | expected decode | 67f403bdec0d4e4a20d37cd5311af01bffba11bfa689191362b2ef016659a244 |
| ptp_v2_1.pcap | 38 | PTP v2.1 (minorVersionPTP 1) | b0693ff043e2464d095cc2e19804a4b0d1bc5e59f7d7c54f41b69294fd526edd |
| ptp_v2_1.out | — | expected decode | 5e6c39b10a586dd8c5dc74d0e9149ba65b1341873b1fc7cfe5931194a2031478 |
| LICENSE.tcpdump | — | licence text | 8a54594d257e14a5260ac770f1633516cb51e3fc28c40136ce2697014eda7afd |

## PTP Analyzer v1 example (`v1/`)

- Upstream: https://github.com/marlander111/ptp-analyzer, `example/ptp_example.pcap`, last changed in commit `5a4cc82c7b68193195957e2a094789a077d5c231`
- Licence: GPL-3.0 (project licence)

| File | Frames | Content | SHA-256 |
|---|---|---|---|
| ptp_example.pcap | 128 | gPTP / Pdelay (2021); regression vs v1. **pcapng format despite the .pcap extension** (formats must be detected by magic number) | 665905f8f20d0dd30e1010ab5f3384d41bbdeaf12ef7c92aa820cecf0d1799d1 |

## Wireshark SampleCaptures — NOT included (pending)

`ptpv2.pcap` and `ptpv2_anon.pcapng` (https://wiki.wireshark.org/SampleCaptures) could not be downloaded:
the host is blocked by the build sandbox network policy (HTTP 403). To be added manually with URL, licence
note and SHA-256. Without them the corpus has no real pcapng input; pcapng coverage relies on the test pcap
builder (design §9.3) until then.
