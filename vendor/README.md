# vendor/

Third-party build-time dependencies that aren't fetched from crates.io.

## npcap-sdk/

The [Npcap SDK](https://npcap.com/#download) (headers + `wpcap.lib`/`Packet.lib` import
libraries), needed to *link* `fathom-capture`'s `pcap` crate dependency on Windows. This is a
build-time-only requirement - it does not provide the actual packet-capture driver.

Not committed to this repo: Npcap's SDK license restricts redistribution. Run
`tools/fetch-npcap-sdk.ps1` to download and extract it into `vendor/npcap-sdk/` (gitignored).

CI runs on Linux (`libpcap-dev`) and does **not** fetch the Windows Npcap SDK; the Npcap
link path is exercised on developer machines (and optionally a Windows CI leg — see
`todo.md` Phase 13).

To actually *run* live capture (not just build it), the Npcap runtime itself must be installed
separately - see https://npcap.com/#download ("Npcap installer"). That installer requires
admin rights and is a separate concern from the SDK here.
