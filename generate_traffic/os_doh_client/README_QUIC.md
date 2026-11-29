# DoH over QUIC (HTTP/3) on macOS

Observed 14/11/2026: from session macos_cloudflare_20261114_184730 on, macOS sent its OS-level DoH to
1.1.1.1 over QUIC (UDP/443) instead of HTTP/2 over TCP (14,327 UDP vs 504 TCP packets). Session 1
(152337) had 158 QUIC packets, all inside block 0; session 2 (170532) had none.

The Windows original and Model-B training data are TCP/HTTP-2, so QUIC sessions are excluded
(`processed/excluded.csv`) and the precheck aborts when QUIC to a resolver is seen.
Fix: `pf/block_doh_quic.conf` rejects UDP/443 to the three resolvers so the client falls back to TCP.
pf state is lost on reboot: reload it together with ChmodBPF.

Update 21:40: pf rule loaded and evaluated (2,074 evaluations) but matched 0 packets: macOS QUIC uses the
user-space network stack, which pf does not filter. pf approach abandoned. Sessions now run regardless of
transport; `precheck_transport` (tcp/mixed/quic) is recorded and processing excludes QUIC-dominated
sessions from the TCP analysis (pcaps kept as a separate stratum).
