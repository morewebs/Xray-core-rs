This test-only Go program is overlaid onto an archive of Xray commit
`b032f4c645a97f3b0fd02d5946cddbe99e65cab3`. It calls that commit's JSON
builder and protobuf serializer. For `absent` cases, it clears only
`config.Outbound[0].SenderSettings`; `present` cases retain the JSON builder's
non-nil sender. The compared Go runtime executable remains unmodified.

Build with `python rust/interop/build_udp_sender_fixture.py --go PATH_TO_GO_PEER
--reference-manifest PATH_TO_REFERENCE_INFO --output OUTPUT_DIRECTORY`.
The generated `SENDER-REFERENCE-INFO.json` records the pinned revision,
original peer hash, exact fixture source hash, toolchain, build flags, and
resulting config-maker hash. The process comparison helper verifies these
inputs before opening any network fixtures.
