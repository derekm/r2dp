mockfwd_path = r2dp_mockfwd.full_path()

test('test_proto',
  executable('test_proto', 'test_proto.c',
    include_directories: include_directories('../include'),
    link_with: libr2dp),
  is_parallel: false)

# p4_map: ctl -> SWX extern parameter mapping (pure, every build)
test('p4_map', executable('p4_map', 'p4_map.c'))
# p4_spec_check: how p4c-dpdk lowered the program's safety decisions
# (per-packet metadata reset, IHL/fragment gates, post-decrypt authz)
test('p4_spec_check', find_program('p4_spec_check.sh'),
  args: [meson.project_source_root() / 'p4' / 'r2dp.out'])

# test_mock and shim_contract both spawn r2dp-mockfwd on a temp socket.
test('test_mock',
  executable('test_mock', 'test_mock.c',
    include_directories: include_directories('../include'),
    link_with: libr2dp),
  args: mockfwd_path,
  is_parallel: false)

test('shim_contract',
  executable('shim_contract', 'shim_contract.c',
    include_directories: include_directories('../include'),
    link_with: libr2dp),
  args: mockfwd_path,
  is_parallel: false)

# smoke_fwd drives a LIVE r2dp-fwd (control plane) via libr2dp, not the mock.
# It spawns the r2dp-fwd binary itself (path passed as arg 1).
test('smoke_fwd',
  executable('smoke_fwd', 'smoke_fwd.c',
    include_directories: include_directories('../include'),
    link_with: libr2dp),
  args: r2dp_fwd.full_path(),
  is_parallel: false)

# sad_dump: live exit-gate test -- spawns the real r2dp-fwd, installs SAs over
# the control socket, then R2DP_SA_DUMP must return exactly those SAs with the
# right (spi,proto,dst,enc,mode) i.e. the wire dump matches the forwarder SAD.
test('sad_dump',
  executable('sad_dump', 'sad_dump.c',
    include_directories: include_directories('../include'),
    link_with: libr2dp),
  args: r2dp_fwd.full_path(),
  is_parallel: false)

# gcm_kat: RFC 4106 ESP known-answer test for the DPDK dataplane (crypto_openssl
# vdev, no hugepages).  Only when DPDK is built.  SKIP (77) on a lane that has
# DPDK but no crypto_openssl/EAL must be treated as a failure (see KAT header).
if dpdk.found()
  test('gcm_kat',
    executable('gcm_kat', 'gcm_kat.c', '../fwd/dp_gcm.c',
      include_directories: [include_directories('../include'),
                            include_directories('../fwd')],
      dependencies: [dpdk, dependency('libcrypto')],
      c_args: ['-DR2DP_HAVE_DPDK=1']),
    is_parallel: false, timeout: 60)

  # dp_sa: production dp_dpdk.c SA table under ASan/UBSan -- C1 (no
  # sa_tab[-1] write on a fresh inbound install) and newest-SA egress pick.
  test('dp_sa',
    executable('dp_sa', 'dp_sa.c', '../fwd/dpdk_sad.c', '../fwd/dpdk_spd.c', '../fwd/dpdk_esp.c',
      '../fwd/dpdk_stats.c', '../fwd/dp_gcm.c', '../fwd/dp_nh.c', '../fwd/dpdk_nh.c', '../fwd/dp_sel.c',
      include_directories: [include_directories('../include'),
                            include_directories('../fwd')],
      dependencies: dpdk,
      link_with: libr2dp,
      c_args: ['-DR2DP_HAVE_DPDK=1']),
    is_parallel: false, timeout: 60)

  # dp_port: ethdev setup propagates each stage's own error (PORTIO P1)
  test('dp_port',
    executable('dp_port', 'dp_port.c', '../fwd/dpdk_port.c',
      include_directories: [include_directories('../include'),
                            include_directories('../fwd')],
      dependencies: dpdk,
      c_args: ['-DR2DP_HAVE_DPDK=1']),
    is_parallel: false, timeout: 60)

  # dp_path: outbound encrypt -> inbound decrypt through the production
  # data path, with policy dispositions (CI data-path coverage).
  test('dp_path',
    executable('dp_path', 'dp_path.c', '../fwd/dpdk_sad.c', '../fwd/dpdk_spd.c', '../fwd/dpdk_esp.c',
      '../fwd/dpdk_stats.c', '../fwd/dp_gcm.c', '../fwd/dp_nh.c', '../fwd/dpdk_nh.c',
      '../fwd/dp_sel.c',
      include_directories: [include_directories('../include'),
                            include_directories('../fwd')],
      dependencies: dpdk,
      link_with: libr2dp,
      c_args: ['-DR2DP_HAVE_DPDK=1']),
    is_parallel: false, timeout: 60)

  # dp_mt: three workers hammer shared SAs concurrently; each SA must be
  # processed by its owner only (unique sequence numbers, exactly-once
  # inbound acceptance, replay refused).
  test('dp_mt',
    executable('dp_mt', 'dp_mt.c', '../fwd/dpdk_sad.c', '../fwd/dpdk_spd.c',
      '../fwd/dpdk_esp.c', '../fwd/dpdk_stats.c', '../fwd/dp_gcm.c',
      '../fwd/dp_nh.c', '../fwd/dpdk_nh.c', '../fwd/dp_sel.c',
      include_directories: [include_directories('../include'),
                            include_directories('../fwd')],
      dependencies: dpdk,
      link_with: libr2dp,
      c_args: ['-DR2DP_HAVE_DPDK=1']),
    is_parallel: false, timeout: 60)

  # dp_grow: SA/SP/SAD/session-pool growth from empty to 10000 tunnels
  # with traffic running; allocation failure during growth.
  test('dp_grow',
    executable('dp_grow', 'dp_grow.c', '../fwd/dpdk_sad.c', '../fwd/dpdk_spd.c',
      '../fwd/dpdk_esp.c', '../fwd/dpdk_stats.c', '../fwd/dp_gcm.c',
      '../fwd/dp_nh.c', '../fwd/dpdk_nh.c', '../fwd/dp_sel.c',
      include_directories: [include_directories('../include'),
                            include_directories('../fwd')],
      dependencies: dpdk,
      link_with: libr2dp,
      c_args: ['-DR2DP_HAVE_DPDK=1']),
    # 10000 tunnels in a plain build; sanitizer builds (several times
    # slower) take 3000 -- still three SA/SP chunk growths and two SAD
    # rebuilds.  DP_GROW_NT=10000 runs the full size under ASan.
    env: ['DP_GROW_NT=' + (get_option('b_sanitize') == 'none' ? '10000' : '3000')],
    is_parallel: false, timeout: 900)

  # nh_tab: the next-hop table (fwd/dpdk_nh.c): >64 peers, growth from 8
  # to 10000 under concurrent lookups, allocation failure during growth.
  test('nh_tab',
    executable('nh_tab', 'nh_tab.c', '../fwd/dpdk_nh.c',
      include_directories: include_directories('../fwd'),
      dependencies: dpdk,
      c_args: ['-DR2DP_HAVE_DPDK=1']),
    is_parallel: false, timeout: 60)
endif

# ctl_poll: regression for the accept/poll desync in fwd_ctl_run (0bb71e1):
# an idle just-accepted client must never stall the control loop.
test('ctl_poll',
  executable('ctl_poll', 'ctl_poll.c',
    include_directories: include_directories('../include'),
    link_with: libr2dp),
  args: r2dp_fwd.full_path(),
  is_parallel: false, timeout: 60)

# nh_test: egress next-hop table (fwd/dp_nh.c, no DPDK needed).
test('nh_test',
  executable('nh_test', 'nh_test.c', '../fwd/dp_nh.c',
    include_directories: include_directories('../fwd')),
  is_parallel: false)

# ctl_unit: white-box control-server tests (fwd/ctl.c + fake dataplane).
test('ctl_unit',
  executable('ctl_unit', 'ctl_unit.c', '../fwd/dp.c',
    include_directories: [include_directories('../include'),
                          include_directories('../fwd')],
    link_with: libr2dp),
  is_parallel: false)

# xfrm_scrub: kernel backend netlink buffers drop key bytes (KEYS KY1).
test('xfrm_scrub',
  executable('xfrm_scrub', 'xfrm_scrub.c', '../fwd/dp_sel.c',
    include_directories: [include_directories('../include'),
                          include_directories('../fwd')]))

# sel_test: selector matching incl. ports (fwd/dp_sel.c, no DPDK needed).
test('sel_test',
  executable('sel_test', 'sel_test.c', '../fwd/dp_sel.c',
    include_directories: [include_directories('../include'),
                          include_directories('../fwd')]),
  is_parallel: false)

# r2dpctl write commands (sa-add/sa-del/sp-add/sp-del/hello) against the mock.
test('r2dpctl_write',
  find_program('r2dpctl_test.sh'),
  args: [r2dpctl.full_path(), mockfwd_path],
  depends: [r2dpctl, r2dp_mockfwd],
  is_parallel: false)

# Kernel XFRM backend (r2dp-fwd --dp kernel) end to end over the r2dp socket,
# in its own user+net namespace (SKIP where that is unavailable).
test('kfwd_test',
  find_program('kfwd_test.sh'),
  args: [r2dp_fwd.full_path(), r2dpctl.full_path()],
  depends: [r2dp_fwd, r2dpctl],
  is_parallel: false)

# r2dp-fwd start-up exit status: bad -n / socket path / EAL config is fatal.
test('fwd_cli',
  find_program('fwd_cli_test.sh'),
  args: [r2dp_fwd.full_path(), r2dpctl.full_path()],
  depends: [r2dp_fwd, r2dpctl],
  is_parallel: false, timeout: 60)

# p4_smoke: the P4 backend refuses what it cannot enforce (replay window 1,
# a window on a stock extern, port-qualified policies) and keeps a single
# outbound owner slice (COMMITS C6/C7, P4 review P1/P2).
if dpdk.found() and get_option('enable_p4').enabled()
  test('p4_smoke', find_program('p4_smoke.sh'),
    args: [r2dp_fwd.full_path(), r2dpctl.full_path(),
      meson.project_source_root() / 'p4' / 'r2dp.out',
      p4_args.contains('-DR2DP_P4_SWX_REPLAY=1') ? '1' : '0',
      meson.current_build_dir() / 'p4-scratch',
      dpdk.get_variable(pkgconfig: 'prefix') / 'share' / 'dpdk-swx-src'],
    depends: [r2dp_fwd, r2dpctl], is_parallel: false, timeout: 120)
endif
