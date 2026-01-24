project('dpdk-forwarder', 'c',
    version: '1.0.0',
    license: 'BSD-3-Clause',
    default_options: [
        'c_std=gnu11',
        'warning_level=2',
        'buildtype=release',
        'b_lto=true',
        'b_ndebug=true',
    ],
)

cc = meson.get_compiler('c')

extra_args = [
    '-march=native',
    '-mtune=native',
]

add_project_arguments(extra_args, language: 'c')

dpdk_dep = dependency('libdpdk', required: true)

executable('dpdk-forwarder',
    sources: [
        'src/forwarder.c',
        'src/worker.c',
        'src/scribe.c',
        'src/init.c',
    ],
    dependencies: [dpdk_dep],
    include_directories: include_directories('include'),
        install: true,
    )

    scapy3 = find_program('scapy3', required: false)
    if not scapy3.found()
        warning('scapy3 not found. Some tests may not run properly.')
    endif

    pytest3 = find_program('pytest-3', required: false)
    if not pytest3.found()
        warning('pytest-3 not found. Some tests may not run properly.')
    endif

    python3 = find_program('python3', required: false)
    if python3.found()
        test('mac_swap_test', python3,
            args: ['-m', 'pytest', meson.current_source_dir() / 'test/test_forwarder.py', '-v', '-k', 'test_mac_swap and not ipv6'],
            timeout: 60,
            is_parallel: false
        )
        test('tcp_statistics_test', python3,
            args: ['-m', 'pytest', meson.current_source_dir() / 'test/test_forwarder.py', '-v', '-k', 'test_tcp_statistics and not ipv6'],
            timeout: 60,
            is_parallel: false
        )
        test('bidirectional_flow_test', python3,
            args: ['-m', 'pytest', meson.current_source_dir() / 'test/test_forwarder.py', '-v', '-k', 'test_bidirectional_flow and not ipv6'],
            timeout: 60,
            is_parallel: false
        )
        test('ipv6_mac_swap_test', python3,
            args: ['-m', 'pytest', meson.current_source_dir() / 'test/test_forwarder.py', '-v', '-k', 'test_mac_swap and ipv6'],
            timeout: 60,
            is_parallel: false
        )
        test('ipv6_tcp_statistics_test', python3,
            args: ['-m', 'pytest', meson.current_source_dir() / 'test/test_forwarder.py', '-v', '-k', 'test_tcp_statistics and ipv6'],
            timeout: 60,
            is_parallel: false
        )
        test('ipv6_bidirectional_flow_test', python3,
            args: ['-m', 'pytest', meson.current_source_dir() / 'test/test_forwarder.py', '-v', '-k', 'test_bidirectional_flow and ipv6'],
            timeout: 60,
            is_parallel: false
        )
        test('age_out_test', python3,
            args: ['-m', 'pytest', meson.current_source_dir() / 'test/test_forwarder.py', '-v', '-k', 'test_age_out and not ipv6'],
            timeout: 60,
            is_parallel: false
        )
        test('ipv6_age_out_test', python3,
            args: ['-m', 'pytest', meson.current_source_dir() / 'test/test_forwarder.py', '-v', '-k', 'test_age_out and ipv6'],
            timeout: 60,
            is_parallel: false
        )
        test('eviction_test', python3,
            args: ['-m', 'pytest', meson.current_source_dir() / 'test/test_forwarder.py', '-v', '-k', 'test_eviction and not ipv6'],
            timeout: 60,
            is_parallel: false
        )
        test('ipv6_eviction_test', python3,
            args: ['-m', 'pytest', meson.current_source_dir() / 'test/test_forwarder.py', '-v', '-k', 'test_eviction and ipv6'],
            timeout: 60,
            is_parallel: false
        )
        test('sanity_checks_test', python3,
            args: ['-m', 'pytest', meson.current_source_dir() / 'test/test_forwarder.py', '-v', '-k', 'test_sanity_checks and not ipv6'],
            timeout: 60,
            is_parallel: false
        )
        test('ipv6_sanity_checks_test', python3,
            args: ['-m', 'pytest', meson.current_source_dir() / 'test/test_forwarder.py', '-v', '-k', 'test_sanity_checks and ipv6'],
            timeout: 60,
            is_parallel: false
        )
    else
        warning('python3 not found. Tests require python3 with pytest module installed.')
    endif