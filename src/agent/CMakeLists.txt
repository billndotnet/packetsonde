cmake_minimum_required(VERSION 3.20)
# Version inherited from the root project (PS_VERSION_STR). Building the agent
# subdir standalone falls back to 0.1.0; the top-level build is authoritative.
if(NOT DEFINED PS_VERSION_STR)
    set(PS_VERSION_STR "0.1.0")
endif()
project(packetsonde-agent VERSION ${PS_VERSION_STR} LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Optional: libpcap
find_library(PCAP_LIBRARY pcap)
find_path(PCAP_INCLUDE_DIR pcap.h)
if(PCAP_LIBRARY AND PCAP_INCLUDE_DIR)
    set(HAVE_PCAP TRUE)
    message(STATUS "Found libpcap: ${PCAP_LIBRARY}")
else()
    set(HAVE_PCAP FALSE)
    message(STATUS "libpcap not found — passive capture modules disabled")
endif()

# Optional: hiredis for Redis bridge
find_library(HIREDIS_LIBRARY hiredis)
find_path(HIREDIS_INCLUDE_DIR hiredis/hiredis.h)
if(HIREDIS_LIBRARY AND HIREDIS_INCLUDE_DIR)
    set(HAVE_HIREDIS TRUE)
    message(STATUS "Found hiredis: ${HIREDIS_LIBRARY}")
else()
    set(HAVE_HIREDIS FALSE)
    message(STATUS "hiredis not found — Redis bridge disabled")
endif()

# Optional: OpenSSL (for TLS probe module)
find_package(OpenSSL)
if(OPENSSL_FOUND)
    message(STATUS "Found OpenSSL: ${OPENSSL_VERSION}")
else()
    message(STATUS "OpenSSL not found — TLS probe module disabled")
endif()

configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/src/build_config.h.in"
    "${CMAKE_CURRENT_BINARY_DIR}/build_config.h"
)

if(NOT DEFINED SYSCONFDIR)
    set(SYSCONFDIR "/etc" CACHE PATH "System configuration directory")
endif()

option(WITH_REDIS "Enable Redis bridge" ON)
option(WITH_PCAP "Enable libpcap" ON)
option(WITH_SSL "Enable OpenSSL/TLS" ON)
option(BUILD_STATIC "Build statically linked binaries" OFF)

if(NOT WITH_REDIS)
    set(HAVE_HIREDIS FALSE)
endif()
if(NOT WITH_PCAP)
    set(HAVE_PCAP FALSE)
endif()
if(NOT WITH_SSL)
    set(OPENSSL_FOUND FALSE)
endif()
if(BUILD_STATIC)
    set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -static")
endif()

# The detect track now lives entirely in kernelsonded (src/kernel).
# packetsonded / packetsonde-priv no longer compile or link any of it
# (KERNEL_DETECT_SOURCES is gone). The detect unit tests further down still
# compile the kernel sources directly, so they keep this include path.
set(KERNEL_DETECT_INCLUDE
    ${CMAKE_SOURCE_DIR}/src/kernel/src
    ${CMAKE_SOURCE_DIR}/src/kernel/src/modules)

set(AGENT_CORE_SOURCES
    src/host_table.c
    src/flow_tracker.c
    src/netflow_export.c
    src/redis_bridge.c
    src/iface_enum.c
    src/iface_snapshot.c
    src/rdns.c
    src/trace_engine.c
    src/reply_meta.c
    src/mpls_infer.c
    src/trace_analysis.c
    src/modules/icmp_traceroute.c
    src/modules/tcp_traceroute.c
    src/modules/udp_traceroute.c
    src/modules/dublin_traceroute.c
    src/modules/tcp_probe.c
    src/modules/udp_probe.c
    src/modules/tls_probe.c
    src/modules/flow_tracker_mod.c
    src/modules/neighbor_listener.c
    src/modules/dhcp_listener.c
    src/modules/stp_listener.c
    src/modules/mld_listener.c
    src/modules/dns_listener.c
    src/modules/lldp_listener.c
    src/modules/cdp_listener.c
    src/modules/ssdp_listener.c
    src/modules/netbios_listener.c
    src/modules/ospf_listener.c
    src/modules/vrrp_listener.c
    src/modules/broadcast_listener.c
    src/modules/iface_monitor.c
    src/modules/honeypot_listener.c
    src/modules/discovery_listener.c
    src/modules/network_listener.c
    src/capture/capture_handle.c
    src/capture/protocol_demux.c
)

# Runtime shared by both daemons (packetsonded + kernelsonded). Pure-logic
# primitives stay in packetsonde_lib; this lib is the daemon plumbing.
add_library(packetsonde_daemon STATIC
    src/config.c
    src/config_to_env.c
    src/central_checkin.c
    src/ipc_server.c
    src/module.c
    src/obs_queue.c
    src/obs_dedupe.c
    src/obs_ship.c
    src/priv_client.c
    src/iso8601.c
    src/platform/unix.c
)
target_include_directories(packetsonde_daemon PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_BINARY_DIR})
target_link_libraries(packetsonde_daemon PUBLIC packetsonde_lib pthread m)
set_target_properties(packetsonde_daemon PROPERTIES POSITION_INDEPENDENT_CODE ON)

# Agent binary
add_executable(packetsonde-agent src/main.c ${AGENT_CORE_SOURCES})
# Brand name on disk is `packetsonded` (matches the README, systemd
# unit, launchd plist, and rc.d script). The CMake target stays
# `packetsonde-agent` for readability in build output.
set_target_properties(packetsonde-agent PROPERTIES OUTPUT_NAME packetsonded)
target_include_directories(packetsonde-agent PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/src/compat
    ${CMAKE_CURRENT_BINARY_DIR}
)
target_link_libraries(packetsonde-agent PRIVATE packetsonde_daemon packetsonde_lib pthread)
if(HAVE_PCAP)
    target_compile_definitions(packetsonde-agent PRIVATE HAVE_PCAP=1)
    target_include_directories(packetsonde-agent PRIVATE ${PCAP_INCLUDE_DIR})
    target_link_libraries(packetsonde-agent PRIVATE ${PCAP_LIBRARY})
endif()
if(OPENSSL_FOUND)
    target_link_libraries(packetsonde-agent PRIVATE OpenSSL::SSL OpenSSL::Crypto)
    target_compile_definitions(packetsonde-agent PRIVATE HAVE_OPENSSL=1)
endif()
if(HAVE_HIREDIS)
    target_include_directories(packetsonde-agent PRIVATE ${HIREDIS_INCLUDE_DIR})
    target_link_libraries(packetsonde-agent PRIVATE ${HIREDIS_LIBRARY})
    target_compile_definitions(packetsonde-agent PRIVATE HAVE_HIREDIS=1)
endif()

# (Install rules consolidated at the bottom of this file; the priv
# worker target is declared just below so we install it there.)

# Priv worker binary. Handles only the pcap/raw-socket opcodes (0x01–0x05);
# the fanotify/detect path moved to kernelsonde-priv.
add_executable(packetsonde-priv
    src/priv_worker.c
    src/priv_frame_io.c
)
target_include_directories(packetsonde-priv PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_BINARY_DIR}
)
target_link_libraries(packetsonde-priv PRIVATE packetsonde_daemon packetsonde_lib pthread)
if(HAVE_PCAP)
    target_compile_definitions(packetsonde-priv PRIVATE HAVE_PCAP=1)
    target_include_directories(packetsonde-priv PRIVATE ${PCAP_INCLUDE_DIR})
    target_link_libraries(packetsonde-priv PRIVATE ${PCAP_LIBRARY})
endif()

# Tests (will be added in later tasks)
enable_testing()

# Test: priv protocol
add_executable(test_priv_protocol tests/test_priv_protocol.c)
target_include_directories(test_priv_protocol PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_BINARY_DIR}
)
add_test(NAME test_priv_protocol COMMAND test_priv_protocol)

# Test: priv worker -> brain stream keeps frame alignment under backpressure
add_executable(test_priv_stream_integrity tests/test_priv_stream_integrity.c
    src/priv_frame_io.c src/priv_client.c)
target_include_directories(test_priv_stream_integrity PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_BINARY_DIR}
)
target_link_libraries(test_priv_stream_integrity PRIVATE packetsonde_lib pthread)
add_test(NAME test_priv_stream_integrity COMMAND test_priv_stream_integrity)

# Dublin traceroute state machine (review H7/H11/H12)
add_executable(test_dublin_traceroute tests/test_dublin_traceroute.c src/platform/unix.c src/rdns.c src/trace_engine.c src/reply_meta.c)
target_include_directories(test_dublin_traceroute PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(test_dublin_traceroute PRIVATE packetsonde_lib pthread)
target_compile_definitions(test_dublin_traceroute PRIVATE PS_DUBLIN_TRACEROUTE_TESTING=1)
add_test(NAME test_dublin_traceroute COMMAND test_dublin_traceroute)

# Non-blocking reverse DNS cache for traceroute hops (review H4)
add_executable(test_rdns tests/test_rdns.c src/rdns.c)
target_include_directories(test_rdns PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(test_rdns PRIVATE pthread)
add_test(NAME test_rdns COMMAND test_rdns)

# Test: config parser
add_executable(test_config tests/test_config.c src/config.c)
target_include_directories(test_config PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_BINARY_DIR}
)
add_test(NAME test_config COMMAND test_config)

# Test: config -> env translation
add_executable(test_config_to_env tests/test_config_to_env.c src/config.c src/config_to_env.c)
target_include_directories(test_config_to_env PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_BINARY_DIR}
)
add_test(NAME test_config_to_env COMMAND test_config_to_env)

# Test: in-process IPC clients (socket pair handed to a subprocess)
add_executable(test_ipc_adopt tests/test_ipc_adopt.c src/ipc_server.c)
target_include_directories(test_ipc_adopt PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_BINARY_DIR})
target_link_libraries(test_ipc_adopt PRIVATE packetsonde_lib pthread)
add_test(NAME test_ipc_adopt COMMAND test_ipc_adopt)

# Test: IPC framing
add_executable(test_ipc_framing tests/test_ipc_framing.c src/ipc_server.c)
target_include_directories(test_ipc_framing PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_BINARY_DIR}
)
target_link_libraries(test_ipc_framing PRIVATE packetsonde_lib)
add_test(NAME test_ipc_framing COMMAND test_ipc_framing)

add_executable(test_module_registry tests/test_module_registry.c src/module.c)
target_include_directories(test_module_registry PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_BINARY_DIR}
)
target_link_libraries(test_module_registry PRIVATE packetsonde_lib)
add_test(NAME test_module_registry COMMAND test_module_registry)

# Test: flow tracker module status payload stays bounded
add_executable(test_flow_tracker_status tests/test_flow_tracker_status.c src/flow_tracker.c src/netflow_export.c src/platform/unix.c)
target_include_directories(test_flow_tracker_status PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/src/compat ${CMAKE_CURRENT_BINARY_DIR})
target_link_libraries(test_flow_tracker_status PRIVATE packetsonde_lib)
add_test(NAME test_flow_tracker_status COMMAND test_flow_tracker_status)

# Test: shared traceroute reply parser (pure; no root or network needed)
add_executable(test_reply_meta tests/test_reply_meta.c src/reply_meta.c)
target_include_directories(test_reply_meta PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_BINARY_DIR})
target_link_libraries(test_reply_meta PRIVATE packetsonde_lib)
target_compile_definitions(test_reply_meta PRIVATE PS_TESTING=1)
add_test(NAME test_reply_meta COMMAND test_reply_meta)

# Test: traceroute.analysis payload and hop ping packets
add_executable(test_trace_analysis tests/test_trace_analysis.c src/trace_analysis.c src/mpls_infer.c
    src/trace_engine.c src/reply_meta.c src/platform/unix.c)
target_include_directories(test_trace_analysis PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_BINARY_DIR})
target_link_libraries(test_trace_analysis PRIVATE packetsonde_lib)
target_compile_definitions(test_trace_analysis PRIVATE PS_TESTING=1)
add_test(NAME test_trace_analysis COMMAND test_trace_analysis)

# Test: MPLS tunnel inference (pure)
add_executable(test_mpls_infer tests/test_mpls_infer.c src/mpls_infer.c)
target_include_directories(test_mpls_infer PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_BINARY_DIR})
target_link_libraries(test_mpls_infer PRIVATE packetsonde_lib)
add_test(NAME test_mpls_infer COMMAND test_mpls_infer)

# Test: trace engine hop pings and analysis timing (fake ops, synthetic clock)
add_executable(test_trace_engine_ping tests/test_trace_engine_ping.c src/trace_engine.c src/reply_meta.c src/platform/unix.c)
target_include_directories(test_trace_engine_ping PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_BINARY_DIR})
target_link_libraries(test_trace_engine_ping PRIVATE packetsonde_lib)
target_compile_definitions(test_trace_engine_ping PRIVATE PS_TESTING=1)
add_test(NAME test_trace_engine_ping COMMAND test_trace_engine_ping)

# Test: ICMP traceroute module (includes .c directly — no root or network needed)
add_executable(test_icmp_traceroute tests/test_icmp_traceroute.c src/platform/unix.c src/rdns.c src/trace_engine.c src/reply_meta.c src/trace_analysis.c src/mpls_infer.c)
target_include_directories(test_icmp_traceroute PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_BINARY_DIR}
)
target_link_libraries(test_icmp_traceroute PRIVATE packetsonde_lib)
target_compile_definitions(test_icmp_traceroute PRIVATE PS_TESTING=1)
add_test(NAME test_icmp_traceroute COMMAND test_icmp_traceroute)

# Test: TCP traceroute module (includes .c directly — no root or network needed)
add_executable(test_tcp_traceroute tests/test_tcp_traceroute.c src/platform/unix.c src/rdns.c src/trace_engine.c src/reply_meta.c src/trace_analysis.c src/mpls_infer.c)
target_include_directories(test_tcp_traceroute PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_BINARY_DIR})
target_link_libraries(test_tcp_traceroute PRIVATE packetsonde_lib)
target_compile_definitions(test_tcp_traceroute PRIVATE PS_TESTING=1)
add_test(NAME test_tcp_traceroute COMMAND test_tcp_traceroute)

# Test: UDP traceroute module (includes .c directly — no root or network needed)
add_executable(test_udp_traceroute tests/test_udp_traceroute.c src/platform/unix.c src/rdns.c src/trace_engine.c src/reply_meta.c src/trace_analysis.c src/mpls_infer.c)
target_include_directories(test_udp_traceroute PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_BINARY_DIR})
target_link_libraries(test_udp_traceroute PRIVATE packetsonde_lib)
target_compile_definitions(test_udp_traceroute PRIVATE PS_TESTING=1)
add_test(NAME test_udp_traceroute COMMAND test_udp_traceroute)

# Test: TCP probe module (includes .c directly — no root or network needed)
add_executable(test_tcp_probe tests/test_tcp_probe.c src/platform/unix.c)
target_include_directories(test_tcp_probe PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_BINARY_DIR})
target_link_libraries(test_tcp_probe PRIVATE packetsonde_lib)
target_compile_definitions(test_tcp_probe PRIVATE PS_TCP_PROBE_TESTING=1)
add_test(NAME test_tcp_probe COMMAND test_tcp_probe)

# Test: UDP probe module (includes .c directly — no network needed)
add_executable(test_udp_probe tests/test_udp_probe.c src/platform/unix.c)
target_include_directories(test_udp_probe PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_BINARY_DIR})
target_link_libraries(test_udp_probe PRIVATE packetsonde_lib)
target_compile_definitions(test_udp_probe PRIVATE PS_UDP_PROBE_TESTING=1)
add_test(NAME test_udp_probe COMMAND test_udp_probe)

# Test: discovery_listener -- end-to-end including signed reply on lo.
add_executable(test_discovery_listener tests/test_discovery_listener.c)
target_include_directories(test_discovery_listener PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_BINARY_DIR})
target_link_libraries(test_discovery_listener PRIVATE packetsonde_lib)
add_test(NAME test_discovery_listener COMMAND test_discovery_listener)

# Test: NetFlow / IPFIX exporter wire format
add_executable(test_netflow_export
    tests/test_netflow_export.c
    src/netflow_export.c
)
target_include_directories(test_netflow_export PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_BINARY_DIR})
target_link_libraries(test_netflow_export PRIVATE packetsonde_lib)
add_test(NAME test_netflow_export COMMAND test_netflow_export)

# Standalone driver for the e2e --via test (no add_test; the bash test
# invokes it as a subprocess).
add_executable(test_network_listener_driver tests/test_network_listener_driver.c)
target_include_directories(test_network_listener_driver PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_BINARY_DIR})
target_link_libraries(test_network_listener_driver PRIVATE packetsonde_lib pthread)

# Test: relay forwarder body builder + handle_ingest against a loopback central
add_executable(test_relay_forward tests/test_relay_forward.c)
target_include_directories(test_relay_forward PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_BINARY_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/../cli)
target_link_libraries(test_relay_forward PRIVATE packetsonde_lib pthread)
add_test(NAME test_relay_forward COMMAND test_relay_forward)

# Test: flow tracker (synthetic packets — no pcap or network needed)
add_executable(test_flow_tracker tests/test_flow_tracker.c src/flow_tracker.c src/netflow_export.c src/platform/unix.c)
target_include_directories(test_flow_tracker PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/src/compat ${CMAKE_CURRENT_BINARY_DIR})
target_link_libraries(test_flow_tracker PRIVATE packetsonde_lib)
add_test(NAME test_flow_tracker COMMAND test_flow_tracker)

add_executable(test_flow_tracker_mod tests/test_flow_tracker_mod.c src/flow_tracker.c src/netflow_export.c src/platform/unix.c)
target_include_directories(test_flow_tracker_mod PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_SOURCE_DIR}/src/compat ${CMAKE_CURRENT_BINARY_DIR})
target_link_libraries(test_flow_tracker_mod PRIVATE packetsonde_lib)
add_test(NAME test_flow_tracker_mod COMMAND test_flow_tracker_mod)

# Test: neighbor listener (synthetic Ethernet frames — no pcap or network needed)
add_executable(test_neighbor_listener tests/test_neighbor_listener.c src/platform/unix.c)
target_include_directories(test_neighbor_listener PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_BINARY_DIR})
target_link_libraries(test_neighbor_listener PRIVATE packetsonde_lib)
target_compile_definitions(test_neighbor_listener PRIVATE PS_NEIGHBOR_LISTENER_TESTING=1)
add_test(NAME test_neighbor_listener COMMAND test_neighbor_listener)

# Test: DNS listener (synthetic Ethernet+IP+UDP+DNS frames — no pcap or network needed)
add_executable(test_dns_listener tests/test_dns_listener.c src/platform/unix.c)
target_include_directories(test_dns_listener PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_BINARY_DIR})
target_link_libraries(test_dns_listener PRIVATE packetsonde_lib)
target_compile_definitions(test_dns_listener PRIVATE PS_DNS_LISTENER_TESTING=1)
add_test(NAME test_dns_listener COMMAND test_dns_listener)

foreach(mod dhcp stp mld)
    add_executable(test_${mod}_listener tests/test_${mod}_listener.c src/platform/unix.c)
    target_include_directories(test_${mod}_listener PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_BINARY_DIR})
    target_link_libraries(test_${mod}_listener PRIVATE packetsonde_lib)
    add_test(NAME test_${mod}_listener COMMAND test_${mod}_listener)
endforeach()

# Test: honeypot listener (config parser + socket lifecycle + JSON events — no pcap or Redis needed)
add_executable(test_honeypot_listener tests/test_honeypot_listener.c src/platform/unix.c)
target_include_directories(test_honeypot_listener PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_BINARY_DIR})
target_link_libraries(test_honeypot_listener PRIVATE packetsonde_lib)
target_compile_definitions(test_honeypot_listener PRIVATE PS_HONEYPOT_LISTENER_TESTING=1)
add_test(NAME test_honeypot_listener COMMAND test_honeypot_listener)

# Test: interface enumeration (getifaddrs + prefix-exclude logic — no pcap or network needed)
add_executable(test_iface_enum tests/test_iface_enum.c src/iface_enum.c)
target_include_directories(test_iface_enum PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_BINARY_DIR})
add_test(NAME test_iface_enum COMMAND test_iface_enum)

# Test: interface snapshot + pure diff (synthetic snapshots — no pcap or network needed)
add_executable(test_iface_snapshot tests/test_iface_snapshot.c src/iface_snapshot.c)
target_include_directories(test_iface_snapshot PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_BINARY_DIR})
add_test(NAME test_iface_snapshot COMMAND test_iface_snapshot)

# Test: pure UTC ISO-8601 formatter (no library deps)
add_executable(test_iso8601 tests/test_iso8601.c src/iso8601.c)
target_include_directories(test_iso8601 PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_BINARY_DIR})
add_test(NAME test_iso8601 COMMAND test_iso8601)

# Test: capture handle close (single-iface teardown — no pcap or network needed)
add_executable(test_capture_close tests/test_capture_close.c src/capture/capture_handle.c)
target_include_directories(test_capture_close PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_BINARY_DIR})
target_link_libraries(test_capture_close PRIVATE packetsonde_lib)
add_test(NAME test_capture_close COMMAND test_capture_close)

# Test: bounded observation queue + event-JSON wrapper
add_executable(test_obs_queue tests/test_obs_queue.c src/obs_queue.c)
target_include_directories(test_obs_queue PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_BINARY_DIR})
target_link_libraries(test_obs_queue PRIVATE pthread)
add_test(NAME test_obs_queue COMMAND test_obs_queue)

# Test: observation dedupe (key canonicalisation, windows, temporal summary)
add_executable(test_obs_dedupe tests/test_obs_dedupe.c src/obs_dedupe.c src/obs_queue.c
    src/obs_ship.c src/central_checkin.c src/platform/unix.c
    src/iso8601.c src/config.c src/config_to_env.c)
target_include_directories(test_obs_dedupe PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_BINARY_DIR})
target_link_libraries(test_obs_dedupe PRIVATE packetsonde_lib pthread m)
add_test(NAME test_obs_dedupe COMMAND test_obs_dedupe
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/dedupe_vectors.json)
# Same tests with a one-slot staging list (cap edge cases)
add_executable(test_obs_dedupe_stage1 tests/test_obs_dedupe.c src/obs_dedupe.c src/obs_queue.c
    src/obs_ship.c src/central_checkin.c src/platform/unix.c
    src/iso8601.c src/config.c src/config_to_env.c)
target_compile_definitions(test_obs_dedupe_stage1 PRIVATE PS_DEDUPE_STAGE_MAX=1)
target_include_directories(test_obs_dedupe_stage1 PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_BINARY_DIR})
target_link_libraries(test_obs_dedupe_stage1 PRIVATE packetsonde_lib pthread m)
add_test(NAME test_obs_dedupe_stage1 COMMAND test_obs_dedupe_stage1
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/dedupe_vectors.json)

# Dedupe summaries through the real reporter + HTTP against a loopback sink
add_executable(test_obs_ship_central tests/test_obs_ship_central.c src/obs_dedupe.c
    src/obs_queue.c src/obs_ship.c src/central_checkin.c src/platform/unix.c src/iso8601.c)
target_include_directories(test_obs_ship_central PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_BINARY_DIR})
target_link_libraries(test_obs_ship_central PRIVATE packetsonde_lib pthread m)
add_test(NAME test_obs_ship_central COMMAND test_obs_ship_central)

# Test: bounded activity ring
add_executable(test_activity_ring tests/test_activity_ring.c
    ${CMAKE_SOURCE_DIR}/src/kernel/src/activity_ring.c)
target_include_directories(test_activity_ring PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_BINARY_DIR}
    ${KERNEL_DETECT_INCLUDE})
target_link_libraries(test_activity_ring PRIVATE pthread)
add_test(NAME test_activity_ring COMMAND test_activity_ring)

# Test: process enrichment (meta + ancestry walk)
add_executable(test_proc_enrich tests/test_proc_enrich.c
    ${CMAKE_SOURCE_DIR}/src/kernel/src/proc_enrich.c)
target_include_directories(test_proc_enrich PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_BINARY_DIR}
    ${KERNEL_DETECT_INCLUDE})
target_link_libraries(test_proc_enrich PRIVATE packetsonde_lib)
add_test(NAME test_proc_enrich COMMAND test_proc_enrich)

# Test: socket snapshot (/proc/<pid>/fd inode -> /proc/net endpoints)
add_executable(test_sock_snapshot tests/test_sock_snapshot.c
    ${CMAKE_SOURCE_DIR}/src/kernel/src/sock_snapshot.c)
target_include_directories(test_sock_snapshot PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_BINARY_DIR}
    ${KERNEL_DETECT_INCLUDE})
target_link_libraries(test_sock_snapshot PRIVATE packetsonde_lib)
add_test(NAME test_sock_snapshot COMMAND test_sock_snapshot)

# Test: fan_build_record (suppress-gate -> enrich -> snapshot -> json)
add_executable(test_fan_build tests/test_fan_build.c
    ${CMAKE_SOURCE_DIR}/src/kernel/src/fan_monitor.c
    ${CMAKE_SOURCE_DIR}/src/kernel/src/proc_enrich.c
    ${CMAKE_SOURCE_DIR}/src/kernel/src/sock_snapshot.c)
target_include_directories(test_fan_build PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_BINARY_DIR}
    ${KERNEL_DETECT_INCLUDE})
target_link_libraries(test_fan_build PRIVATE packetsonde_lib)
add_test(NAME test_fan_build COMMAND test_fan_build)

# test_fan_event exercises the fanotify FAN_* mask mapping -- Linux only.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
add_executable(test_fan_event tests/test_fan_event.c
    ${CMAKE_SOURCE_DIR}/src/kernel/src/fan_monitor.c
    ${CMAKE_SOURCE_DIR}/src/kernel/src/proc_enrich.c
    ${CMAKE_SOURCE_DIR}/src/kernel/src/sock_snapshot.c)
target_include_directories(test_fan_event PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_BINARY_DIR}
    ${KERNEL_DETECT_INCLUDE})
target_link_libraries(test_fan_event PRIVATE packetsonde_lib)
add_test(NAME test_fan_event COMMAND test_fan_event)
endif()

add_executable(test_overwatch_core tests/test_overwatch_core.c
    ${CMAKE_SOURCE_DIR}/src/kernel/src/modules/policy_overwatch.c
    ${CMAKE_SOURCE_DIR}/src/kernel/src/activity_ring.c)
target_include_directories(test_overwatch_core PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src ${KERNEL_DETECT_INCLUDE})
target_link_libraries(test_overwatch_core PRIVATE packetsonde_lib pthread)
add_test(NAME test_overwatch_core COMMAND test_overwatch_core)

add_executable(test_overwatch_learn tests/test_overwatch_learn.c
    ${CMAKE_SOURCE_DIR}/src/kernel/src/modules/policy_overwatch.c
    ${CMAKE_SOURCE_DIR}/src/kernel/src/activity_ring.c)
target_include_directories(test_overwatch_learn PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src ${KERNEL_DETECT_INCLUDE})
target_link_libraries(test_overwatch_learn PRIVATE packetsonde_lib pthread)
add_test(NAME test_overwatch_learn COMMAND test_overwatch_learn)

add_executable(test_baseline_store tests/test_baseline_store.c
    ${CMAKE_SOURCE_DIR}/src/kernel/src/baseline_store.c)
target_include_directories(test_baseline_store PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src ${KERNEL_DETECT_INCLUDE})
target_link_libraries(test_baseline_store PRIVATE packetsonde_lib)
add_test(NAME test_baseline_store COMMAND test_baseline_store)

add_executable(test_baseline_monitor tests/test_baseline_monitor.c
    ${CMAKE_SOURCE_DIR}/src/kernel/src/modules/baseline_monitor.c
    ${CMAKE_SOURCE_DIR}/src/kernel/src/baseline_store.c
    ${CMAKE_SOURCE_DIR}/src/kernel/src/activity_ring.c)
target_include_directories(test_baseline_monitor PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src ${KERNEL_DETECT_INCLUDE})
target_link_libraries(test_baseline_monitor PRIVATE packetsonde_lib pthread)
add_test(NAME test_baseline_monitor COMMAND test_baseline_monitor)

# Test: capture session sink tee (brain-side state + per-session jsonl)
add_executable(test_capture_session tests/test_capture_session.c
    ${CMAKE_SOURCE_DIR}/src/kernel/src/capture_session.c)
target_include_directories(test_capture_session PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include ${CMAKE_CURRENT_SOURCE_DIR}/src ${CMAKE_CURRENT_BINARY_DIR}
    ${KERNEL_DETECT_INCLUDE})
target_link_libraries(test_capture_session PRIVATE pthread)
add_test(NAME test_capture_session COMMAND test_capture_session)

# When packaging (deb/rpm), the package's maintainer scripts own systemd
# unit placement and the operator next-steps message. Skip the from-source
# versions so they don't conflict (e.g. a unit under /etc/systemd/system
# shadows the packaged /lib/systemd/system one). Default OFF preserves
# `make install` behavior exactly.
option(PS_PACKAGED_BUILD "Skip from-source-only install steps (deb/rpm packaging owns them)" OFF)

include(GNUInstallDirs)

# Per-platform install layout, intended for `sudo make install` from a
# from-source build. Default CMAKE_INSTALL_PREFIX is /usr/local.
#
#   /usr/local/sbin/packetsonded           agent daemon
#   /usr/local/sbin/packetsonde-priv       priv worker (raw sockets / pcap)
#   /usr/local/bin/packetsonde             CLI (installed by src/cli/CMakeLists.txt)
#   /etc/packetsonded/packetsonded.toml    example config (installed if missing)
#   /etc/packetsonded/keys/authorized/     directory only -- operator
#                                          populates with client .pub files
#   /etc/systemd/system/packetsonded.service   Linux only
#   /usr/local/etc/rc.d/packetsonded           FreeBSD only

install(TARGETS packetsonde-agent packetsonde-priv
        RUNTIME DESTINATION ${CMAKE_INSTALL_SBINDIR})

set(PS_CONFIG_DIR "/etc/packetsonded" CACHE PATH
    "Where to install packetsonded's config + keys directory")

# Config: install as <name>.toml.example so an existing config isn't
# clobbered. Operator copies .example -> .toml on first deployment.
install(DIRECTORY DESTINATION ${PS_CONFIG_DIR})
install(DIRECTORY DESTINATION ${PS_CONFIG_DIR}/keys/authorized)
install(FILES ${CMAKE_SOURCE_DIR}/packaging/packetsonded.toml
        DESTINATION ${PS_CONFIG_DIR}
        RENAME packetsonded.toml.example)

# systemd unit (Linux, from-source only). Installs to /etc/systemd/system
# regardless of prefix because that's where systemd reads unconditionally;
# from-source install at /usr/local/lib/systemd/system isn't picked up
# without an operator step. Package builds install the unit via
# dh_installsystemd instead (see debian/rules).
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT PS_PACKAGED_BUILD)
    install(FILES ${CMAKE_SOURCE_DIR}/packaging/packetsonded.service
            DESTINATION /etc/systemd/system)
endif()

# rc.d script (FreeBSD / OPNsense / pfSense).
if(CMAKE_SYSTEM_NAME STREQUAL "FreeBSD")
    install(PROGRAMS ${CMAKE_SOURCE_DIR}/packaging/freebsd/packetsonded.rc
            DESTINATION ${SYSCONFDIR}/rc.d
            RENAME packetsonded)
endif()

# Post-install message: operator next-steps. Printed by CMake at the
# end of `make install` -- helpful for first-deploy walk-through.
if(NOT PS_PACKAGED_BUILD)
install(CODE "
message(STATUS \"\")
message(STATUS \"=== packetsonded install complete ===\")
message(STATUS \"\")
message(STATUS \"Next steps:\")
message(STATUS \"  1. Create the unprivileged service user (Linux):\")
message(STATUS \"       sudo useradd --system --no-create-home --shell /usr/sbin/nologin packetsonded\")
message(STATUS \"  2. Activate the config:\")
message(STATUS \"       sudo cp ${PS_CONFIG_DIR}/packetsonded.toml.example ${PS_CONFIG_DIR}/packetsonded.toml\")
message(STATUS \"  3. Generate the agent identity keypair (writes ${PS_CONFIG_DIR}/keys/agent.{pub,sec}):\")
message(STATUS \"       sudo PS_KEY_DIR=${PS_CONFIG_DIR}/keys packetsonde key generate --name agent\")
message(STATUS \"  4. Authorize a CLI pubkey:\")
message(STATUS \"       sudo cp ~/.config/packetsonde/keys/default.pub ${PS_CONFIG_DIR}/keys/authorized/\")
message(STATUS \"  5. Start the daemon:\")
message(STATUS \"       Linux:   sudo systemctl daemon-reload && sudo systemctl enable --now packetsonded\")
message(STATUS \"       macOS:   sudo launchctl bootstrap system /Library/LaunchDaemons/net.billn.packetsonded.plist\")
message(STATUS \"       FreeBSD: sudo sysrc packetsonded_enable=YES && sudo service packetsonded start\")
message(STATUS \"\")
")
endif()
