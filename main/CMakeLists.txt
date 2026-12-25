# Select transport: "wifi" for SoftAP mode, "eth" for W5500 Ethernet (PoE),
#   "lan8720" for internal-EMAC LAN8720 Ethernet (LilyGO T-Internet-COM, classic ESP32),
#   "display" for Guition AXS15231B Display
# Override at build time:  idf.py -D SIP_TRANSPORT=display build
# NOTE: lan8720 requires the classic ESP32 (has the internal EMAC):  idf.py set-target esp32
if(NOT DEFINED SIP_TRANSPORT)
    set(SIP_TRANSPORT "eth")      # default to W5500 Ethernet (LilyGO T-ETH-ELITE pins; see PD_ETH_BOARD)
endif()

set(ADDITIONAL_SRCS "")

# ESP-IDF v6.0 is the supported floor. Fail here, at configure time, rather than
# ~1400 objects into a build with "component esp_driver_ledc could not be found"
# — LEDC (and gpio/spi/i2c) were split out of the monolithic `driver` component
# in v5.3+, main/CMakeLists.txt requires them by their split names, and two
# managed components in idf_component.yml carry `idf_version >= 6.0.0` rules.
# That missing-component error is exactly what silently broke the
# v1.3.0-pre-alpha release run, which was still pinned to v5.2.1.
if(IDF_VERSION_MAJOR LESS 6)
    message(FATAL_ERROR
        "pocket-dial requires ESP-IDF v6.0 or later; this is v${IDF_VERSION_MAJOR}.${IDF_VERSION_MINOR}. "
        "Both .github/workflows/ci.yml and release.yml build on v6.0.1. "
        "Install a v6.x toolchain (see docs/FLASHING.md) and re-run idf.py.")
endif()

# The v6 split-driver components. Kept as one variable because four transport
# branches below need the same set.
set(IDF_V6_DRIVERS esp_driver_gpio esp_driver_spi esp_driver_i2c)

if(SIP_TRANSPORT STREQUAL "eth")
    set(MAIN_SRC "esp_main_eth.cpp")
    # Issue #1145: the count-only esp_eth input hook (both Ethernet transports).
    list(APPEND ADDITIONAL_SRCS "pd_eth_ingress.c")
    set(EXTRA_REQUIRES esp_eth espressif__w5500 ${IDF_V6_DRIVERS})
    # W5500 boards differ only in their SPI pin map. Select with -D PD_ETH_BOARD=<board>:
    #   elite     → LilyGO T-ETH-ELITE S3 (default; the board on the bench)
    #   waveshare → Waveshare ESP32-S3-ETH (PoE)
    # esp_main_eth.cpp picks the pins from the PD_ETH_BOARD_* define emitted below.
    if(NOT DEFINED PD_ETH_BOARD)
        set(PD_ETH_BOARD "elite")
    endif()
    # microSD is board-specific and deliberately NOT a generic "eth" feature.
    # The Elite carries its slot on a second SPI bus (SPI3; the W5500 owns SPI2)
    # at GPIO 9/11/10/12. On the Waveshare those exact GPIOs are the W5500's own
    # SCLK/MISO/MOSI/CS/INT/RST (9-14), so driving a card there would fight the
    # Ethernet controller -- and per this file's own note, a wrong SPI pin on a
    # W5500 board is not a soft failure: esp_eth_driver_install() times out and
    # the ESP_ERROR_CHECK aborts the boot into a reset loop with no network to
    # diagnose it over. So the SD stack is linked for the Elite alone.
    set(ETH_SD_DEF "")
    if(PD_ETH_BOARD STREQUAL "elite")
        set(ETH_BOARD_DEF "PD_ETH_BOARD_ELITE")
        list(APPEND EXTRA_REQUIRES sdmmc fatfs esp_driver_sdspi)
        set(ETH_SD_DEF "PD_ETH_HAS_SD")
    elseif(PD_ETH_BOARD STREQUAL "waveshare")
        set(ETH_BOARD_DEF "PD_ETH_BOARD_WAVESHARE")
    else()
        message(FATAL_ERROR "Unknown PD_ETH_BOARD='${PD_ETH_BOARD}' — use 'elite' or 'waveshare'")
    endif()
    message(STATUS "SipServer transport: W5500 Ethernet — board: ${PD_ETH_BOARD}")
elseif(SIP_TRANSPORT STREQUAL "lan8720")
    # LilyGO T-Internet-COM: classic ESP32 internal EMAC + external LAN8720 PHY (RMII).
    # Internal EMAC is built into esp_eth; the PHY power pin needs gpio. IDF v6.0 moved
    # the chip-specific PHY drivers out of esp_eth, so the LAN87xx driver now comes from
    # the espressif/lan87xx managed component (see idf_component.yml). On v5.x esp_eth
    # still ships esp_eth_phy_new_lan87xx, so the extra REQUIRES is only needed on v6+.
    #
    # Issue #111: LAN8720 drives the classic ESP32's INTERNAL EMAC — it cannot work on
    # any other target (S2/S3/C-series have no internal EMAC), so this has to fail here,
    # at configure time, rather than ~1400 objects into the build. Left unguarded, the
    # component manager quietly declines to fetch espressif/lan87xx on a non-esp32 target
    # (its own idf_component.yml rules: target == esp32), so the missing-header error
    # that eventually surfaces reads like an ESP-IDF version mismatch, not an
    # unsupported target/transport pairing. Use SIP_TRANSPORT=eth (W5500) elsewhere.
    if(NOT IDF_TARGET STREQUAL "esp32")
        message(FATAL_ERROR
            "SIP_TRANSPORT=lan8720 requires the classic ESP32's internal EMAC; "
            "IDF_TARGET is '${IDF_TARGET}'. Use SIP_TRANSPORT=eth (W5500) on ${IDF_TARGET}, "
            "or set-target esp32 for the internal-EMAC LAN8720 board.")
    endif()
    set(MAIN_SRC "esp_main_eth_lan8720.cpp")
    list(APPEND ADDITIONAL_SRCS "pd_eth_ingress.c")   # Issue #1145, see the eth branch
    set(EXTRA_REQUIRES esp_eth espressif__lan87xx ${IDF_V6_DRIVERS})
    message(STATUS "SipServer transport: LAN8720 Ethernet (internal EMAC / RMII, classic ESP32)")
elseif(SIP_TRANSPORT STREQUAL "display")
    set(MAIN_SRC "esp_main_display.cpp")
    set(EXTRA_REQUIRES esp_lcd espressif__esp_lcd_touch lvgl__lvgl esp_driver_ledc
        ${IDF_V6_DRIVERS})
    set(ADDITIONAL_SRCS "drivers/esp_lcd_axs15231b.c" "ui/ui.cpp" "ui/qrcode.c" "wifi/DnsServer.cpp")
    message(STATUS "SipServer transport: Guition AXS15231B Touch Display (LVGL)")
else()
    set(MAIN_SRC "esp_main.cpp")
    list(APPEND ADDITIONAL_SRCS "wifi/DnsServer.cpp")   # only until setup is done: opens the setup page
    set(EXTRA_REQUIRES ${IDF_V6_DRIVERS})
    message(STATUS "SipServer transport: WiFi SoftAP")
endif()

idf_component_register(SRCS ${MAIN_SRC}
                            ${ADDITIONAL_SRCS}
                            # Issue #273 leak probe. The file compiles to NOTHING unless
                            # CONFIG_HEAP_TRACING is set, which only
                            # sdkconfig.defaults.heap_trace does -- so this costs the
                            # shipping build a preprocessor pass and no bytes.
                            # Issue #496 / #509 review: the LWIP_HOOK_IP4_INPUT body (see the
                            # top-level CMakeLists.txt for how lwIP is pointed at it).
                            "pd_lwip_hooks.c"
                            "HeapLeakProbe.cpp"
                            "../src/Helpers/UdpServer.cpp"
                            "../src/Helpers/HttpServer.cpp"
                            "../src/Helpers/FirmwareInfo.cpp"
                            "../src/Helpers/AdminAuth.cpp"
                            # Issue #382: read-back of the panic handler's flash coredump.
                            "../src/Helpers/CoreDumpStore.cpp"
                            # Issue #363: the secrets a factory reset must erase.
                            "../src/Helpers/FactoryReset.cpp"
                            "../src/Helpers/PhoneBook.cpp"
                            "../src/Helpers/SetupLink.cpp"
                            "../src/Helpers/DeviceConfig.cpp"
                            # Issue #473: "factory reset incomplete" journal (prompts' last sector).
                            "../src/Helpers/ResetJournal.cpp"
                            # Issue #986 slice 2: NVS writer queues for the device table and the forwards.
                            "../src/Helpers/NvsWriter.cpp"
                            # Issue #991: the one NVS-writing task (CDR ring + the NVS writer's keys).
                            "../src/Helpers/FlashWriter.cpp"
                            "../src/Helpers/SipDigest.cpp"
                            "../src/Helpers/SipSecretStore.cpp"
                            "../src/Helpers/ArpLookup.cpp"
                            # Issue #282 phase 2: raw esp_eth_transmit()/local IP-MAC
                            # access for HoldMusic's L2 RTP TX bypass. Was missing from
                            # this list entirely (PR #324) -- silently uncompiled until
                            # HoldMusic.cpp's runLoop() became the first real caller and
                            # the eth-transport builds link-failed on the missing symbols.
                            "../src/Helpers/EthAccess.cpp"
                            # L2 TX frame-template primitive (#282 phase 1, PR #297).
                            # Same gap as EthAccess.cpp above: host-tested only when
                            # merged, so nothing caught it missing from this list until
                            # HoldMusic.cpp (phase 2) became the first real caller.
                            "../src/Helpers/L2RtpFrame.cpp"
                            # Shared L2 DMA frame pool (#282, #329).
                            "../src/Helpers/DmaFramePool.cpp"
                            "../src/Helpers/OtaUpdater.cpp"
                            # SNTP wall clock. Additive to steady_clock, never a
                            # replacement: steady_clock stays the clock for every
                            # duration and timer precisely because it cannot step.
                            "../src/Helpers/TimeSync.cpp"
                            # RFC 5424 syslog frame builder + UDP emitter. Present
                            # but not yet hooked into LogQueue: the drain task runs
                            # on a 2048-byte stack and send()'s frame buffer would
                            # not fit, so wiring it needs a stack bump first.
                            "../src/Helpers/Syslog.cpp"
                            # Issue #159: SMTP client. SmtpDialogue is the pure protocol
                            # engine; SmtpClient is the real transport (esp_tls) + bounded
                            # single-worker send queue; EmailConfigStore persists the
                            # "pbxcfg" config; GoogleServiceAuth signs the RS256 JWT and
                            # fetches the XOAUTH2 token for the Workspace service-account
                            # (domain-wide delegation) path.
                            "../src/Helpers/SmtpDialogue.cpp"
                            "../src/Helpers/SmtpClient.cpp"
                            "../src/Helpers/EmailConfigStore.cpp"
                            "../src/Helpers/TrunkConfigStore.cpp"
                            "../src/Helpers/GoogleServiceAuth.cpp"
                            "../src/SIP/SipMessagePool.cpp"
                            "../src/SIP/PbxFeatureConfig.cpp"
                            "../src/SIP/CdrRing.cpp"
                            # SD-card CDR archive (issue #194 Stage 1). Compiles to a
                            # permanent no-op on every SIP_TRANSPORT/board that doesn't
                            # define PD_ETH_HAS_SD above -- see CdrArchive.hpp/.cpp.
                            "../src/SIP/CdrArchive.cpp"
                            "../src/SIP/DtmfFeatureCodes.cpp"
                            # Issue #986 slice 3: the DTMF admin PIN check's worker task.
                            "../src/SIP/AdminPinVerify.cpp"
                            "../src/SIP/CallForker.cpp"
                            "../src/SIP/CallPickup.cpp"
                            "../src/SIP/RequestsHandler.cpp"
                            "../src/SIP/TransactionLayer.cpp"
                            "../src/SIP/Registrar.cpp"
                            "../src/SIP/PnpProfile.cpp"
                            "../src/SIP/PnpResponder.cpp"
                            # The other direction: the board as a REGISTER client
                            # (issue #164 groundwork). Not wired into any call
                            # path yet -- the generic SIP trunk that will drive it
                            # needs carrier credentials. Built here so the
                            # firmware and the host suite compile the same code.
                            "../src/SIP/SipRegistrationClient.cpp"
                            "../src/SIP/SipMessageBuilder.cpp"
                            "../src/SIP/RegisterBeeper.cpp"
                            "../src/SIP/SipTrunk.cpp"
                            "../src/SIP/TrunkResolver.cpp"
                            "../src/SIP/EmergencyNotifier.cpp"
                            "../src/SIP/ParkOrbit.cpp"
                            # Music on hold for parked callers (#162): one global clip cursor, fanned
                            # to every parked leg. Clip lives in PSRAM so the SD card stays out of the
                            # 20 ms media path entirely.
                            "../src/SIP/HoldMusic.cpp"
                            "../src/SIP/BlfSubscriptions.cpp"
                            "../src/SIP/Session.cpp"
                            "../src/SIP/SipClient.cpp"
                            "../src/SIP/SipMessage.cpp"
                            "../src/SIP/SipMessageFactory.cpp"
                            "../src/SIP/SipSdpMessage.cpp"
                            "../src/SIP/Sdp.cpp"
                            "../src/SIP/SdpModel.cpp"
                            "../src/SIP/SipServer.cpp"
                            "../src/SIP/SipStatus.cpp"
                            "../src/SIP/RtpSender.cpp"
                            "../src/SIP/RtpReceiver.cpp"
                            "../src/SIP/PlayoutBuffer.cpp"
                            "../src/SIP/LoopbackAnchorClient.cpp"
                            "../src/SIP/TelephonyAnchorClient.cpp"
                            # Issue #384 (H1): the bench probe's glue. Compiles to NOTHING
                            # unless the bench probe option below is on.
                            "../src/SIP/BenchProbe.cpp"
                            "../src/SIP/MediaBridge.cpp"
                            # Issue #246 (voicemail, Stage 3 of #194): the 1:1 record/playback leg.
                            "../src/SIP/VoicemailLeg.cpp"
                            # Issue #246: the SD-flush queue/writer-task pipeline.
                            "../src/SIP/VoicemailArchive.cpp"
                            # Issue #246, retrieval slice 2/3: the pure DTMF retrieval-menu.
                            "../src/SIP/VoicemailMenu.cpp"
                            "../src/SIP/TelephonyProvider.cpp"
                            "../src/SIP/TelephonyApiConfig.cpp"
                            "../src/SIP/DidMapping.cpp"
                            "../src/SIP/E164.cpp"
                            "../src/SIP/MixBus.cpp"
                            "../src/SIP/mix_kernels_scalar.cpp"
                            "../src/SIP/ConferenceRoom.cpp"
                            # Issue #800: multicast paging (997). Compiles to nothing when
                            # POCKETDIAL_MULTICAST_PAGING=0 (SIP_CONSTRAINED).
                            "../src/SIP/MulticastPager.cpp"
                    INCLUDE_DIRS "../src/Helpers" "../src/SIP" "drivers" "ui" "wifi"
                    REQUIRES nvs_flash lwip esp_netif esp_event freertos mdns app_update esp_app_format esp_driver_ledc console esp_timer esp_websocket_client esp_http_client cjson mbedtls esp-tls ${EXTRA_REQUIRES}
                    # Issue #366: HttpServer.cpp calls esp_pthread_set_cfg() to size the
                    # per-connection thread stack. PRIV_ because it is an implementation
                    # detail of one .cpp, not part of anything main exposes -- but it does
                    # have to be declared, or esp_pthread.h is simply not on the include
                    # path and the ESP build fails where the host build cannot.
                    # Issue #382: CoreDumpStore.cpp reads the coredump partition
                    # (esp_core_dump.h, esp_flash.h). Same reasoning as pthread above.
                    # Issue #420: bootloader_support for bootloader_random.h (the eth
                    # app_mains leave the SAR ADC entropy source on).
                    PRIV_REQUIRES esp_wifi pthread espcoredump spi_flash bootloader_support)

# Issue #49: the display transport reserves Core 1 for the LVGL graphics task and
# runs the SIP engine on Core 0, so the UDP receiver (which carries SIP signaling)
# must stay on Core 0. The SoftAP/Ethernet transports run SIP on Core 1 and use the
# UdpServer default (Core 1).
# Pure-Ethernet transports (W5500 "eth" and LAN8720 "lan8720") have no WiFi at all,
# so they must NOT define POCKETDIAL_HAS_WIFI.
if(NOT SIP_TRANSPORT STREQUAL "eth" AND NOT SIP_TRANSPORT STREQUAL "lan8720")
    target_compile_definitions(${COMPONENT_LIB} PRIVATE POCKETDIAL_HAS_WIFI)
endif()

# W5500 board pin-map selector (see the eth branch above). Drives the #if in
# esp_main_eth.cpp; absent the define, that file falls back to the Elite pins.
if(SIP_TRANSPORT STREQUAL "eth")
    target_compile_definitions(${COMPONENT_LIB} PRIVATE ${ETH_BOARD_DEF})
    # Elite only — see the pin-collision note in the eth branch above.
    if(ETH_SD_DEF)
        target_compile_definitions(${COMPONENT_LIB} PRIVATE ${ETH_SD_DEF})
        message(STATUS "SipServer: microSD enabled (SPI3, GPIO 9/11/10/12)")
    endif()
endif()

if(SIP_TRANSPORT STREQUAL "display")
    target_compile_definitions(${COMPONENT_LIB} PRIVATE POCKETDIAL_UDP_RX_CORE=0)
    # qrcode.c (ricmoo QRCode, vendored): uses #pragma mark (an Xcode-ism) GCC flags as an
    # unknown pragma, plus an `x < 0` guard on an unsigned arg that -Wtype-limits reports
    # as always-false. Both are harmless in this third-party file; demote to warnings.
    set_source_files_properties("ui/qrcode.c" PROPERTIES COMPILE_FLAGS "-Wno-error=unknown-pragmas -Wno-error=type-limits")
    # esp_main_display.cpp builds the AXS15231B panel-IO configs through the driver's
    # partial designated-initializer macros (the IDF convention); under C++ -Wextra the
    # unset trailing flag fields trip -Werror=missing-field-initializers. Demote it.
    set_source_files_properties("esp_main_display.cpp" PROPERTIES COMPILE_FLAGS "-Wno-error=missing-field-initializers")
endif()

# Resource-constrained profile: shrink the pre-allocated SIP object pools to fit a
# low-RAM classic ESP32 (ESP32-WROOM, 520KB SRAM, no PSRAM). The message pool is the
# heaviest consumer (one std::string buffer per slot), so it gets cut the most.
# These override the #ifndef defaults in src/SIP/PoolConfig.hpp (32/8/32).
# Pair with sdkconfig.defaults.esp32_constrained + partitions_4mb.csv:
#   idf.py -D SIP_TRANSPORT=lan8720 -D SIP_CONSTRAINED=1 -D SIP_OUTSIDE_LINE=anchor \
#          -DSDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.esp32_constrained" \
#          set-target esp32 build
if(SIP_CONSTRAINED)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE
        POCKETDIAL_MAX_CLIENTS=8
        POCKETDIAL_MAX_SESSIONS=4
        POCKETDIAL_MSG_POOL=8
        # #1151: BLF subscriptions must not exceed the message pool (PoolConfig.hpp
        # static_asserts it; the default is 16). A ninth SUBSCRIBE is answered 503.
        POCKETDIAL_MAX_SUBSCRIPTIONS=8
        # #838: 4 KB of header-line buffer per pooled message (PoolConfig.hpp).
        POCKETDIAL_KEPT_LINE_BYTES=4096
        # Issue #466: no PSRAM on this profile, so a MoH clip or voicemail
        # greeting can only live in internal DRAM -- capped at 16 KB (2 s of
        # 8 kHz mu-law), loaded at boot/admin upload only, refused and counted
        # above it.
        POCKETDIAL_CLIP_INTERNAL_MAX_BYTES=16384
        # Issue #479: every RTP media slot's 6 KB task stack is allocated at
        # boot, and with no PSRAM the rx stacks are internal too. No conference
        # room here (888 answers 403 "conference disabled on this build"), and
        # these caps give 3 tx x 3 KB (shared pool) + 4 rx x 6 KB + 1 anchor
        # tel_media_rx x 6 KB = 39 KB internal fixed at boot (RtpTaskSlots.hpp
        # static_asserts <= 72 KB, no room).
        POCKETDIAL_MAX_ANCHOR_CALLS=1
        POCKETDIAL_MAX_VOICEMAIL_LEGS=1
        POCKETDIAL_MAX_TRUNK_CALLS=1
        POCKETDIAL_RTP_TX_POOL=3
        POCKETDIAL_CONFERENCE=0
        # Issue #800: no multicast paging (no rx slot, no re-sender, no route);
        # 997 answers 403 here.
        POCKETDIAL_MULTICAST_PAGING=0
        # #689: the 4 MB app slot is full at -Og, so the #618 trunk wire dump
        # (full INVITE + REGISTER response) is compiled out here.
        POCKETDIAL_TRUNK_WIRE_LOG=0
        # #483/#689: the 4 MB app slot is full at -Og, so the config backup's
        # trunk/SMTP/E911/admin_ext section, and the MAC bindings in its
        # secretsEnc block, are compiled out here; an import that carries
        # them says so under "skipped".
        POCKETDIAL_BACKUP_SECTION_C=0
        # #398: no inbound carrier calls here; the slot is full. An INVITE from
        # the SBC is refused 403 as before.
        POCKETDIAL_TRUNK_INBOUND=0
        # MWI (RFC 3842) compiled out: the slot is tight; message-summary 489s.
        POCKETDIAL_MWI=0
        # The dashboard's hold music page: nothing to upload to without a card slot.
        POCKETDIAL_NO_SOUND_PAGE=1)
    # #416: the pcap ring is fixed storage (ring x ~2.1 KB), and a constrained build
    # has no PSRAM (sdkconfig.defaults.esp32_constrained: CONFIG_SPIRAM=n), so all of
    # it is internal DRAM. 4 slots ~= 8.4 KB instead of 16 ~= 33.7 KB. Set as a CMake
    # variable, not a define, so an explicit -D POCKETDIAL_PCAP_RING_SIZE still wins
    # and the plumbing below prints what took effect.
    if(NOT DEFINED POCKETDIAL_PCAP_RING_SIZE)
        set(POCKETDIAL_PCAP_RING_SIZE 4)
    endif()
    message(STATUS "SipServer profile: RESOURCE-CONSTRAINED (clients=8 sessions=4 msgpool=8 subs=8 clipcap=16384 conference=off mcastpage=off mwi=off rtpslots=3x3KBtx+4x6KBrx+1x6KBanchor=39KB-internal pcap=${POCKETDIAL_PCAP_RING_SIZE})")
endif()

# Issue #731: the constrained build carries exactly ONE outside-line path, and that is
# the 3CX telephony anchor (ADR-002). The SIP trunk is shelved, and no 911 or 933 may
# go over it, so a trunk-only constrained build could not meet Rule 5: it is refused.
#   -D SIP_CONSTRAINED=1 -D SIP_OUTSIDE_LINE=anchor
# It is required with SIP_CONSTRAINED and refused without it, so the knob can never
# silently do nothing (the failure the pcap plumbing below was written to avoid).
# Every other build keeps both paths. The result reaches the source as two 0/1
# defines read with #if (SIP_CONSTRAINED is a CMake variable only, so an #if on it
# guards nothing); PoolConfig.hpp gives host builds the both-on default.
set(_pd_has_anchor 1)
set(_pd_has_trunk 1)
if(SIP_CONSTRAINED)
    if(NOT SIP_OUTSIDE_LINE)
        message(FATAL_ERROR "SIP_CONSTRAINED=1 needs -D SIP_OUTSIDE_LINE=anchor: "
                            "the constrained build carries exactly one outside-line path, the anchor (#731)")
    elseif(SIP_OUTSIDE_LINE STREQUAL "anchor")
        set(_pd_has_trunk 0)
    else()
        message(FATAL_ERROR "SIP_OUTSIDE_LINE must be 'anchor' on a constrained build, got "
                            "'${SIP_OUTSIDE_LINE}': the SIP trunk is shelved and cannot carry 911 or 933 (#731)")
    endif()
elseif(SIP_OUTSIDE_LINE)
    message(FATAL_ERROR "SIP_OUTSIDE_LINE=${SIP_OUTSIDE_LINE} only applies with SIP_CONSTRAINED=1; "
                        "other builds keep both outside-line paths (#731)")
endif()
target_compile_definitions(${COMPONENT_LIB} PRIVATE
    POCKETDIAL_HAS_ANCHOR=${_pd_has_anchor}
    POCKETDIAL_HAS_TRUNK=${_pd_has_trunk})
message(STATUS "SipServer outside line: anchor=${_pd_has_anchor} trunk=${_pd_has_trunk}")

# SBC profile (web UI build brief, section 9): a build profile, not a fork. The 3CX
# anchor owns routing, call handling, audio and DID mapping, so the dashboard pages
# for them are compiled out of the embedded page (web/manifest.txt marks them
# `@unless POCKETDIAL_PROFILE_SBC`) and the SBC copy (web/app/05-sbc.js) is compiled
# in. UI only in this pass: the backend is untouched. Flag macro, read with defined().
#   idf.py -D POCKETDIAL_PROFILE_SBC=ON build
option(POCKETDIAL_PROFILE_SBC "SBC profile: dashboard without routing, call handling, audio and DID mapping" OFF)
if(POCKETDIAL_PROFILE_SBC)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE POCKETDIAL_PROFILE_SBC)
    message(STATUS "SipServer profile: SBC (dashboard without routing, call handling, audio and DID mapping)")
endif()

# PcapCapture.hpp has always advertised itself as "compile-time tunable
# (-DPOCKETDIAL_PCAP_RING_SIZE=N)", but nothing translated that CMake variable
# into a compiler define, so `idf.py -D POCKETDIAL_PCAP_RING_SIZE=8` silently
# built the default 64. A silent no-op is the worst possible behaviour for a
# knob used in a control/treatment experiment: the treatment build is identical
# to the control, onset does not move, and the honest-looking conclusion is
# "the ring is not the cause." Plumbed here so the claim in the header is true.
#
# #416: the ring is now fixed storage, POCKETDIAL_PCAP_RING_SIZE x ~2.1 KB,
# allocated with RequestsHandler (PSRAM on S3 builds, internal DRAM without
# PSRAM). Before #416 it grew lazily in internal DRAM; measured on .244 at 64
# slots: ~52 KB held at steady state (#278).
# Issue #395: BENCH-ONLY rollback probe image for tools/ota/remote_ota.sh stage 4
# (never marks itself valid; restarts itself while pending). Never ship it.
if(POCKETDIAL_OTA_ROLLBACK_PROBE)
    # The probe lives only in esp_main_eth.cpp's health gate. On any other transport the
    # define would be silently ignored, the image would mark itself valid, and stage 4
    # would end in "needs recovery" (Globox, #491 review) -- so refuse the build.
    if(NOT SIP_TRANSPORT STREQUAL "eth")
        message(FATAL_ERROR "POCKETDIAL_OTA_ROLLBACK_PROBE is only implemented for SIP_TRANSPORT=eth "
                            "(esp_main_eth.cpp); got '${SIP_TRANSPORT}'")
    endif()
    target_compile_definitions(${COMPONENT_LIB} PRIVATE POCKETDIAL_OTA_ROLLBACK_PROBE=1)
    message(WARNING "SipServer: OTA ROLLBACK PROBE image -- bench only, it never marks itself valid (#395)")
endif()

# Issue #473 / #451 P4: BENCH-ONLY reset-interruption probe. POST /api/factory-reset
# opens the reset journal and restarts before erasing anything, standing in for a
# power cut nobody can pull on a remote bench. Never ship it.
if(POCKETDIAL_RESET_INTERRUPT_PROBE)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE POCKETDIAL_RESET_INTERRUPT_PROBE=1)
    message(WARNING "SipServer: RESET INTERRUPT PROBE image -- bench only, a factory reset restarts before erasing (#473)")
endif()

# Issue #384 (H1): BENCH-ONLY anchor probe image (docs/BENCH_PROBE.md): one-shot anchor
# faults, DRAM ballast and fired counters on an owner-gated /api/bench/fault. Its stamp
# ends in -probe (top-level CMakeLists.txt). Never ship it, never leave it on a rig.
# Refused off eth and on SIP_CONSTRAINED: no rig runs those, and the 4 MB slot has no room.
if(POCKETDIAL_ANCHOR_BENCH_PROBE)
    if(NOT SIP_TRANSPORT STREQUAL "eth" OR SIP_CONSTRAINED)
        message(FATAL_ERROR "POCKETDIAL_ANCHOR_BENCH_PROBE needs SIP_TRANSPORT=eth without SIP_CONSTRAINED; "
                            "got SIP_TRANSPORT='${SIP_TRANSPORT}' SIP_CONSTRAINED='${SIP_CONSTRAINED}' (#384)")
    endif()
    target_compile_definitions(${COMPONENT_LIB} PRIVATE POCKETDIAL_ANCHOR_BENCH_PROBE=1)
    message(WARNING "SipServer: ANCHOR BENCH PROBE image -- bench only, faults and DRAM ballast on /api/bench/fault (#384)")
endif()

# Issues #410 / #328: BENCH-ONLY accounting of the internal DRAM the HTTP path holds
# (docs/BENCH_PROBE.md): "httpDramAccount" on /api/status. Any transport. Never ship it;
# a release image has no such field. Without this plumbing `idf.py -D` would only set a
# cache variable and the build would silently carry the default 0.
if(POCKETDIAL_HTTP_DRAM_ACCOUNT)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE POCKETDIAL_HTTP_DRAM_ACCOUNT=1)
    # lwIP's pool counters (httpDramAccount.memp): HttpServer.cpp must see the same
    # MEMP_STATS as lwIP itself, which the top-level CMakeLists.txt sets under the same
    # conditions -- only with CONFIG_LWIP_STATS (sdkconfig.defaults.accounting).
    if(CONFIG_LWIP_STATS)
        target_compile_definitions(${COMPONENT_LIB} PRIVATE MEMP_STATS=1)
    endif()
    message(WARNING "SipServer: HTTP DRAM ACCOUNTING image -- bench only, httpDramAccount on /api/status (#410, #328)")
endif()

if(DEFINED POCKETDIAL_PCAP_RING_SIZE)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE
        POCKETDIAL_PCAP_RING_SIZE=${POCKETDIAL_PCAP_RING_SIZE})
    # Printed so the build log PROVES the override took. Do not remove: without
    # it, the only way to tell a real result from a failed override is to go
    # reading compile_commands.json after the fact.
    message(STATUS "SipServer: pcap ring size OVERRIDDEN to ${POCKETDIAL_PCAP_RING_SIZE} (default 16)")
endif()
# Same plumbing for the per-slot byte budget (#416). Must stay >= UdpServer::
# BUFFER_SIZE (2048): SipServer.cpp static_asserts it, so a smaller value fails
# the build instead of silently truncating inbound messages.
if(DEFINED POCKETDIAL_PCAP_SLOT_BYTES)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE
        POCKETDIAL_PCAP_SLOT_BYTES=${POCKETDIAL_PCAP_SLOT_BYTES})
    message(STATUS "SipServer: pcap slot size OVERRIDDEN to ${POCKETDIAL_PCAP_SLOT_BYTES} bytes (default 2048)")
endif()

# Issue #496 / #509 review: lwIP (linked after main) references
# pd_ip4_input_hook; force it in so link order can never drop it.
target_link_libraries(${COMPONENT_LIB} INTERFACE "-u pd_ip4_input_hook")
