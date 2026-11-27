cmake_minimum_required(VERSION 3.16)
project(cno_quicly C)
include(CTest)

# ─── Options ────────────────────────────────────────────────────────────────
option(CNO_QUIC_SHARED "Build as shared library" OFF)
option(CNO_QUIC_BUILD_TESTS "Build QUIC native runtime tests" OFF)
set(CNO_QUIC_TEST_RUNTIME_LIBRARIES "" CACHE STRING
    "circu.js runtime and dependency libraries, used when no libcjs target exists")

# ─── Dependency strategy ────────────────────────────────────────────────────
# We support two layouts:
#   1. Submodule mode: build the pinned quicly and picotls OpenSSL backend.
#   2. System mode (Linux/macOS dev convenience): pkg-config finds quicly +
#      picotls installed by the user. Used as fallback only.
#
# Existing host targets are reused when this project is added as a subdirectory.

set(_QUICLY_SRC "${CMAKE_CURRENT_SOURCE_DIR}/deps/quicly")
set(_PICOTLS_SRC "${_QUICLY_SRC}/deps/picotls")

set(_QUIC_SUBMODULE_DEFAULT OFF)
if(EXISTS "${_QUICLY_SRC}/lib/quicly.c")
    set(_QUIC_SUBMODULE_DEFAULT ON)
endif()
option(CNO_QUIC_USE_SUBMODULE "Use the pinned quicly backend" ${_QUIC_SUBMODULE_DEFAULT})

# ─── OpenSSL ────────────────────────────────────────────────────────────────
# find_package handles vcpkg + system installs uniformly.
if(NOT TARGET OpenSSL::SSL)
    find_package(OpenSSL REQUIRED)
endif()

# ─── libuv ──────────────────────────────────────────────────────────────────
# Prefer circu.js's bundled libuv when available (top-level build).
if(TARGET uv_a)
    set(_UV_TARGET uv_a)
elseif(TARGET uv)
    set(_UV_TARGET uv)
else()
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(LIBUV REQUIRED IMPORTED_TARGET libuv)
    set(_UV_TARGET PkgConfig::LIBUV)
endif()

# ─── quicly + picotls ───────────────────────────────────────────────────────
if(TARGET cno_quic_transport)
    set(_QUICLY_TARGETS cno_quic_transport)
elseif(CNO_QUIC_USE_SUBMODULE)
    if(NOT UNIX)
        message(FATAL_ERROR "ext-quic: the pinned quicly backend requires POSIX")
    endif()
    if(NOT EXISTS "${_QUICLY_SRC}/lib/quicly.c" OR
       NOT EXISTS "${_PICOTLS_SRC}/lib/picotls.c" OR
       NOT EXISTS "${_QUICLY_SRC}/deps/klib/khash.h")
        message(FATAL_ERROR
            "ext-quic: initialize deps/quicly recursively or use -DCNO_QUIC_USE_SUBMODULE=OFF")
    endif()
    find_package(Threads REQUIRED)
    add_library(cno_quic_backend STATIC
        "${_QUICLY_SRC}/lib/cc-cubic.c"
        "${_QUICLY_SRC}/lib/cc-pico.c"
        "${_QUICLY_SRC}/lib/cc-reno.c"
        "${_QUICLY_SRC}/lib/defaults.c"
        "${_QUICLY_SRC}/lib/frame.c"
        "${_QUICLY_SRC}/lib/local_cid.c"
        "${_QUICLY_SRC}/lib/loss.c"
        "${_QUICLY_SRC}/lib/quicly.c"
        "${_QUICLY_SRC}/lib/ranges.c"
        "${_QUICLY_SRC}/lib/rate.c"
        "${_QUICLY_SRC}/lib/recvstate.c"
        "${_QUICLY_SRC}/lib/remote_cid.c"
        "${_QUICLY_SRC}/lib/sendstate.c"
        "${_QUICLY_SRC}/lib/sentmap.c"
        "${_QUICLY_SRC}/lib/streambuf.c"
        "${_PICOTLS_SRC}/lib/hpke.c"
        "${_PICOTLS_SRC}/lib/openssl.c"
        "${_PICOTLS_SRC}/lib/pembase64.c"
        "${_PICOTLS_SRC}/lib/picotls.c")
    target_include_directories(cno_quic_backend PUBLIC
        "${_QUICLY_SRC}/include" "${_PICOTLS_SRC}/include")
    target_include_directories(cno_quic_backend PRIVATE "${_QUICLY_SRC}/deps/klib")
    target_compile_definitions(cno_quic_backend PRIVATE $<$<PLATFORM_ID:Linux>:_GNU_SOURCE>)
    target_link_libraries(cno_quic_backend PUBLIC
        OpenSSL::Crypto Threads::Threads m ${CMAKE_DL_LIBS})
    set_target_properties(cno_quic_backend PROPERTIES
        C_STANDARD 11 C_STANDARD_REQUIRED ON POSITION_INDEPENDENT_CODE ON)
    set(_QUICLY_TARGETS cno_quic_backend)
    set(_QUICLY_INCLUDES
        "${_QUICLY_SRC}/include"
        "${_PICOTLS_SRC}/include")
else()
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(QUICLY REQUIRED IMPORTED_TARGET libquicly)
    pkg_check_modules(PICOTLS REQUIRED IMPORTED_TARGET libpicotls-core libpicotls-openssl)
    set(_QUICLY_TARGETS PkgConfig::QUICLY PkgConfig::PICOTLS)
endif()

# ─── QuickJS ────────────────────────────────────────────────────────────────
if(TARGET qjs)
    set(QUICKJS_LIB qjs)
    get_target_property(QUICKJS_INCLUDE_DIR qjs INTERFACE_INCLUDE_DIRECTORIES)
elseif(NOT DEFINED QUICKJS_INCLUDE_DIR)
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(QUICKJS IMPORTED_TARGET quickjs)
    if(QUICKJS_FOUND)
        set(QUICKJS_INCLUDE_DIR ${QUICKJS_INCLUDE_DIRS})
        set(QUICKJS_LIB PkgConfig::QUICKJS)
    else()
        message(FATAL_ERROR "QuickJS not found. Pass -DQUICKJS_INCLUDE_DIR=... -DQUICKJS_LIB=...")
    endif()
endif()

# ─── circu.js src for tjs.h ─────────────────────────────────────────────────
if(NOT DEFINED CIRCU_SRC_DIR)
    get_filename_component(_guess "${CMAKE_CURRENT_SOURCE_DIR}/../circu.js/src" ABSOLUTE)
    if(EXISTS "${_guess}/tjs.h")
        set(CIRCU_SRC_DIR "${_guess}")
    else()
        message(WARNING "CIRCU_SRC_DIR not set and tjs.h not found at ${_guess}. "
                        "Pass -DCIRCU_SRC_DIR=<circu.js/src path> to fix.")
    endif()
endif()

# ─── Target ─────────────────────────────────────────────────────────────────
if(CNO_QUIC_SHARED)
    add_library(CNO_QUIC SHARED native.c)
    if(APPLE)
        target_link_options(CNO_QUIC PRIVATE "LINKER:-undefined,dynamic_lookup")
    endif()
else()
    add_library(CNO_QUIC STATIC native.c)
    target_compile_definitions(CNO_QUIC PRIVATE CJS_STATIC_LINK)
endif()
set_target_properties(CNO_QUIC PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON)

target_include_directories(CNO_QUIC
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
        ${QUICKJS_INCLUDE_DIR}
        ${_QUICLY_INCLUDES}
    PRIVATE
        ${CIRCU_SRC_DIR}
        $<TARGET_PROPERTY:${_UV_TARGET},INTERFACE_INCLUDE_DIRECTORIES>
)

target_link_libraries(CNO_QUIC PUBLIC
    ${_QUICLY_TARGETS}
    OpenSSL::SSL
    OpenSSL::Crypto
)
# Engine and event-loop APIs must resolve to the host's own copies.
target_link_libraries(CNO_QUIC INTERFACE ${QUICKJS_LIB} ${_UV_TARGET})

target_compile_options(CNO_QUIC PRIVATE
    $<$<NOT:$<C_COMPILER_ID:MSVC>>:-Wall -Wextra -Wno-unused-parameter>
    $<$<CONFIG:MinSizeRel>:$<IF:$<C_COMPILER_ID:MSVC>,/Os,-Os>>
)

if(BUILD_TESTING)
    add_test(NAME quic_host_backend_include_closure
        COMMAND ${CMAKE_COMMAND}
            -S "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/host-backend"
            -B "${CMAKE_CURRENT_BINARY_DIR}/tests/host-backend-configure"
            "-DEXT_QUIC_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}")
endif()

if(BUILD_TESTING AND CNO_QUIC_BUILD_TESTS)
    if(TARGET libcjs)
        set(_QUIC_TEST_RUNTIME libcjs)
    elseif(CNO_QUIC_TEST_RUNTIME_LIBRARIES)
        set(_QUIC_TEST_RUNTIME ${CNO_QUIC_TEST_RUNTIME_LIBRARIES})
    else()
        message(FATAL_ERROR
            "QUIC native tests require a libcjs target or "
            "-DCNO_QUIC_TEST_RUNTIME_LIBRARIES=<circu.js runtime and dependencies>")
    endif()
    add_executable(quic_runtime_classes_test tests/runtime-classes.c)
    target_include_directories(quic_runtime_classes_test PRIVATE ${CIRCU_SRC_DIR})
    target_link_libraries(quic_runtime_classes_test PRIVATE CNO_QUIC ${_QUIC_TEST_RUNTIME})
    set_target_properties(quic_runtime_classes_test PROPERTIES
        C_STANDARD 11 C_STANDARD_REQUIRED ON ENABLE_EXPORTS ON)
    add_test(NAME quic_runtime_classes_test COMMAND quic_runtime_classes_test)
    set_tests_properties(quic_runtime_classes_test PROPERTIES TIMEOUT 30)
endif()

include(GNUInstallDirs)
install(TARGETS CNO_QUIC
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)
install(FILES native.h        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/circu)
install(FILES native.d.ts     DESTINATION ${CMAKE_INSTALL_DATADIR}/circu)
