cmake_minimum_required(VERSION 3.16)
project(quic_host_backend_configure_test C)

if(NOT EXT_QUIC_SOURCE_DIR)
    message(FATAL_ERROR "EXT_QUIC_SOURCE_DIR is required")
endif()

set(BUILD_TESTING OFF)
set(CNO_QUIC_BUILD_TESTS OFF)
set(CNO_QUIC_USE_SUBMODULE ON)
set(CIRCU_SRC_DIR "${CMAKE_CURRENT_BINARY_DIR}/circu-src")

set(_host_quicly_include "${CMAKE_CURRENT_BINARY_DIR}/host-quicly/include")
set(_host_picotls_include "${CMAKE_CURRENT_BINARY_DIR}/host-picotls/include")
file(MAKE_DIRECTORY "${_host_quicly_include}" "${_host_picotls_include}" "${CIRCU_SRC_DIR}")

add_library(OpenSSL::SSL INTERFACE IMPORTED GLOBAL)
add_library(OpenSSL::Crypto INTERFACE IMPORTED GLOBAL)
add_library(qjs INTERFACE IMPORTED GLOBAL)
set_target_properties(qjs PROPERTIES
    INTERFACE_INCLUDE_DIRECTORIES "${CMAKE_CURRENT_BINARY_DIR}/quickjs/include")
add_library(uv_a INTERFACE IMPORTED GLOBAL)
set_target_properties(uv_a PROPERTIES
    INTERFACE_INCLUDE_DIRECTORIES "${CMAKE_CURRENT_BINARY_DIR}/libuv/include")
add_library(cno_quic_transport INTERFACE IMPORTED GLOBAL)
set_target_properties(cno_quic_transport PROPERTIES
    INTERFACE_INCLUDE_DIRECTORIES "${_host_quicly_include};${_host_picotls_include}")

add_subdirectory("${EXT_QUIC_SOURCE_DIR}" ext-quic)

get_target_property(_quic_includes CNO_QUIC INTERFACE_INCLUDE_DIRECTORIES)
foreach(_local_include IN ITEMS
        "${EXT_QUIC_SOURCE_DIR}/deps/quicly/include"
        "${EXT_QUIC_SOURCE_DIR}/deps/quicly/deps/picotls/include")
    if(_local_include IN_LIST _quic_includes)
        message(FATAL_ERROR "CNO_QUIC leaked local backend include: ${_local_include}")
    endif()
endforeach()

get_target_property(_quic_links CNO_QUIC INTERFACE_LINK_LIBRARIES)
if(NOT "cno_quic_transport" IN_LIST _quic_links)
    message(FATAL_ERROR "CNO_QUIC does not inherit cno_quic_transport")
endif()

get_target_property(_host_includes cno_quic_transport INTERFACE_INCLUDE_DIRECTORIES)
if(NOT "${_host_quicly_include}" IN_LIST _host_includes OR
   NOT "${_host_picotls_include}" IN_LIST _host_includes)
    message(FATAL_ERROR "Host backend include requirements were not configured")
endif()
