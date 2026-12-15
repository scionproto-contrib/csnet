# Copyright 2026 ETH Zurich
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# scion_quic (lib/quic) for ESP-IDF: ngtcp2 and picotls compiled from their sources, cryptography from ESP-IDF's
# mbedTLS (hardware accelerated). Same sources and shims as the Linux build with -DSCION_QUIC_TLS=picotls.
set(CSNET_DIR ${CMAKE_CURRENT_LIST_DIR}/../../..)
get_filename_component(CSNET_DIR ${CSNET_DIR} ABSOLUTE)

# The early expansion of ESP-IDF only collects the requirements, fetching happens in the real configuration.
if (CMAKE_BUILD_EARLY_EXPANSION OR NOT CONFIG_CSNET_QUIC)
    idf_component_register(REQUIRES scion mbedtls lwip)
    return()
endif ()

include(FetchContent)
FetchContent_Declare(ngtcp2_src
        GIT_REPOSITORY https://github.com/ngtcp2/ngtcp2.git
        GIT_TAG v1.12.0
        GIT_SHALLOW TRUE
        SOURCE_SUBDIR no-cmake)
FetchContent_Declare(picotls_src
        GIT_REPOSITORY https://github.com/h2o/picotls.git
        GIT_TAG f8fc50f5fa92104ce2fef9ceafd9f07717d99f62
        GIT_SUBMODULES "" # mlkem-native, not used
        # Hash snapshots by cloning, until h2o/picotls#723 is merged (see the patch): with ESP-IDF's hardware SHA the
        # TLS handshake aborts without it. The reset keeps it repeatable when the patch step runs again.
        PATCH_COMMAND git reset -q --hard
        COMMAND git apply ${CSNET_DIR}/cmake/patches/picotls-hash-snapshot-clone.patch
        SOURCE_SUBDIR no-cmake)
FetchContent_MakeAvailable(ngtcp2_src picotls_src)

include(${CSNET_DIR}/cmake/Ngtcp2Sources.cmake)
scion_ngtcp2_sources(${ngtcp2_src_SOURCE_DIR} picotls ${CMAKE_CURRENT_BINARY_DIR}/ngtcp2_gen)
set(PICOTLS_SOURCES ${picotls_src_SOURCE_DIR}/lib/picotls.c ${picotls_src_SOURCE_DIR}/lib/hpke.c
        ${picotls_src_SOURCE_DIR}/lib/mbedtls.c)

idf_component_register(
        SRCS ${CSNET_DIR}/lib/quic/quic.c ${CSNET_DIR}/lib/quic/tls_picotls.c ${NGTCP2_SOURCES} ${PICOTLS_SOURCES}
        PRIV_INCLUDE_DIRS ${NGTCP2_INCLUDE_DIRS} ${picotls_src_SOURCE_DIR}/include
        REQUIRES scion mbedtls lwip)

target_compile_definitions(${COMPONENT_LIB} PRIVATE ${NGTCP2_DEFINITIONS})
# Shims searched first (see lib/quic/CMakeLists.txt); compat/mbedtls4 only for mbedTLS >= 4 (ESP-IDF >= 6)
set(COMPAT ${CSNET_DIR}/lib/quic/compat)
if (IDF_VERSION_MAJOR GREATER_EQUAL 6)
    list(APPEND COMPAT ${CSNET_DIR}/lib/quic/compat/mbedtls4)
    set_source_files_properties(${picotls_src_SOURCE_DIR}/lib/mbedtls.c PROPERTIES
            COMPILE_DEFINITIONS MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS)
endif ()
target_include_directories(${COMPONENT_LIB} BEFORE PRIVATE ${COMPAT})
set_source_files_properties(${NGTCP2_SOURCES} ${PICOTLS_SOURCES} PROPERTIES COMPILE_OPTIONS -w)

