set(DEPENDENCY_INSTALL_DIR ${CMAKE_CURRENT_BINARY_DIR}/dependencies)

# Fetch protobuf and protobuf-c, with protoc and protoc-gen-c
include(ProtobufTools)
scion_add_protobuf_tools(INSTALL_DIR ${DEPENDENCY_INSTALL_DIR})

# Fetch nghttp2
ExternalProject_Add(
        nghttp2
        GIT_REPOSITORY https://github.com/nghttp2/nghttp2.git
        GIT_TAG v1.66.0
        GIT_SHALLOW TRUE
        UPDATE_DISCONNECTED TRUE
        CMAKE_ARGS -DCMAKE_INSTALL_PREFIX=${DEPENDENCY_INSTALL_DIR} -DENABLE_LIB_ONLY=ON -DBUILD_STATIC_LIBS=ON ${DEPENDENCY_LAUNCHER_ARGS}
        BUILD_BYPRODUCTS ${DEPENDENCY_INSTALL_DIR}/lib/libnghttp2.a
)

# Fetch zlib
ExternalProject_Add(
        zlib
        GIT_REPOSITORY https://github.com/madler/zlib
        GIT_TAG v1.3.1
        GIT_SHALLOW TRUE
        UPDATE_DISCONNECTED TRUE
        CMAKE_ARGS -DCMAKE_INSTALL_PREFIX=${DEPENDENCY_INSTALL_DIR} -DZLIB_BUILD_EXAMPLES=OFF ${DEPENDENCY_LAUNCHER_ARGS}
        BUILD_BYPRODUCTS ${DEPENDENCY_INSTALL_DIR}/lib/libz.a
)

# Fetch curl
ExternalProject_Add(
        curl
        GIT_REPOSITORY https://github.com/curl/curl.git
        GIT_TAG curl-8_14_1
        GIT_SHALLOW TRUE
        UPDATE_DISCONNECTED TRUE
        CMAKE_ARGS
        -DCMAKE_INSTALL_PREFIX=${DEPENDENCY_INSTALL_DIR} -DHTTP_ONLY=ON -DBUILD_CURL_EXE=OFF -DBUILD_EXAMPLES=OFF
        -DBUILD_LIBCURL_DOCS=OFF -DBUILD_MISC_DOCS=OFF -DBUILD_TESTING=OFF -DBUILD_SHARED_LIBS=OFF
        -DBUILD_STATIC_LIBS=ON -DCURL_ENABLE_SSL=OFF -DUSE_NGHTTP2=OFF -DCURL_DISABLE_COOKIES=ON
        -DCURL_USE_LIBPSL=OFF -DCURL_ZLIB=OFF -DCURL_ZSTD=OFF -DCURL_BROTLI=OFF -DCURL_USE_LIBSSH2=OFF
        -DUSE_LIBIDN2=OFF ${DEPENDENCY_LAUNCHER_ARGS}
        BUILD_BYPRODUCTS ${DEPENDENCY_INSTALL_DIR}/lib/libcurl.a
)

# Fetch mbedTLS 4.1 (the version of ESP-IDF 6.1) for the X.509 certificates and the signatures of the control plane.
# The QUIC library uses the same build. The release archive contains the generated sources, so unlike the git
# repository, it builds without Python. A network is used from several threads, so PSA is built thread-safe, as
# ESP-IDF does by default.
ExternalProject_Add(
        mbedtls
        URL https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-4.1.0/mbedtls-4.1.0.tar.bz2
        URL_HASH SHA256=377a09cf8eb81b5fb2707045e5522d5489d3309fed5006c9874e60558fc81d10
        DOWNLOAD_NO_PROGRESS TRUE
        DOWNLOAD_EXTRACT_TIMESTAMP TRUE
        CMAKE_ARGS -DCMAKE_INSTALL_PREFIX=${DEPENDENCY_INSTALL_DIR} -DCMAKE_BUILD_TYPE=Release -DENABLE_PROGRAMS=OFF
        -DENABLE_TESTING=OFF -DMBEDTLS_FATAL_WARNINGS=OFF -DCMAKE_POSITION_INDEPENDENT_CODE=ON
        "-DCMAKE_C_FLAGS=-DMBEDTLS_THREADING_C -DMBEDTLS_THREADING_PTHREAD"
        ${DEPENDENCY_LAUNCHER_ARGS}
        BUILD_BYPRODUCTS ${DEPENDENCY_INSTALL_DIR}/lib/libmbedtls.a ${DEPENDENCY_INSTALL_DIR}/lib/libmbedx509.a
        ${DEPENDENCY_INSTALL_DIR}/lib/libtfpsacrypto.a
)

# Generate the C code of the .proto files
include(GenerateProto)
scion_generate_proto(scion_proto
        PROTOC ${DEPENDENCY_INSTALL_DIR}/bin/protoc
        PLUGIN ${DEPENDENCY_INSTALL_DIR}/bin/protoc-gen-c
        ROOT ${CMAKE_SOURCE_DIR}/proto
        OUTPUT_DIR ${CMAKE_CURRENT_BINARY_DIR}/generated
        PROTOS
        google/protobuf/timestamp.proto
        proto/crypto/v1/signed.proto
        proto/control_plane/v1/cppki.proto
        proto/control_plane/experimental/v1/seg_detached_extensions.proto
        proto/control_plane/v1/seg_extensions.proto
        proto/control_plane/v1/seg.proto
        proto/endhost/v1/path.proto
        proto/endhost/v1/trust.proto
        proto/endhost/v1/underlay.proto
        DEPENDS protobuf protobuf-c
)

# Declare library
add_library(scion STATIC
        common/as_entry.c
        common/info_field.c
        common/hop_field.c
        common/isd_as.c
        common/path_segment.c
        common/path_collection.c
        control_plane/control_service/bootstrapper.c
        control_plane/control_service/control_service.c
        control_plane/control_service/http2_rpc.c
        control_plane/control_service/topology_file.c
        control_plane/endhost_api/connectrpc.c
        control_plane/endhost_api/endhost_api.c
        control_plane/endhost_api/topology_api.c
        control_plane/graph.c
        control_plane/segment.c
        control_plane/topology.c
        control_plane/network.c
        control_plane/network_trcs.c
        control_plane/policy.c
        control_plane/path_collection.c
        control_plane/path_metadata.c
        control_plane/pki/cert.c
        control_plane/pki/cert_chain.c
        control_plane/pki/trc.c
        data_plane/checksum.c
        data_plane/packet.c
        data_plane/path.c
        data_plane/path_cache.c
        data_plane/selector.c
        data_plane/socket.c
        data_plane/timestamp.c
        data_plane/udp.c
        data_plane/scmp.c
        data_plane/underlay.c
        util/addr.c
        util/list.c
        util/map.c
        ${scion_proto_SOURCES}
        error.c
)

add_dependencies(scion nghttp2)
add_dependencies(scion zlib)
add_dependencies(scion protobuf-c)
add_dependencies(scion curl)
add_dependencies(scion scion_proto)
add_dependencies(scion mbedtls)

# public headers
target_include_directories(scion PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
# internal headers
target_include_directories(scion PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
# dependency headers
target_include_directories(scion PRIVATE ${DEPENDENCY_INSTALL_DIR}/include)
# generated headers
target_include_directories(scion PRIVATE ${CMAKE_CURRENT_BINARY_DIR}/generated)

# Link nghttp2
target_link_libraries(scion PRIVATE ${DEPENDENCY_INSTALL_DIR}/lib/libnghttp2.a)

# Link zlib
target_link_libraries(scion PRIVATE ${DEPENDENCY_INSTALL_DIR}/lib/libz.a)

# Link protobuf-c
target_link_libraries(scion PRIVATE ${DEPENDENCY_INSTALL_DIR}/lib/libprotobuf-c.a)

# Link mbedTLS, whose TLS the endhost API uses for https
target_link_libraries(scion PRIVATE ${DEPENDENCY_INSTALL_DIR}/lib/libmbedtls.a ${DEPENDENCY_INSTALL_DIR}/lib/libmbedx509.a
        ${DEPENDENCY_INSTALL_DIR}/lib/libtfpsacrypto.a)

# Link libresolv
target_link_libraries(scion PRIVATE resolv)

# Link curl
target_link_libraries(scion PRIVATE ${DEPENDENCY_INSTALL_DIR}/lib/libcurl.a)

# Link pthreads, which guard the TRCs of a network and are the mutexes of mbedTLS
find_package(Threads REQUIRED)
target_link_libraries(scion PRIVATE Threads::Threads)

if (APPLE)
    # Link macOS frameworks required by curl
    target_link_libraries(scion PRIVATE "-framework CoreFoundation" "-framework SystemConfiguration")
endif ()

# Set compiler flags
extract_valid_c_compiler_flags(COMPILER_FLAGS
        -Wall
        -Wextra
        -Wformat
        -Wformat=2
        -Wconversion
        -Wsign-conversion
        -Wimplicit-fallthrough
        -Werror=format-security
        -Werror=implicit
        -Werror=incompatible-pointer-types
        -Werror=int-conversion
        -Wno-error=unused-command-line-argument
        -U_FORTIFY_SOURCE
        -D_FORTIFY_SOURCE=3
        -fstack-protector-strong
        -fno-delete-null-pointer-checks
        -fno-strict-overflow
        -fno-strict-aliasing
        -fstack-clash-protection
        -fcf-protection=full
        -Wtrampolines
        -Wbidi-chars=any
        -Wtrivial-auto-var-init
)
target_compile_options(scion PRIVATE ${COMPILER_FLAGS})

# Set linker flags
extract_valid_c_linker_flags(LINKER_FLAGS
        -Wl,-z,nodlopen
        -Wl,-z,noexecstack
        -Wl,-z,relro
        -Wl,-z,now
)
target_link_options(scion PRIVATE ${LINKER_FLAGS})

# enable additional flags in Release builds
if (CMAKE_BUILD_TYPE STREQUAL "Release")
    target_compile_options(scion PRIVATE -O2)
    # The compiler vectorizes the loop of the checksum only with -O3
    set_source_files_properties(data_plane/checksum.c PROPERTIES COMPILE_OPTIONS -O3)
endif ()

# enable additional flags in Debug builds
if (CMAKE_BUILD_TYPE STREQUAL "Debug")
    extract_valid_c_linker_flags(SANITIZER_FLAGS
            -fsanitize=address
            -fno-omit-frame-pointer
            -fsanitize=undefined
            -fsanitize=leak
    )
    target_compile_options(scion PRIVATE -g -Werror ${SANITIZER_FLAGS})
    target_link_options(scion INTERFACE ${SANITIZER_FLAGS})
endif ()

# declare public headers for installation
set_target_properties(scion PROPERTIES PUBLIC_HEADER "include/scion/scion.h;include/scion/scion_path.h;include/scion/scion_policy.h;include/scion/scion_scmp.h;include/scion/scion_selector.h;include/scion/scion_timestamp.h;include/scion/scion_topology.h")

# install library with public headers
install(TARGETS scion PUBLIC_HEADER DESTINATION include/scion)
# install the dependencies
install(FILES
        ${DEPENDENCY_INSTALL_DIR}/lib/libnghttp2.a
        ${DEPENDENCY_INSTALL_DIR}/lib/libz.a
        ${DEPENDENCY_INSTALL_DIR}/lib/libprotobuf-c.a
        ${DEPENDENCY_INSTALL_DIR}/lib/libcurl.a
        ${DEPENDENCY_INSTALL_DIR}/lib/libmbedtls.a
        ${DEPENDENCY_INSTALL_DIR}/lib/libmbedx509.a
        ${DEPENDENCY_INSTALL_DIR}/lib/libtfpsacrypto.a
        DESTINATION lib
)