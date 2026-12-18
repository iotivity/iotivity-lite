FROM ubuntu:24.04

# Toolchain for the C stack and its C++ (gtest) unit tests, and writable
# directories for UID 1000.
RUN set -eux; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        build-essential ca-certificates clang cmake gdb git iproute2 python3; \
    rm -rf /var/lib/apt/lists/*; \
    install -d -o 1000 -g 1000 /src /home/1000

ENV HOME=/home/1000

WORKDIR /src

# Copy only the Git metadata, with correct ownership, and check out the tracked
# files from it: the build context may hold untracked files (and the
# repository's .dockerignore leaves out tracked sources that the build needs,
# for example apps/).
COPY --chown=1000:1000 .git .git

USER 1000:1000

# Check out the sources and fetch the submodules (mbedTLS, TinyCBOR,
# googletest) while network is available. Then make a debug build with AddressSanitizer and UndefinedBehaviorSanitizer and most
# features on: security (PKI, OSCORE), cloud and TCP, IPv4, device
# provisioning, push, maintenance, software update, collections, ETag and the
# JSON encoder. Configuring also patches mbedTLS (deps/mbedtls-patch.cmake),
# which needs network for the mbedTLS tags.
RUN git checkout -- . \
    && git submodule update --init --recursive \
    && cmake -S . -B build \
        -DCMAKE_BUILD_TYPE=Debug \
        -DBUILD_TESTING=ON \
        -DOC_ASAN_ENABLED=ON \
        -DOC_UBSAN_ENABLED=ON \
        -DOC_DEBUG_ENABLED=ON \
        -DOC_LOG_MAXIMUM_LOG_LEVEL=INFO \
        -DOC_IPV4_ENABLED=ON \
        -DOC_TCP_ENABLED=ON \
        -DOC_CLOUD_ENABLED=ON \
        -DOC_COLLECTIONS_IF_CREATE_ENABLED=ON \
        -DOC_MNT_ENABLED=ON \
        -DOC_WKCORE_ENABLED=ON \
        -DOC_SOFTWARE_UPDATE_ENABLED=ON \
        -DOC_DISCOVERY_RESOURCE_OBSERVABLE_ENABLED=ON \
        -DOC_PUSH_ENABLED=ON \
        -DOC_RESOURCE_ACCESS_IN_RFOTM_ENABLED=ON \
        -DOC_ETAG_ENABLED=ON \
        -DOC_JSON_ENCODER_ENABLED=ON \
        -DPLGD_DEV_TIME_ENABLED=ON \
        -DPLGD_DEV_DEVICE_PROVISIONING_ENABLED=ON \
        -DPLGD_DEV_DEVICE_PROVISIONING_TEST_PROPERTIES_ENABLED=ON \
    && cmake --build build --parallel "$(nproc)"

# Check the unit tests in the image. Left out: the DTLS server tests and two
# TCP connect timeout tests, which depend on the network of the container (a
# Docker build has no IPv6 address on its interface and rejects connections to
# unreachable addresses at once).
WORKDIR /src/build
RUN ctest --output-on-failure --label-regex oc-unittest -E "^(securitytest|platformtest)$" \
    && ./securitytest --gtest_brief=1 --gtest_filter='-TestDTLSWithServer.*' \
    && ./platformtest --gtest_brief=1 --gtest_filter='-TestConnectivityWithServer.oc_tcp_connect_timeout:TestConnectivityWithServer.oc_tcp_cleanup_waiting_session'

CMD ["/bin/bash"]
