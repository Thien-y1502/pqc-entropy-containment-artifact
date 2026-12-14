FROM python:3.12-bookworm

ARG OPENSSL_VERSION=3.5.10
ENV OPENSSL_DIR=/opt/openssl35
ENV PATH="${OPENSSL_DIR}/bin:${PATH}"
ENV LD_LIBRARY_PATH="${OPENSSL_DIR}/lib"
ENV PKG_CONFIG_PATH="${OPENSSL_DIR}/lib/pkgconfig"

WORKDIR /build

RUN set -eux; \
    curl -fsSL -o "openssl-${OPENSSL_VERSION}.tar.gz" \
      "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz"; \
    curl -fsSL -o "openssl-${OPENSSL_VERSION}.tar.gz.sha256" \
      "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/openssl-${OPENSSL_VERSION}.tar.gz.sha256"; \
    echo "$(awk '{print $1}' "openssl-${OPENSSL_VERSION}.tar.gz.sha256")  openssl-${OPENSSL_VERSION}.tar.gz" | sha256sum -c -; \
    tar -xzf "openssl-${OPENSSL_VERSION}.tar.gz"; \
    cd "openssl-${OPENSSL_VERSION}"; \
    ./Configure --prefix="${OPENSSL_DIR}" --libdir=lib shared no-docs no-tests; \
    make -j"$(nproc)"; \
    make install_sw; \
    echo "${OPENSSL_DIR}/lib" > /etc/ld.so.conf.d/openssl35.conf; \
    ldconfig; \
    "${OPENSSL_DIR}/bin/openssl" version -a; \
    "${OPENSSL_DIR}/bin/openssl" list -kem-algorithms | grep -E "ML-KEM-768|X25519MLKEM768"

WORKDIR /app
COPY openssl35_diag.c /app/openssl35_diag.c
RUN gcc -Wall -Wextra -Werror -O2 -I"${OPENSSL_DIR}/include" -L"${OPENSSL_DIR}/lib" -Wl,-rpath,"${OPENSSL_DIR}/lib" \
    /app/openssl35_diag.c -o /app/openssl35_diag -lcrypto
ENTRYPOINT ["/app/openssl35_diag"]

