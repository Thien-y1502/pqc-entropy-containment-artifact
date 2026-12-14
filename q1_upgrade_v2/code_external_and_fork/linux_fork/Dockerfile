FROM pqc24-ext-openssl35

WORKDIR /app
COPY linux_fork_wipeonfork.c /app/linux_fork_wipeonfork.c
RUN gcc -Wall -Wextra -Werror -O2 -I"${OPENSSL_DIR}/include" -L"${OPENSSL_DIR}/lib" -Wl,-rpath,"${OPENSSL_DIR}/lib" \
    /app/linux_fork_wipeonfork.c -o /app/linux_fork_wipeonfork -lcrypto

ENTRYPOINT ["/app/linux_fork_wipeonfork"]
