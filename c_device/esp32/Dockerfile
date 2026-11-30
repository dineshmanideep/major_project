# ESP-IDF toolchain plus Espressif's QEMU.
FROM espressif/idf:release-v5.5
RUN apt-get update && apt-get install -y --no-install-recommends libgcrypt20 libglib2.0-0 libpixman-1-0 libsdl2-2.0-0 libslirp0 \
 && rm -rf /var/lib/apt/lists/* \
 && python $IDF_PATH/tools/idf_tools.py install qemu-xtensa
