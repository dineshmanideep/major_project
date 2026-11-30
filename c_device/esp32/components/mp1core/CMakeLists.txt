# The same protocol core and PQClean sources that the Linux build uses.
set(root ${CMAKE_CURRENT_LIST_DIR}/../../..)
file(GLOB pq ${root}/third_party/pqclean/mlkem512/*.c ${root}/third_party/pqclean/mldsa44/*.c)
idf_component_register(
    SRCS ${root}/core/mp1_crypto.c ${root}/core/mp1_canon.c ${root}/core/mp1_device.c
         ${root}/third_party/cjson/cJSON.c ${root}/third_party/pqclean/common/fips202.c ${pq}
    INCLUDE_DIRS ${root}/core ${root}/third_party/cjson ${root}/third_party/pqclean/common
    REQUIRES mbedtls)
# smaller tables than on a PC: 8 publisher keys per branch, 32 replay slots
target_compile_definitions(${COMPONENT_LIB} PUBLIC MP1_MAX_PUBLISHERS=8 MP1_REPLAY_SLOTS=32)
target_compile_options(${COMPONENT_LIB} PRIVATE -O2 -Wno-unused-parameter -Wno-format-truncation)
