idf_component_register(SRCS app_main.c platform_esp.c board.c bench.c
                       INCLUDE_DIRS .
                       REQUIRES mp1core mqtt nvs_flash esp_netif esp_wifi esp_eth esp_timer esp_event
                                esp_driver_gpio esp_driver_i2c bootloader_support)
