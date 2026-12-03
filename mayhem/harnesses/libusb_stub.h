#ifndef LIBUSB_STUB_H
#define LIBUSB_STUB_H
#include <stddef.h>
#include <stdint.h>
// Feed the next harness input to the fake ST-LINK (product id `pid`).
void usb_stub_set_input(const uint8_t *data, size_t size, uint16_t pid);
#endif
