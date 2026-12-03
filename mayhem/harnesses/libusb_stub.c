// A stand-in for libusb-1.0 that presents exactly one ST-LINK on the bus and answers every
// IN transfer (bulk replies, string descriptors) with the next bytes of the fuzz input, so the
// fuzzer plays a malicious or faulty ST-LINK probe. OUT transfers (commands) are accepted.
// Once the input is used up, every IN transfer fails with LIBUSB_ERROR_IO, as on unplug.
// Only the libusb calls libstlink makes are provided; this mocks the environment (the USB
// stack), not stlink code.
//
// The clock is mocked too (gettimeofday, usleep), since the fake probe answers instantly:
// libstlink's reset and halt waits poll DHCSR until time_ms() passes 500 ms. On a dead link
// they spun for a full real second per input and logged ~300k failed reads (25 MB of stderr).
// The virtual clock advances 1 ms per reading and by the requested amount per usleep, so the
// same loops run their ~500 iterations without real waiting.
#include <stdarg.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>

#include <libusb.h>

#include "libusb_stub.h"

struct libusb_context { int unused; };
struct libusb_device { uint16_t pid; };
struct libusb_device_handle { struct libusb_device *dev; };

static const uint8_t *in_data;
static size_t in_size, in_off;
static struct libusb_context the_ctx;
static struct libusb_device the_dev;

void usb_stub_set_input(const uint8_t *data, size_t size, uint16_t pid) {
    in_data = data;
    in_size = size;
    in_off = 0;
    the_dev.pid = pid;
}

static int take(unsigned char *buf, int len) {
    size_t left = in_size - in_off;
    if (left == 0 || len <= 0) { return -1; }
    size_t n = (size_t)len < left ? (size_t)len : left;
    memcpy(buf, in_data + in_off, n);
    in_off += n;
    return (int)n;
}

int LIBUSB_CALL libusb_init(libusb_context **ctx) { if (ctx) { *ctx = &the_ctx; } return 0; }
void LIBUSB_CALL libusb_exit(libusb_context *ctx) { (void)ctx; }
void LIBUSB_CALL libusb_set_debug(libusb_context *ctx, int level) { (void)ctx; (void)level; }
int LIBUSB_CALL libusb_set_option(libusb_context *ctx, enum libusb_option option, ...) { (void)ctx; (void)option; return 0; }

ssize_t LIBUSB_CALL libusb_get_device_list(libusb_context *ctx, libusb_device ***list) {
    (void)ctx;
    libusb_device **l = calloc(2, sizeof(*l));
    if (l == NULL) { return LIBUSB_ERROR_NO_MEM; }
    l[0] = &the_dev;
    *list = l;
    return 1;
}
void LIBUSB_CALL libusb_free_device_list(libusb_device **list, int unref) { (void)unref; free(list); }

int LIBUSB_CALL libusb_get_device_descriptor(libusb_device *dev, struct libusb_device_descriptor *desc) {
    memset(desc, 0, sizeof(*desc));
    desc->bLength = LIBUSB_DT_DEVICE_SIZE;
    desc->bDescriptorType = LIBUSB_DT_DEVICE;
    desc->idVendor = 0x0483;
    desc->idProduct = dev->pid;
    desc->iSerialNumber = 3;
    desc->bNumConfigurations = 1;
    return 0;
}
uint8_t LIBUSB_CALL libusb_get_bus_number(libusb_device *dev) { (void)dev; return 1; }
uint8_t LIBUSB_CALL libusb_get_device_address(libusb_device *dev) { (void)dev; return 2; }

int LIBUSB_CALL libusb_open(libusb_device *dev, libusb_device_handle **h) {
    struct libusb_device_handle *hh = calloc(1, sizeof(*hh));
    if (hh == NULL) { return LIBUSB_ERROR_NO_MEM; }
    hh->dev = dev;
    *h = hh;
    return 0;
}
void LIBUSB_CALL libusb_close(libusb_device_handle *h) { free(h); }
libusb_device * LIBUSB_CALL libusb_get_device(libusb_device_handle *h) { return h->dev; }

int LIBUSB_CALL libusb_kernel_driver_active(libusb_device_handle *h, int i) { (void)h; (void)i; return 0; }
int LIBUSB_CALL libusb_detach_kernel_driver(libusb_device_handle *h, int i) { (void)h; (void)i; return 0; }
int LIBUSB_CALL libusb_get_configuration(libusb_device_handle *h, int *config) { (void)h; *config = 1; return 0; }
int LIBUSB_CALL libusb_set_configuration(libusb_device_handle *h, int config) { (void)h; (void)config; return 0; }
int LIBUSB_CALL libusb_claim_interface(libusb_device_handle *h, int i) { (void)h; (void)i; return 0; }
int LIBUSB_CALL libusb_release_interface(libusb_device_handle *h, int i) { (void)h; (void)i; return 0; }
int LIBUSB_CALL libusb_reset_device(libusb_device_handle *h) { (void)h; return 0; }

int LIBUSB_CALL libusb_bulk_transfer(libusb_device_handle *h, unsigned char endpoint, unsigned char *data,
                                     int length, int *transferred, unsigned int timeout) {
    (void)h; (void)timeout;
    if ((endpoint & LIBUSB_ENDPOINT_IN) == 0) {
        if (transferred) { *transferred = length; }
        return 0;
    }
    int n = take(data, length);
    if (n < 0) { if (transferred) { *transferred = 0; } return LIBUSB_ERROR_IO; }
    if (transferred) { *transferred = n; }
    return 0;
}

int LIBUSB_CALL libusb_control_transfer(libusb_device_handle *h, uint8_t request_type, uint8_t bRequest,
                                        uint16_t wValue, uint16_t wIndex, unsigned char *data,
                                        uint16_t wLength, unsigned int timeout) {
    (void)h; (void)bRequest; (void)wValue; (void)wIndex; (void)timeout;
    if ((request_type & LIBUSB_ENDPOINT_IN) == 0) { return wLength; }
    int n = take(data, wLength);
    return n < 0 ? LIBUSB_ERROR_IO : n;
}

int LIBUSB_CALL libusb_get_string_descriptor_ascii(libusb_device_handle *h, uint8_t idx,
                                                   unsigned char *data, int length) {
    (void)h; (void)idx;
    if (length <= 0) { return LIBUSB_ERROR_INVALID_PARAM; }
    int n = take(data, length - 1);
    if (n < 0) { return LIBUSB_ERROR_IO; }
    data[n] = '\0';
    return n;
}

void LIBUSB_CALL libusb_set_log_cb(libusb_context *ctx, libusb_log_cb cb, int mode) { (void)ctx; (void)cb; (void)mode; }
int LIBUSB_CALL libusb_clear_halt(libusb_device_handle *h, unsigned char endpoint) { (void)h; (void)endpoint; return 0; }
libusb_device_handle * LIBUSB_CALL libusb_open_device_with_vid_pid(libusb_context *ctx, uint16_t vid, uint16_t pid) {
    (void)ctx;
    libusb_device_handle *h = NULL;
    if (vid != 0x0483 || pid != the_dev.pid || libusb_open(&the_dev, &h) != 0) { return NULL; }
    return h;
}

const char * LIBUSB_CALL libusb_error_name(int code) { (void)code; return "LIBUSB_STUB_ERROR"; }
const char * LIBUSB_CALL libusb_strerror(int code) { (void)code; return "libusb stub error"; }

static uint64_t virt_us = 1000000000ull * 1000000ull;  // an arbitrary fixed epoch, microseconds

int gettimeofday(struct timeval *restrict tv, void *restrict tz) {
    (void)tz;
    virt_us += 1000;
    if (tv) {
        tv->tv_sec = (time_t)(virt_us / 1000000ull);
        tv->tv_usec = (suseconds_t)(virt_us % 1000000ull);
    }
    return 0;
}

int usleep(useconds_t usec) {
    virt_us += usec;
    return 0;
}
