// Fuzz libstlink's handling of ST-LINK USB replies (usb.c, stlink_hw.c, the device
// parameter lookup) as a malicious or faulty probe would send them. libusb is replaced by
// libusb_stub.c: the first two input bytes pick which ST-LINK product id the fake device
// reports, the rest is returned, in order, by every IN transfer the library makes.
// The sequence mirrors st-info --probe / st-flash: open (version, mode, voltage factor,
// target connect, chip id, device params), then voltage, core id, registers and a memory read.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <stlink.h>
#include <chipid.h>
#include <logging.h>
#include <usb.h>
#include <read_write.h>

#include "libusb_stub.h"

#ifndef STLINK_FUZZ_CHIPS_DIR
#define STLINK_FUZZ_CHIPS_DIR "/mayhem/config/chips"
#endif

static const uint16_t pids[] = {
    STLINK_USB_PID_STLINK_32L, STLINK_USB_PID_STLINK_32L_AUDIO, STLINK_USB_PID_STLINK_NUCLEO,
    STLINK_USB_PID_STLINK_V2_1, STLINK_USB_PID_STLINK_V3_USBLOADER, STLINK_USB_PID_STLINK_V3E_PID,
    STLINK_USB_PID_STLINK_V3S_PID, STLINK_USB_PID_STLINK_V3_2VCP_PID, STLINK_USB_PID_STLINK_V3_NO_MSD_PID,
    STLINK_USB_PID_STLINK,
};

int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc; (void)argv;
    // Silent: on a dead link libstlink logs every failed poll, which only floods stderr.
    stlink_log_set_level(0);
    // read-only chip database shipped with the source; loaded once, never modified
    init_chipids((char *)STLINK_FUZZ_CHIPS_DIR);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) { return -1; }
    uint16_t pid = pids[(data[0] | (data[1] << 8)) % (sizeof(pids) / sizeof(pids[0]))];
    usb_stub_set_input(data + 2, size - 2, pid);

    stlink_t *sl = stlink_open_usb(0, CONNECT_NORMAL, NULL, 0);
    if (sl == NULL) { return 0; }

    stlink_target_voltage(sl);
    stlink_core_id(sl);
    stlink_status(sl);
    struct stlink_reg regs;
    memset(&regs, 0, sizeof(regs));
    stlink_read_all_regs(sl, &regs);
    stlink_read_mem32(sl, 0x20000000, 64);
    stlink_close(sl);
    return 0;
}
