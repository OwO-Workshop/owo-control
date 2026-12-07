#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static void copy_err(char *err_buf, size_t err_cap, const char *msg) {
    if (err_buf == NULL || err_cap == 0) {
        return;
    }
    if (msg == NULL) {
        err_buf[0] = '\0';
        return;
    }
    size_t n = strlen(msg);
    if (n >= err_cap) {
        n = err_cap - 1;
    }
    memcpy(err_buf, msg, n);
    err_buf[n] = '\0';
}

// Verifies physical human presence via macOS LocalAuthentication
// (LAContext / LAPolicyDeviceOwnerAuthentication).
// Returns 0 on verified presence, non-zero on cancel, failure, timeout, or unavailability.
int32_t owo_touch_id_verify(const char *reason_utf8, char *err_buf, size_t err_cap) {
    @autoreleasepool {
        if (reason_utf8 == NULL || reason_utf8[0] == '\0') {
            copy_err(err_buf, err_cap, "missing authentication reason");
            return -1;
        }
        NSString *reason = [NSString stringWithUTF8String:reason_utf8];
        if (reason == nil) {
            copy_err(err_buf, err_cap, "authentication reason is not valid UTF-8");
            return -1;
        }

        LAContext *ctx = [[LAContext alloc] init];
        if (ctx == nil) {
            copy_err(err_buf, err_cap, "failed to allocate LAContext");
            return -1;
        }

        NSError *canEvalErr = nil;
        if (![ctx canEvaluatePolicy:LAPolicyDeviceOwnerAuthentication error:&canEvalErr]) {
            const char *desc = canEvalErr != nil
                ? canEvalErr.localizedDescription.UTF8String
                : "device owner authentication unavailable";
            copy_err(err_buf, err_cap, desc);
            return -2;
        }

        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        if (sem == NULL) {
            copy_err(err_buf, err_cap, "failed to create authentication semaphore");
            return -1;
        }
        __block int32_t result = -3;
        __block NSString *evalErrMsg = nil;

        [ctx evaluatePolicy:LAPolicyDeviceOwnerAuthentication
            localizedReason:reason
                      reply:^(BOOL success, NSError * _Nullable error) {
            if (success) {
                result = 0;
            } else {
                result = (error != nil && error.code == LAErrorUserCancel) ? -4 : -5;
                evalErrMsg = error != nil
                    ? error.localizedDescription
                    : @"authentication failed";
            }
            dispatch_semaphore_signal(sem);
        }];

        dispatch_time_t timeout = dispatch_time(DISPATCH_TIME_NOW, (int64_t)120 * NSEC_PER_SEC);
        if (dispatch_semaphore_wait(sem, timeout) != 0) {
            [ctx invalidate];
            copy_err(err_buf, err_cap, "authentication timed out");
            return -6;
        }

        if (result != 0) {
            copy_err(
                err_buf,
                err_cap,
                evalErrMsg != nil ? evalErrMsg.UTF8String : "authentication failed"
            );
        }
        return result;
    }
}
