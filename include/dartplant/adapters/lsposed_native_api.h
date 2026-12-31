// Copyright (C) 2026 XiaoTong6666
// SPDX-License-Identifier: Apache-2.0

#ifndef DARTPLANT_ADAPTERS_LSPOSED_NATIVE_API_H_
#define DARTPLANT_ADAPTERS_LSPOSED_NATIVE_API_H_

#include "dartplant/host_api.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*DartPlantNativeOnModuleLoaded)(const char* name, void* handle);
typedef int (*DartPlantNativeHook)(void* target, void* replacement, void** backup);
typedef int (*DartPlantNativeUnhook)(void* target);

// Source-compatibility aliases from the original native_api.h surface.
typedef DartPlantNativeHook DartPlantHostHook;
typedef DartPlantNativeUnhook DartPlantHostUnhook;

// LSPosed/Vector native_init compatibility ABI. This type belongs to the
// adapter boundary; dartplant_core consumes only DartPlantHostApi. DartPlant's
// built-in adapter treats the audited synchronous v2 implementations as an
// internal local-gate host: the framework ABI stays unchanged while DartPlant
// owns real-Dart callback publication ordering itself.
// Native API v2 does not promise a callable backup after unhook. Modules built
// with the bundled transactional Dobby adapter route OBSERVE_ENTRY and
// SUSPENDABLE_ENTRY to that resident backend. Keep the target image mapped
// and quiesce callers during installation and removal. Older kernels may
// provide cache synchronization only. Without a retaining backend these
// options fail with DARTPLANT_UNSUPPORTED_ABI.
typedef struct DartPlantNativeApiEntries {
    uint32_t version;
    DartPlantNativeHook hook_func;
    DartPlantNativeUnhook unhook_func;
} DartPlantNativeApiEntries;

typedef DartPlantNativeOnModuleLoaded (*DartPlantNativeInit)(
    const DartPlantNativeApiEntries* entries);

// Native API v2 has no callback-unregister operation. These retire only
// DartPlant's logical loader-callback admission. The Android module remains
// NODELETE because Vector may retain the callback pointer for process lifetime.
DARTPLANT_EXPORT void dartplant_lsposed_native_close_callback_admission(void);
DARTPLANT_EXPORT uint8_t dartplant_lsposed_native_finish_callback_drain(void);
DARTPLANT_EXPORT uint32_t dartplant_lsposed_native_callback_in_flight(void);

#ifdef __cplusplus
}  // extern "C"
#endif

#endif  // DARTPLANT_ADAPTERS_LSPOSED_NATIVE_API_H_
