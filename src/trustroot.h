#ifndef TW_TRUSTROOT_H
#define TW_TRUSTROOT_H

/* Every Authenticode signature used for trust must pass this. WinVerifyTrust also accepts
   roots in CurrentUser\Root, which the same user can add without admin rights; only a
   root the LocalMachine ROOT store holds (admin-controlled; AuthRoot included) counts. */

#include <windows.h>
#include <wincrypt.h>

/* TRUE if the last element of chain's last simple chain is in LocalMachine ROOT. */
BOOL trustroot_machine(const CERT_CHAIN_CONTEXT *chain);

#endif
