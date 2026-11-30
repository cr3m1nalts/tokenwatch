#include "trustroot.h"

#include <string.h>

BOOL trustroot_machine(const CERT_CHAIN_CONTEXT *chain)
{
    const CERT_SIMPLE_CHAIN *sc;
    PCCERT_CONTEXT root, found;
    CRYPT_HASH_BLOB thumb;
    BYTE sha1[20];
    DWORD cb = sizeof(sha1);
    HCERTSTORE store;
    BOOL ok;

    if (!chain || !chain->cChain)
        return FALSE;
    sc = chain->rgpChain[chain->cChain - 1];
    if (!sc || !sc->cElement)
        return FALSE;
    root = sc->rgpElement[sc->cElement - 1]->pCertContext;
    if (!root || !CertGetCertificateContextProperty(root, CERT_SHA1_HASH_PROP_ID, sha1, &cb))
        return FALSE;
    store = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                          CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG, L"ROOT");
    if (!store)
        return FALSE;
    thumb.cbData = cb;
    thumb.pbData = sha1;
    found = CertFindCertificateInStore(store, X509_ASN_ENCODING, 0, CERT_FIND_SHA1_HASH, &thumb,
                                       NULL);
    /* Thumbprint finds it; the bytes decide, so no SHA-1 weakness matters. */
    ok = found && found->cbCertEncoded == root->cbCertEncoded &&
         memcmp(found->pbCertEncoded, root->pbCertEncoded, root->cbCertEncoded) == 0;
    if (found)
        CertFreeCertificateContext(found);
    CertCloseStore(store, 0);
    return ok;
}
