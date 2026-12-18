"""Assinador do repositório de certificados do Windows (CurrentUser\\My) com a chave via CNG (NCrypt).

Todo driver de token/smartcard no Windows (minidriver ou CSP/KSP do fabricante) registra o
certificado do titular em CurrentUser\\My e expõe a chave por CNG, sem precisar saber a marca. Este
módulo só usa ctypes (crypt32.dll, ncrypt.dll, advapi32.dll). Ele importa em qualquer sistema: as
DLLs só são carregadas ao instanciar WindowsStoreSigner, que fora do Windows levanta RuntimeError.

Por padrão nenhuma janela do driver é aberta: a chave é obtida com CRYPT_ACQUIRE_SILENT_FLAG e toda
operação NCrypt usa NCRYPT_SILENT_FLAG; o PIN, quando há, vai para a propriedade NCRYPT_PIN_PROPERTY
da chave. Com ``interactive=True`` (o login com GERID_SIGNER=windows) as flags de silêncio saem e quem
pede o PIN é a janela do próprio driver/CSP: este módulo não recebe, não guarda e não repete o PIN.

A lógica (seleção, PIN em uma tentativa, mensagens) fica em WindowsStoreSigner; as chamadas nativas
ficam em _Win32. Assim os testes trocam _Win32 por um falso para cobrir o caminho do PIN, que sem um
smartcard de verdade não é testável.
"""

import ctypes
import sys

from cryptography import x509

from gerid_adapter.signers.base import PinGuard, Signer, sha1_thumbprint

# --- constantes do SDK do Windows (wincrypt.h, ncrypt.h, bcrypt.h, winerror.h, scarderr.h) -------
CERT_STORE_PROV_SYSTEM_W = 10
CERT_SYSTEM_STORE_CURRENT_USER = 0x00010000
CERT_STORE_READONLY_FLAG = 0x00008000
CERT_STORE_OPEN_EXISTING_FLAG = 0x00004000
X509_ASN_ENCODING = 0x00000001
PKCS_7_ASN_ENCODING = 0x00010000
CERT_FIND_SHA1_HASH = 0x00010000
CERT_KEY_PROV_INFO_PROP_ID = 2
CRYPT_ACQUIRE_SILENT_FLAG = 0x00000040
CRYPT_ACQUIRE_PREFER_NCRYPT_KEY_FLAG = 0x00020000
CERT_NCRYPT_KEY_SPEC = 0xFFFFFFFF
NCRYPT_SILENT_FLAG = 0x00000040
BCRYPT_PAD_PKCS1 = 0x00000002
NCRYPT_PIN_PROPERTY = "SmartCardPin"

NTE_BAD_KEYSET = 0x80090016
NTE_SILENT_CONTEXT = 0x80090022
NTE_NOT_SUPPORTED = 0x80090029
NTE_UI_REQUIRED = 0x8009002E
NTE_INCORRECT_PASSWORD = 0x80090033
NTE_DEVICE_NOT_FOUND = 0x80090035
NTE_USER_CANCELLED = 0x80090036
NTE_PASSWORD_CHANGE_REQUIRED = 0x80090037
SCARD_E_NO_SMARTCARD = 0x8010000C
SCARD_W_WRONG_CHV = 0x8010006B
SCARD_W_CHV_BLOCKED = 0x8010006C
SCARD_W_CANCELLED_BY_USER = 0x8010006E
SCARD_W_CARD_NOT_AUTHENTICATED = 0x8010006F

# PIN recusado ou bloqueado: viram PinError e nunca são repetidos.
PIN_ERRORS = {
    SCARD_W_WRONG_CHV: "PIN incorreto (SCARD_W_WRONG_CHV)",
    SCARD_W_CHV_BLOCKED: "PIN bloqueado (SCARD_W_CHV_BLOCKED)",
    NTE_INCORRECT_PASSWORD: "PIN incorreto (NTE_INCORRECT_PASSWORD)",
    NTE_PASSWORD_CHANGE_REQUIRED: "o PIN precisa ser trocado (NTE_PASSWORD_CHANGE_REQUIRED)",
}
# A chave pediria uma janela (PIN, confirmação): com NCRYPT_SILENT_FLAG o provedor recusa.
INTERACTION_ERRORS = {
    NTE_SILENT_CONTEXT: "NTE_SILENT_CONTEXT",
    NTE_UI_REQUIRED: "NTE_UI_REQUIRED",
    SCARD_W_CARD_NOT_AUTHENTICATED: "SCARD_W_CARD_NOT_AUTHENTICATED",
    NTE_USER_CANCELLED: "NTE_USER_CANCELLED",
    SCARD_W_CANCELLED_BY_USER: "SCARD_W_CANCELLED_BY_USER",
}
OTHER_ERRORS = {
    NTE_BAD_KEYSET: "NTE_BAD_KEYSET: chave não encontrada no provedor",
    NTE_NOT_SUPPORTED: "NTE_NOT_SUPPORTED",
    NTE_DEVICE_NOT_FOUND: "NTE_DEVICE_NOT_FOUND: token/cartão não encontrado",
    SCARD_E_NO_SMARTCARD: "SCARD_E_NO_SMARTCARD: nenhum cartão no leitor",
}

# Nome do hash (como o tlslite passa) → identificador de algoritmo CNG (bcrypt.h, BCRYPT_*_ALGORITHM).
CNG_HASH_IDS = {"sha1": "SHA1", "sha256": "SHA256", "sha384": "SHA384", "sha512": "SHA512"}


class WindowsError_(RuntimeError):
    """Falha de uma chamada nativa, com o código (HRESULT/SECURITY_STATUS) em ``code``."""

    def __init__(self, call, code):
        self.call, self.code = call, code & 0xFFFFFFFF
        name = PIN_ERRORS.get(self.code) or INTERACTION_ERRORS.get(self.code) or OTHER_ERRORS.get(self.code) or ""
        super().__init__(f"{call} falhou: 0x{self.code:08X}" + (f" ({name})" if name else ""))


def classify(code):
    """'pin', 'interaction' ou 'other' para um código de erro do CNG/smartcard."""
    code &= 0xFFFFFFFF
    if code in PIN_ERRORS:
        return "pin"
    if code in INTERACTION_ERRORS:
        return "interaction"
    return "other"


class _Win32:
    """As chamadas nativas, e só elas. Cada método libera o que abre, exceto os handles devolvidos."""

    def __init__(self, silent=True):
        from ctypes import wintypes

        self.silent = silent
        self.wt = wintypes
        self.crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
        self.ncrypt = ctypes.WinDLL("ncrypt")
        self.advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

        class CERT_CONTEXT(ctypes.Structure):  # noqa: N801
            _fields_ = [
                ("dwCertEncodingType", wintypes.DWORD),
                ("pbCertEncoded", ctypes.POINTER(ctypes.c_ubyte)),
                ("cbCertEncoded", wintypes.DWORD),
                ("pCertInfo", ctypes.c_void_p),
                ("hCertStore", ctypes.c_void_p),
            ]

        class CRYPT_HASH_BLOB(ctypes.Structure):  # noqa: N801
            _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

        class CRYPT_KEY_PROV_INFO(ctypes.Structure):  # noqa: N801
            _fields_ = [
                ("pwszContainerName", ctypes.c_wchar_p),
                ("pwszProvName", ctypes.c_wchar_p),
                ("dwProvType", wintypes.DWORD),
                ("dwFlags", wintypes.DWORD),
                ("cProvParam", wintypes.DWORD),
                ("rgProvParam", ctypes.c_void_p),
                ("dwKeySpec", wintypes.DWORD),
            ]

        class BCRYPT_PKCS1_PADDING_INFO(ctypes.Structure):  # noqa: N801
            _fields_ = [("pszAlgId", ctypes.c_wchar_p)]

        self.CERT_CONTEXT, self.CRYPT_HASH_BLOB = CERT_CONTEXT, CRYPT_HASH_BLOB
        self.CRYPT_KEY_PROV_INFO, self.BCRYPT_PKCS1_PADDING_INFO = CRYPT_KEY_PROV_INFO, BCRYPT_PKCS1_PADDING_INFO
        PCCERT = ctypes.POINTER(CERT_CONTEXT)
        self.PCCERT = PCCERT
        handle = ctypes.c_size_t  # NCRYPT_KEY_HANDLE / HCRYPTPROV são ULONG_PTR

        c = self.crypt32
        c.CertOpenStore.restype = ctypes.c_void_p
        c.CertOpenStore.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.c_size_t, wintypes.DWORD, ctypes.c_void_p]
        c.CertEnumCertificatesInStore.restype = PCCERT
        c.CertEnumCertificatesInStore.argtypes = [ctypes.c_void_p, PCCERT]
        c.CertFindCertificateInStore.restype = PCCERT
        c.CertFindCertificateInStore.argtypes = [
            ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, PCCERT,
        ]
        c.CertGetCertificateContextProperty.restype = wintypes.BOOL
        c.CertGetCertificateContextProperty.argtypes = [PCCERT, wintypes.DWORD, ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD)]
        c.CertFreeCertificateContext.restype = wintypes.BOOL
        c.CertFreeCertificateContext.argtypes = [PCCERT]
        c.CertCloseStore.restype = wintypes.BOOL
        c.CertCloseStore.argtypes = [ctypes.c_void_p, wintypes.DWORD]
        c.CryptAcquireCertificatePrivateKey.restype = wintypes.BOOL
        c.CryptAcquireCertificatePrivateKey.argtypes = [
            PCCERT, wintypes.DWORD, ctypes.c_void_p,
            ctypes.POINTER(handle), ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.BOOL),
        ]
        n = self.ncrypt
        n.NCryptSignHash.restype = ctypes.c_long
        n.NCryptSignHash.argtypes = [
            handle, ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD,
            ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.DWORD,
        ]
        n.NCryptSetProperty.restype = ctypes.c_long
        n.NCryptSetProperty.argtypes = [handle, ctypes.c_wchar_p, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD]
        n.NCryptFreeObject.restype = ctypes.c_long
        n.NCryptFreeObject.argtypes = [handle]
        self.advapi32.CryptReleaseContext.restype = wintypes.BOOL
        self.advapi32.CryptReleaseContext.argtypes = [handle, wintypes.DWORD]
        self.handle = handle

    @staticmethod
    def _last_error(call):
        """GetLastError como HRESULT (erros Win32 viram HRESULT_FROM_WIN32; NTE_*/SCARD_* já vêm prontos)."""
        code = ctypes.get_last_error() & 0xFFFFFFFF
        if 0 < code < 0x10000:
            code |= 0x80070000
        return WindowsError_(call, code)

    # --- repositório ---------------------------------------------------------------

    def open_store(self, name):
        flags = CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_READONLY_FLAG | CERT_STORE_OPEN_EXISTING_FLAG
        store = self.crypt32.CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, flags, ctypes.c_wchar_p(name))
        if not store:
            raise self._last_error(f"CertOpenStore({name})")
        return store

    def close_store(self, store):
        self.crypt32.CertCloseStore(store, 0)

    def _provider_name(self, ctx):
        size = self.wt.DWORD(0)
        if not self.crypt32.CertGetCertificateContextProperty(ctx, CERT_KEY_PROV_INFO_PROP_ID, None, ctypes.byref(size)):
            return None  # sem chave privada associada
        buffer = ctypes.create_string_buffer(size.value)
        if not self.crypt32.CertGetCertificateContextProperty(ctx, CERT_KEY_PROV_INFO_PROP_ID, buffer, ctypes.byref(size)):
            return None
        return ctypes.cast(buffer, ctypes.POINTER(self.CRYPT_KEY_PROV_INFO)).contents.pwszProvName or ""

    def certificates(self, store):
        """[(DER, nome do provedor da chave ou None)] de todos os certificados do repositório."""
        result, ctx = [], self.PCCERT()
        while True:
            # CertEnumCertificatesInStore libera o contexto anterior; o último NULL encerra sem vazar.
            ctx = self.crypt32.CertEnumCertificatesInStore(store, ctx)
            if not ctx:
                return result
            der = ctypes.string_at(ctx.contents.pbCertEncoded, ctx.contents.cbCertEncoded)
            result.append((der, self._provider_name(ctx)))

    # --- chave -----------------------------------------------------------------------

    def acquire_key(self, store, thumbprint):
        """Chave NCrypt do certificado com essa impressão SHA-1. O chamador libera com free_key."""
        data = (ctypes.c_ubyte * len(thumbprint)).from_buffer_copy(thumbprint)
        blob = self.CRYPT_HASH_BLOB(len(thumbprint), data)
        ctx = self.crypt32.CertFindCertificateInStore(
            store, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_SHA1_HASH, ctypes.byref(blob), None
        )
        if not ctx:
            raise RuntimeError("O certificado escolhido sumiu do repositório do Windows.")
        try:
            key, spec, caller_frees = self.handle(0), self.wt.DWORD(0), self.wt.BOOL(False)
            flags = CRYPT_ACQUIRE_PREFER_NCRYPT_KEY_FLAG | (CRYPT_ACQUIRE_SILENT_FLAG if self.silent else 0)
            if not self.crypt32.CryptAcquireCertificatePrivateKey(
                ctx, flags, None, ctypes.byref(key), ctypes.byref(spec), ctypes.byref(caller_frees)
            ):
                raise self._last_error("CryptAcquireCertificatePrivateKey")
            if spec.value != CERT_NCRYPT_KEY_SPEC:
                if caller_frees:
                    self.advapi32.CryptReleaseContext(key, 0)
                raise RuntimeError(
                    "A chave deste certificado está num provedor CryptoAPI antigo (CSP) sem suporte a CNG; "
                    "use GERID_SIGNER=pkcs11 com a biblioteca do fabricante."
                )
            return key.value, bool(caller_frees)
        finally:
            self.crypt32.CertFreeCertificateContext(ctx)

    def free_key(self, key):
        self.ncrypt.NCryptFreeObject(key)

    def set_pin(self, key, pin):
        """NCRYPT_PIN_PROPERTY na chave, em silêncio. Devolve o SECURITY_STATUS (0 = ok)."""
        buffer = ctypes.create_unicode_buffer(pin)
        size = ctypes.sizeof(buffer)  # inclui o terminador nulo
        try:
            return self.ncrypt.NCryptSetProperty(key, NCRYPT_PIN_PROPERTY, buffer, size, NCRYPT_SILENT_FLAG) & 0xFFFFFFFF
        finally:
            ctypes.memset(buffer, 0, size)

    def sign(self, key, data, alg_id):
        """NCryptSignHash com BCRYPT_PAD_PKCS1. Devolve (status, assinatura)."""
        # pszAlgId = NULL: o provedor aplica só o padding PKCS#1 v1.5 tipo 1 sobre `data` como está,
        # sem acrescentar o OID; por isso `data` já é o DigestInfo montado pelo tlslite. Documentação:
        # https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/ns-bcrypt-bcrypt_pkcs1_padding_info
        # ("if this member is NULL, then the OID is not added"). Com alg_id (ex.: "SHA256"), `data` é o
        # hash cru e o provedor acrescenta o DigestInfo do algoritmo.
        info = self.BCRYPT_PKCS1_PADDING_INFO(alg_id)
        data = bytes(data)
        size = self.wt.DWORD(0)
        flags = BCRYPT_PAD_PKCS1 | (NCRYPT_SILENT_FLAG if self.silent else 0)
        status = self.ncrypt.NCryptSignHash(key, ctypes.byref(info), data, len(data), None, 0, ctypes.byref(size), flags)
        if status:
            return status & 0xFFFFFFFF, None
        out = ctypes.create_string_buffer(size.value)
        status = self.ncrypt.NCryptSignHash(key, ctypes.byref(info), data, len(data), out, size, ctypes.byref(size), flags)
        if status:
            return status & 0xFFFFFFFF, None
        return 0, out.raw[: size.value]


SMARTCARD_PROVIDER_HINTS = ("smart card", "smartcard", "cartão", "token")
SOFTWARE_PROVIDERS = ("Microsoft Software Key Storage Provider",)


class WindowsStoreSigner(Signer):
    """Certificados de CurrentUser\\My com a chave por CNG. Funciona com qualquer token/cartão cujo
    driver registre o certificado no Windows, e com chaves de software (A1 importado no Windows)."""

    kind = "windows"
    label = r"Repositório do Windows (CurrentUser\My)"
    signs_raw_hash = True

    def __init__(self, api=None, interactive=False):
        """`interactive`: deixa o driver/CSP abrir a janela de PIN dele (login). Sem isso, nada de janela."""
        if api is None:
            if sys.platform != "win32":
                raise RuntimeError("GERID_SIGNER=windows só funciona no Windows (repositório de certificados + CNG).")
            api = _Win32(silent=not interactive)
        self._api = api
        self.interactive = interactive
        self._guard = PinGuard()
        self._pin = None
        self._keys = {}  # identificador → (handle NCrypt, se somos nós que liberamos)
        self._providers = {}
        self._store = api.open_store("My")
        try:
            self._ca_store = api.open_store("CA")
        except Exception:  # sem repositório "CA": a cadeia fica só com o que houver em My
            self._ca_store = None

    def certificates(self):
        result = []
        for der, provider in self._api.certificates(self._store):
            try:
                cert = x509.load_der_x509_certificate(der)
            except ValueError:  # certificado que o cryptography não lê: não é candidato
                continue
            ident = sha1_thumbprint(der)
            self._providers[ident] = provider
            result.append((ident, cert))
        return result

    def key_evidence(self):
        # O Windows associa a chave ao certificado (CERT_KEY_PROV_INFO_PROP_ID): sem ela, não há par.
        return {ident for ident, provider in self._providers.items() if provider is not None}, ()

    def chain_pool(self, certs):
        pool = [cert for _, cert in certs]
        if self._ca_store is not None:
            for der, _ in self._api.certificates(self._ca_store):
                try:
                    pool.append(x509.load_der_x509_certificate(der))
                except ValueError:
                    continue
        return pool

    def provider(self, ident):
        """Nome do provedor da chave (para diagnóstico), conhecido depois de certificates()/end_entity()."""
        return self._providers.get(bytes(ident))

    def end_entity(self):
        ident, chain = super().end_entity()
        self._chosen = ident
        return ident, chain

    @property
    def pin_required(self):
        """Melhor palpite pelo provedor da chave escolhida (end_entity): smartcard/token pede PIN; software, não."""
        provider = self._providers.get(getattr(self, "_chosen", None)) or ""
        return provider not in SOFTWARE_PROVIDERS and any(h in provider.lower() for h in SMARTCARD_PROVIDER_HINTS)

    def unlock(self, pin):
        """Guarda o PIN para pôr na chave (NCRYPT_PIN_PROPERTY) antes de assinar. Uma tentativa só."""
        self._guard.check()
        self._pin = pin
        for ident, (handle, _) in self._keys.items():
            self._apply_pin(ident, handle)

    def _apply_pin(self, ident, handle):
        # Chave de software não tem PIN (o KSP de software recusa a propriedade com NTE_INVALID_PARAMETER).
        if not self._pin or self._providers.get(ident) in SOFTWARE_PROVIDERS:
            return
        status = self._api.set_pin(handle, self._pin)
        if status == 0 or status == NTE_NOT_SUPPORTED:  # chave de software: não tem PIN
            return
        self._raise(WindowsError_("NCryptSetProperty(SmartCardPin)", status))

    def _raise(self, error):
        kind = classify(error.code)
        if kind == "pin":
            self._pin = None
            where = ("Confira o PIN antes de digitá-lo de novo na janela do driver." if self.interactive
                     else "Confira o PIN gravado no cofre antes da próxima execução.")
            raise self._guard.fail(f"O Windows recusou o PIN ({PIN_ERRORS[error.code]}). {where}") from None
        if kind == "interaction":
            if self.interactive:
                raise RuntimeError(
                    f"A janela de PIN do driver foi cancelada ou não pôde ser exibida ({INTERACTION_ERRORS[error.code]}). "
                    "Nada foi repetido; rode de novo numa sessão com área de trabalho e digite o PIN na janela."
                ) from None
            raise RuntimeError(
                f"A chave pede interação (janela de PIN ou confirmação: {INTERACTION_ERRORS[error.code]}). "
                + ("Informe o PIN (unlock) para assinar sem janela." if not self._pin else
                   "O provedor não aceitou o PIN sem janela; use GERID_SIGNER=pkcs11 com a biblioteca do fabricante.")
            ) from None
        raise RuntimeError(f"Repositório do Windows: {error}") from None

    def private_key(self, ident):
        self._guard.check()
        ident = bytes(ident)
        if ident not in self._keys:
            try:
                self._keys[ident] = self._api.acquire_key(self._store, ident)
            except WindowsError_ as error:
                self._raise(error)
            self._apply_pin(ident, self._keys[ident][0])
        return ident

    def sign_pkcs1(self, key, data, hash_alg=None):
        self._guard.check()
        handle, _ = self._keys[bytes(key)]
        alg_id = None
        if hash_alg is not None:
            alg_id = CNG_HASH_IDS.get(hash_alg.lower())
            if alg_id is None:
                raise ValueError(f"Hash não suportado: {hash_alg}")
        status, signature = self._api.sign(handle, data, alg_id)
        if status:
            self._raise(WindowsError_("NCryptSignHash", status))
        return signature

    def close(self):
        keys, self._keys, self._pin = self._keys, {}, None
        try:
            for handle, ours in keys.values():
                if ours:
                    self._api.free_key(handle)
        finally:
            for name in ("_ca_store", "_store"):
                store = getattr(self, name, None)
                setattr(self, name, None)
                if store is not None:
                    self._api.close_store(store)
