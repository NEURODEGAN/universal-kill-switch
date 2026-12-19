"""Minimal ctypes bindings for the Windows Filtering Platform (fwpuclnt.dll).

Layouts and constants are taken from the Windows SDK headers
(fwptypes.h, fwpmtypes.h, fwpmu.h, winerror.h) for 64-bit Windows.
"""
import ctypes
import uuid
from ctypes import wintypes as wt

# ---------------------------------------------------------------- constants

RPC_C_AUTHN_WINNT = 10

FWP_EMPTY = 0
FWP_UINT8 = 1
FWP_UINT16 = 2
FWP_UINT32 = 3
FWP_UINT64 = 4
FWP_BYTE_BLOB_TYPE = 12
FWP_V4_ADDR_MASK = 0x100
FWP_V6_ADDR_MASK = 0x101

FWP_MATCH_EQUAL = 0
FWP_MATCH_FLAGS_ALL_SET = 6

FWP_ACTION_FLAG_TERMINATING = 0x1000
FWP_ACTION_BLOCK = 0x1 | FWP_ACTION_FLAG_TERMINATING
FWP_ACTION_PERMIT = 0x2 | FWP_ACTION_FLAG_TERMINATING

FWP_CONDITION_FLAG_IS_LOOPBACK = 0x1

FWPM_PROVIDER_FLAG_PERSISTENT = 0x1
FWPM_SUBLAYER_FLAG_PERSISTENT = 0x1
FWPM_FILTER_FLAG_PERSISTENT = 0x1

FWP_E_FILTER_NOT_FOUND = 0x80320003
FWP_E_PROVIDER_NOT_FOUND = 0x80320005
FWP_E_SUBLAYER_NOT_FOUND = 0x80320007
FWP_E_NOT_FOUND = 0x80320008
FWP_E_ALREADY_EXISTS = 0x80320009
FWP_E_IN_USE = 0x8032000A
ERROR_ACCESS_DENIED = 5

LAYER_ALE_AUTH_CONNECT_V4 = uuid.UUID("c38d57d1-05a7-4c33-904f-7fbceee60e82")
LAYER_ALE_AUTH_CONNECT_V6 = uuid.UUID("4a72393b-319f-44bc-84c3-ba54dcb3b6b4")
LAYER_ALE_AUTH_RECV_ACCEPT_V4 = uuid.UUID("e1cd9fe7-f4b5-4273-96c0-592e487b8650")
LAYER_ALE_AUTH_RECV_ACCEPT_V6 = uuid.UUID("a3b42c97-9f04-4672-b87e-cee9c483257f")

LAYERS = {
    "connect4": LAYER_ALE_AUTH_CONNECT_V4,
    "connect6": LAYER_ALE_AUTH_CONNECT_V6,
    "recv4": LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    "recv6": LAYER_ALE_AUTH_RECV_ACCEPT_V6,
}

COND_IP_REMOTE_ADDRESS = uuid.UUID("b235ae9a-1d64-49b8-a44c-5ff3d9095045")
COND_IP_LOCAL_INTERFACE = uuid.UUID("4cd62a49-59c3-4969-b7f3-bda5d32890a4")
COND_ALE_APP_ID = uuid.UUID("d78e1e87-8644-4ea5-9437-d809ecefc971")
COND_IP_REMOTE_PORT = uuid.UUID("c35a604d-d22b-4e1a-91b4-68f674ee674b")
COND_IP_LOCAL_PORT = uuid.UUID("0c1ba1af-5765-453f-af22-a8f791ac775b")
COND_IP_PROTOCOL = uuid.UUID("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7")
COND_FLAGS = uuid.UUID("632ce23b-5167-435c-86d7-e903684aa80c")

# ---------------------------------------------------------------- structures


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_uint32),
        ("Data2", ctypes.c_uint16),
        ("Data3", ctypes.c_uint16),
        ("Data4", ctypes.c_ubyte * 8),
    ]

    @classmethod
    def from_uuid(cls, u):
        g = cls()
        ctypes.memmove(ctypes.byref(g), u.bytes_le, 16)
        return g

    def to_uuid(self):
        return uuid.UUID(bytes_le=bytes(self))


class FWP_BYTE_BLOB(ctypes.Structure):
    _fields_ = [("size", ctypes.c_uint32), ("data", ctypes.POINTER(ctypes.c_ubyte))]


class FWPM_DISPLAY_DATA0(ctypes.Structure):
    _fields_ = [("name", ctypes.c_wchar_p), ("description", ctypes.c_wchar_p)]


class FWP_V4_ADDR_AND_MASK(ctypes.Structure):
    _fields_ = [("addr", ctypes.c_uint32), ("mask", ctypes.c_uint32)]


class FWP_V6_ADDR_AND_MASK(ctypes.Structure):
    _fields_ = [("addr", ctypes.c_ubyte * 16), ("prefixLength", ctypes.c_ubyte)]


class _FWP_VALUE_U(ctypes.Union):
    _fields_ = [
        ("uint8", ctypes.c_uint8),
        ("uint16", ctypes.c_uint16),
        ("uint32", ctypes.c_uint32),
        ("uint64", ctypes.POINTER(ctypes.c_uint64)),
        ("byteBlob", ctypes.POINTER(FWP_BYTE_BLOB)),
        ("ptr", ctypes.c_void_p),
    ]


class FWP_VALUE0(ctypes.Structure):
    _anonymous_ = ("u",)
    _fields_ = [("type", ctypes.c_uint32), ("u", _FWP_VALUE_U)]


class _FWP_COND_VALUE_U(ctypes.Union):
    _fields_ = [
        ("uint8", ctypes.c_uint8),
        ("uint16", ctypes.c_uint16),
        ("uint32", ctypes.c_uint32),
        ("uint64", ctypes.POINTER(ctypes.c_uint64)),
        ("byteBlob", ctypes.POINTER(FWP_BYTE_BLOB)),
        ("v4AddrMask", ctypes.POINTER(FWP_V4_ADDR_AND_MASK)),
        ("v6AddrMask", ctypes.POINTER(FWP_V6_ADDR_AND_MASK)),
        ("ptr", ctypes.c_void_p),
    ]


class FWP_CONDITION_VALUE0(ctypes.Structure):
    _anonymous_ = ("u",)
    _fields_ = [("type", ctypes.c_uint32), ("u", _FWP_COND_VALUE_U)]


class FWPM_FILTER_CONDITION0(ctypes.Structure):
    _fields_ = [
        ("fieldKey", GUID),
        ("matchType", ctypes.c_uint32),
        ("conditionValue", FWP_CONDITION_VALUE0),
    ]


class _FWPM_ACTION_U(ctypes.Union):
    _fields_ = [("filterType", GUID), ("calloutKey", GUID)]


class FWPM_ACTION0(ctypes.Structure):
    _anonymous_ = ("u",)
    _fields_ = [("type", ctypes.c_uint32), ("u", _FWPM_ACTION_U)]


class _FWPM_FILTER_CTX_U(ctypes.Union):
    _fields_ = [("rawContext", ctypes.c_uint64), ("providerContextKey", GUID)]


class FWPM_FILTER0(ctypes.Structure):
    _anonymous_ = ("ctx",)
    _fields_ = [
        ("filterKey", GUID),
        ("displayData", FWPM_DISPLAY_DATA0),
        ("flags", ctypes.c_uint32),
        ("providerKey", ctypes.POINTER(GUID)),
        ("providerData", FWP_BYTE_BLOB),
        ("layerKey", GUID),
        ("subLayerKey", GUID),
        ("weight", FWP_VALUE0),
        ("numFilterConditions", ctypes.c_uint32),
        ("filterCondition", ctypes.POINTER(FWPM_FILTER_CONDITION0)),
        ("action", FWPM_ACTION0),
        ("ctx", _FWPM_FILTER_CTX_U),
        ("reserved", ctypes.POINTER(GUID)),
        ("filterId", ctypes.c_uint64),
        ("effectiveWeight", FWP_VALUE0),
    ]


class FWPM_PROVIDER0(ctypes.Structure):
    _fields_ = [
        ("providerKey", GUID),
        ("displayData", FWPM_DISPLAY_DATA0),
        ("flags", ctypes.c_uint32),
        ("providerData", FWP_BYTE_BLOB),
        ("serviceName", ctypes.c_wchar_p),
    ]


class FWPM_SUBLAYER0(ctypes.Structure):
    _fields_ = [
        ("subLayerKey", GUID),
        ("displayData", FWPM_DISPLAY_DATA0),
        ("flags", ctypes.c_uint32),
        ("providerKey", ctypes.POINTER(GUID)),
        ("providerData", FWP_BYTE_BLOB),
        ("weight", ctypes.c_uint16),
    ]


# ---------------------------------------------------------------- functions

_dll = None


def _lib():
    global _dll
    if _dll is not None:
        return _dll
    d = ctypes.WinDLL("fwpuclnt.dll")
    H = wt.HANDLE
    sig = {
        "FwpmEngineOpen0": [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(H)],
        "FwpmEngineClose0": [H],
        "FwpmTransactionBegin0": [H, ctypes.c_uint32],
        "FwpmTransactionCommit0": [H],
        "FwpmTransactionAbort0": [H],
        "FwpmProviderAdd0": [H, ctypes.POINTER(FWPM_PROVIDER0), ctypes.c_void_p],
        "FwpmProviderDeleteByKey0": [H, ctypes.POINTER(GUID)],
        "FwpmSubLayerAdd0": [H, ctypes.POINTER(FWPM_SUBLAYER0), ctypes.c_void_p],
        "FwpmSubLayerDeleteByKey0": [H, ctypes.POINTER(GUID)],
        "FwpmFilterAdd0": [H, ctypes.POINTER(FWPM_FILTER0), ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint64)],
        "FwpmFilterDeleteByKey0": [H, ctypes.POINTER(GUID)],
        "FwpmFilterCreateEnumHandle0": [H, ctypes.c_void_p, ctypes.POINTER(H)],
        "FwpmFilterEnum0": [H, H, ctypes.c_uint32,
                            ctypes.POINTER(ctypes.POINTER(ctypes.POINTER(FWPM_FILTER0))),
                            ctypes.POINTER(ctypes.c_uint32)],
        "FwpmFilterDestroyEnumHandle0": [H, H],
        "FwpmFreeMemory0": [ctypes.POINTER(ctypes.c_void_p)],
        "FwpmGetAppIdFromFileName0": [ctypes.c_wchar_p, ctypes.POINTER(ctypes.POINTER(FWP_BYTE_BLOB))],
    }
    for name, args in sig.items():
        f = getattr(d, name)
        f.argtypes = args
        f.restype = ctypes.c_uint32 if name != "FwpmFreeMemory0" else None
    _dll = d
    return d


class WfpError(OSError):
    def __init__(self, func, code):
        self.code = code
        msg = {
            ERROR_ACCESS_DENIED: "нет прав администратора",
            FWP_E_ALREADY_EXISTS: "уже существует",
        }.get(code, "")
        super().__init__(f"{func} вернул 0x{code:08X} {msg}".strip())


def _check(func, code, ok=()):
    if code != 0 and code not in ok:
        raise WfpError(func, code)
    return code


def free(ptr_holder):
    """Free memory WFP allocated (pass a ctypes pointer object)."""
    p = ctypes.c_void_p(ctypes.cast(ptr_holder, ctypes.c_void_p).value)
    if p.value:
        _lib().FwpmFreeMemory0(ctypes.byref(p))


def app_id_blob(path):
    """Returns bytes of the WFP app id for an executable path."""
    out = ctypes.POINTER(FWP_BYTE_BLOB)()
    _check("FwpmGetAppIdFromFileName0", _lib().FwpmGetAppIdFromFileName0(path, ctypes.byref(out)))
    try:
        blob = out.contents
        return bytes(ctypes.string_at(blob.data, blob.size))
    finally:
        free(out)


# ---------------------------------------------------------------- engine

class Engine:
    def __init__(self):
        self.h = wt.HANDLE()
        _check("FwpmEngineOpen0", _lib().FwpmEngineOpen0(None, RPC_C_AUTHN_WINNT, None, None, ctypes.byref(self.h)))
        self._in_txn = False

    def close(self):
        if self.h:
            if self._in_txn:
                self.abort()
            _lib().FwpmEngineClose0(self.h)
            self.h = wt.HANDLE()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # transactions
    def begin(self):
        _check("FwpmTransactionBegin0", _lib().FwpmTransactionBegin0(self.h, 0))
        self._in_txn = True

    def commit(self):
        _check("FwpmTransactionCommit0", _lib().FwpmTransactionCommit0(self.h))
        self._in_txn = False

    def abort(self):
        _lib().FwpmTransactionAbort0(self.h)
        self._in_txn = False

    # provider / sublayer
    def add_provider(self, key, name, desc):
        p = FWPM_PROVIDER0()
        p.providerKey = GUID.from_uuid(key)
        p.displayData.name = name
        p.displayData.description = desc
        p.flags = FWPM_PROVIDER_FLAG_PERSISTENT
        return _check("FwpmProviderAdd0", _lib().FwpmProviderAdd0(self.h, ctypes.byref(p), None),
                      ok=(FWP_E_ALREADY_EXISTS,))

    def add_sublayer(self, key, provider_key, name, desc, weight=0xFFFF):
        pk = GUID.from_uuid(provider_key)
        s = FWPM_SUBLAYER0()
        s.subLayerKey = GUID.from_uuid(key)
        s.displayData.name = name
        s.displayData.description = desc
        s.flags = FWPM_SUBLAYER_FLAG_PERSISTENT
        s.providerKey = ctypes.pointer(pk)
        s.weight = weight
        return _check("FwpmSubLayerAdd0", _lib().FwpmSubLayerAdd0(self.h, ctypes.byref(s), None),
                      ok=(FWP_E_ALREADY_EXISTS,))

    def delete_sublayer(self, key):
        g = GUID.from_uuid(key)
        return _check("FwpmSubLayerDeleteByKey0", _lib().FwpmSubLayerDeleteByKey0(self.h, ctypes.byref(g)),
                      ok=(FWP_E_SUBLAYER_NOT_FOUND, FWP_E_NOT_FOUND))

    def delete_provider(self, key):
        g = GUID.from_uuid(key)
        return _check("FwpmProviderDeleteByKey0", _lib().FwpmProviderDeleteByKey0(self.h, ctypes.byref(g)),
                      ok=(FWP_E_PROVIDER_NOT_FOUND, FWP_E_NOT_FOUND))

    # filters
    def list_filters(self):
        """Yields dicts for every filter in the system (needs rights to enumerate)."""
        eh = wt.HANDLE()
        _check("FwpmFilterCreateEnumHandle0", _lib().FwpmFilterCreateEnumHandle0(self.h, None, ctypes.byref(eh)))
        out = []
        try:
            while True:
                entries = ctypes.POINTER(ctypes.POINTER(FWPM_FILTER0))()
                n = ctypes.c_uint32()
                _check("FwpmFilterEnum0", _lib().FwpmFilterEnum0(self.h, eh, 1000, ctypes.byref(entries), ctypes.byref(n)))
                try:
                    for i in range(n.value):
                        f = entries[i].contents
                        out.append({
                            "key": f.filterKey.to_uuid(),
                            "name": f.displayData.name or "",
                            "provider": f.providerKey.contents.to_uuid() if f.providerKey else None,
                            "layer": f.layerKey.to_uuid(),
                            "sublayer": f.subLayerKey.to_uuid(),
                            "action": f.action.type,
                            "conditions": f.numFilterConditions,
                            "id": f.filterId,
                        })
                finally:
                    free(entries)
                if n.value < 1000:
                    break
        finally:
            _lib().FwpmFilterDestroyEnumHandle0(self.h, eh)
        return out

    def delete_filter(self, key):
        g = GUID.from_uuid(key)
        return _check("FwpmFilterDeleteByKey0", _lib().FwpmFilterDeleteByKey0(self.h, ctypes.byref(g)),
                      ok=(FWP_E_FILTER_NOT_FOUND, FWP_E_NOT_FOUND))

    def add_filter(self, key, name, layer_key, sublayer_key, provider_key, action, weight, conditions):
        """conditions: list of (field_uuid, match_type, value_type, python_value)."""
        keep = []  # objects that must stay alive until FwpmFilterAdd0 returns
        conds = (FWPM_FILTER_CONDITION0 * max(1, len(conditions)))()
        for i, (field, match, vtype, val) in enumerate(conditions):
            c = conds[i]
            c.fieldKey = GUID.from_uuid(field)
            c.matchType = match
            cv = c.conditionValue
            cv.type = vtype
            if vtype == FWP_UINT8:
                cv.uint8 = val
            elif vtype == FWP_UINT16:
                cv.uint16 = val
            elif vtype == FWP_UINT32:
                cv.uint32 = val
            elif vtype == FWP_UINT64:
                v = ctypes.c_uint64(val)
                keep.append(v)
                cv.uint64 = ctypes.pointer(v)
            elif vtype == FWP_BYTE_BLOB_TYPE:
                buf = (ctypes.c_ubyte * len(val)).from_buffer_copy(val)
                blob = FWP_BYTE_BLOB(len(val), ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte)))
                keep += [buf, blob]
                cv.byteBlob = ctypes.pointer(blob)
            elif vtype == FWP_V4_ADDR_MASK:
                am = FWP_V4_ADDR_AND_MASK(val[0], val[1])
                keep.append(am)
                cv.v4AddrMask = ctypes.pointer(am)
            elif vtype == FWP_V6_ADDR_MASK:
                am = FWP_V6_ADDR_AND_MASK()
                ctypes.memmove(am.addr, bytes(val[0]), 16)
                am.prefixLength = val[1]
                keep.append(am)
                cv.v6AddrMask = ctypes.pointer(am)
            else:
                raise ValueError(f"unsupported condition type {vtype}")

        pk = GUID.from_uuid(provider_key)
        f = FWPM_FILTER0()
        f.filterKey = GUID.from_uuid(key)
        f.displayData.name = name
        f.displayData.description = "Universal Kill Switch"
        f.flags = FWPM_FILTER_FLAG_PERSISTENT
        f.providerKey = ctypes.pointer(pk)
        f.layerKey = GUID.from_uuid(layer_key)
        f.subLayerKey = GUID.from_uuid(sublayer_key)
        f.weight.type = FWP_UINT8
        f.weight.uint8 = weight
        f.numFilterConditions = len(conditions)
        f.filterCondition = conds if conditions else None
        f.action.type = action
        fid = ctypes.c_uint64()
        _check(f"FwpmFilterAdd0({name})",
               _lib().FwpmFilterAdd0(self.h, ctypes.byref(f), None, ctypes.byref(fid)))
        return fid.value
