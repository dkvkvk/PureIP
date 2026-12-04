"""统一声明 ctypes 调用签名。"""


def bind(library, name, argtypes, restype):
    function = getattr(library, name)
    function.argtypes = argtypes
    function.restype = restype
    return function
