/* CPython object-boundary integrity backend.
 *
 * The code intentionally uses only the stable public C API.  It does not
 * inspect frames, private interpreter state, native code pages, GOT/PLT, or
 * dynamic linker state.  Those checks are outside this module by design.
 */
#include "pyo_python_boundary.h"
#include "pyo_sha256.h"

#include <string.h>

#define PYO_BOUNDARY_SCHEMA "android-python-native-boundary-v1"

static void pyo_hex(const unsigned char digest[32], char out[65])
{
    static const char digits[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < 32u; ++i) {
        out[i * 2u] = digits[(digest[i] >> 4) & 0xfu];
        out[i * 2u + 1u] = digits[digest[i] & 0xfu];
    }
    out[64] = '\0';
}

static int pyo_hash_bytes(const unsigned char *data, Py_ssize_t size,
                          char out[65])
{
    unsigned char digest[32];
    if (!data || size < 0) return 0;
    pyo_sha256_bytes(data, (size_t)size, digest);
    pyo_hex(digest, out);
    memset(digest, 0, sizeof(digest));
    return 1;
}

static int pyo_hash_text(const char *text, char out[65])
{
    if (!text) return 0;
    return pyo_hash_bytes((const unsigned char *)text,
                          (Py_ssize_t)strlen(text), out);
}

static int pyo_hash_unicode(PyObject *object, pyo_sha256_state *state)
{
    const char *text;
    Py_ssize_t size;
    if (!object || !state) return 0;
    text = PyUnicode_AsUTF8AndSize(object, &size);
    if (!text) {
        PyErr_Clear();
        return 0;
    }
    pyo_sha256_update(state, (const unsigned char *)text, (size_t)size);
    pyo_sha256_update(state, (const unsigned char *)"\0", 1u);
    return 1;
}

static int pyo_dict_set_string(PyObject *dict, const char *key,
                               const char *value)
{
    PyObject *item;
    if (!dict || !key || !value) return 0;
    item = PyUnicode_FromString(value);
    if (!item) return 0;
    if (PyDict_SetItemString(dict, key, item) < 0) {
        Py_DECREF(item);
        return 0;
    }
    Py_DECREF(item);
    return 1;
}

static int pyo_dict_set_u64(PyObject *dict, const char *key,
                            unsigned long long value)
{
    PyObject *item;
    if (!dict || !key) return 0;
    item = PyLong_FromUnsignedLongLong(value);
    if (!item) return 0;
    if (PyDict_SetItemString(dict, key, item) < 0) {
        Py_DECREF(item);
        return 0;
    }
    Py_DECREF(item);
    return 1;
}

static int pyo_code_digest(PyObject *function, char out[65])
{
    PyObject *code = NULL;
    PyObject *bytecode = NULL;
    PyObject *names = NULL;
    PyObject *consts = NULL;
    PyObject *value = NULL;
    PyObject *names_text = NULL;
    pyo_sha256_state state;
    unsigned char digest[32];
    unsigned long long number;
    int ok = 0;

    if (!PyFunction_Check(function)) return pyo_hash_text("<not-function>", out);
    code = PyFunction_GetCode(function);
    if (!code) return pyo_hash_text("<missing-code>", out);
    bytecode = PyObject_GetAttrString(code, "co_code");
    names = PyObject_GetAttrString(code, "co_names");
    consts = PyObject_GetAttrString(code, "co_consts");
    if (!bytecode || !names || !consts) goto done;
    pyo_sha256_init(&state);
    pyo_sha256_update(&state, (const unsigned char *)"pyo-code-v1\0", 12u);
    if (!PyBytes_Check(bytecode)) goto done;
    pyo_sha256_update(&state, (const unsigned char *)PyBytes_AS_STRING(bytecode),
                      (size_t)PyBytes_GET_SIZE(bytecode));
    value = PyObject_GetAttrString(code, "co_argcount");
    number = value ? PyLong_AsUnsignedLongLong(value) : 0u;
    if (PyErr_Occurred()) { PyErr_Clear(); number = 0u; }
    pyo_sha256_update(&state, (const unsigned char *)&number, sizeof(number));
    Py_XDECREF(value); value = NULL;
    value = PyObject_GetAttrString(code, "co_kwonlyargcount");
    number = value ? PyLong_AsUnsignedLongLong(value) : 0u;
    if (PyErr_Occurred()) { PyErr_Clear(); number = 0u; }
    pyo_sha256_update(&state, (const unsigned char *)&number, sizeof(number));
    pyo_sha256_update(&state, (const unsigned char *)"names\0", 6u);
    names_text = PyObject_Str(names);
    if (!names_text || !pyo_hash_unicode(names_text, &state)) goto done;
    pyo_sha256_update(&state, (const unsigned char *)"const-count\0", 12u);
    number = (unsigned long long)PyTuple_Size(consts);
    pyo_sha256_update(&state, (const unsigned char *)&number, sizeof(number));
    pyo_sha256_final(&state, digest);
    pyo_hex(digest, out);
    memset(digest, 0, sizeof(digest));
    ok = 1;
done:
    if (!ok) PyErr_Clear();
    Py_XDECREF(code);
    Py_XDECREF(bytecode);
    Py_XDECREF(names);
    Py_XDECREF(consts);
    Py_XDECREF(value);
    Py_XDECREF(names_text);
    return ok;
}

static int pyo_object_digest(PyObject *object, char out[65])
{
    PyObject *module = NULL;
    PyObject *qualname = NULL;
    PyObject *typ = NULL;
    PyObject *type_name = NULL;
    pyo_sha256_state state;
    unsigned char digest[32];
    int ok = 0;

    if (!object) return pyo_hash_text("<missing>", out);
    typ = (PyObject *)Py_TYPE(object);
    type_name = PyObject_GetAttrString(typ, "__qualname__");
    module = PyObject_GetAttrString(typ, "__module__");
    qualname = PyObject_GetAttrString(object, "__qualname__");
    if (!type_name || !module) goto done;
    if (!qualname) {
        PyErr_Clear();
        qualname = PyUnicode_FromString("");
        if (!qualname) goto done;
    }
    pyo_sha256_init(&state);
    pyo_sha256_update(&state, (const unsigned char *)"pyo-object-v1\0", 15u);
    if (!pyo_hash_unicode(type_name, &state) ||
        !pyo_hash_unicode(module, &state) ||
        !pyo_hash_unicode(qualname, &state)) goto done;
    pyo_sha256_final(&state, digest);
    pyo_hex(digest, out);
    memset(digest, 0, sizeof(digest));
    ok = 1;
done:
    if (!ok) PyErr_Clear();
    Py_XDECREF(module);
    Py_XDECREF(qualname);
    Py_XDECREF(type_name);
    return ok;
}

static PyObject *pyo_resolve_path(const char *path)
{
    const char *dot;
    PyObject *root = NULL;
    PyObject *next = NULL;
    char head[128];
    size_t length;

    if (!path || !path[0]) return NULL;
    dot = strchr(path, '.');
    length = dot ? (size_t)(dot - path) : strlen(path);
    if (!path || length == 0u || length >= sizeof(head)) return NULL;
    memcpy(head, path, length);
    head[length] = '\0';
    if (strcmp(head, "sys") == 0) root = PyImport_ImportModule("sys");
    else if (strcmp(head, "builtins") == 0) {
        root = PyEval_GetBuiltins();
        Py_XINCREF(root);
    }
    else if (strcmp(head, "marshal") == 0) root = PyImport_ImportModule("marshal");
    else if (strcmp(head, "threading") == 0) root = PyImport_ImportModule("threading");
    else if (strcmp(head, "importlib") == 0) root = PyImport_ImportModule("importlib");
    else if (strcmp(head, "ctypes") == 0) root = PyImport_ImportModule("ctypes");
    else if (strcmp(head, "requests") == 0) root = PyImport_ImportModule("requests");
    else if (strcmp(head, "httpx") == 0) root = PyImport_ImportModule("httpx");
    else if (strcmp(head, "urllib") == 0) root = PyImport_ImportModule("urllib");
    else if (strcmp(head, "socket") == 0) root = PyImport_ImportModule("socket");
    else if (strcmp(head, "ssl") == 0) root = PyImport_ImportModule("ssl");
    else return NULL;
    if (!root) return NULL;
    while (dot && dot[1]) {
        const char *next_dot = strchr(dot + 1, '.');
        length = next_dot ? (size_t)(next_dot - dot - 1u) : strlen(dot + 1);
        if (length == 0u || length >= sizeof(head)) goto fail;
        memcpy(head, dot + 1, length);
        head[length] = '\0';
        next = PyObject_GetAttrString(root, head);
        Py_DECREF(root);
        root = next;
        next = NULL;
        if (!root) goto fail;
        dot = next_dot;
    }
    return root;
fail:
    Py_XDECREF(root);
    Py_XDECREF(next);
    PyErr_Clear();
    return NULL;
}

static PyObject *pyo_snapshot_one(const char *path)
{
    PyObject *object = pyo_resolve_path(path);
    PyObject *entry = NULL;
    char boundary_id[65];
    char object_digest[65];
    char code_digest[65];
    if (!object) return NULL;
    entry = PyDict_New();
    if (!entry || !pyo_hash_text(path, boundary_id) ||
        !pyo_object_digest(object, object_digest) ||
        !pyo_code_digest(object, code_digest)) {
        Py_XDECREF(entry);
        Py_DECREF(object);
        return NULL;
    }
    if (!pyo_dict_set_string(entry, "boundary_id", boundary_id) ||
        !pyo_dict_set_string(entry, "object_digest", object_digest) ||
        !pyo_dict_set_string(entry, "code_digest", code_digest) ||
        !pyo_dict_set_u64(entry, "is_function", PyFunction_Check(object) ? 1u : 0u)) {
        Py_DECREF(entry);
        Py_DECREF(object);
        return NULL;
    }
    Py_DECREF(object);
    return entry;
}

static PyObject *pyo_paths_from_args(PyObject *args, PyObject *kwargs)
{
    PyObject *paths = NULL;
    static char *keywords[] = {"paths", NULL};
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "|O:snapshot", keywords, &paths)) {
        return NULL;
    }
    if (!paths) {
        paths = Py_BuildValue("(ssssssssssssssssssssssss)",
            "sys.meta_path", "sys.path_hooks", "builtins.__import__",
            "builtins.compile", "builtins.exec", "builtins.eval",
            "marshal.loads", "marshal.load", "ctypes.CDLL", "ctypes.PyDLL",
            "ctypes.cdll.LoadLibrary", "sys.gettrace", "sys.getprofile",
            "threading.gettrace", "threading.getprofile",
            "requests.Session.request", "requests.Session.send",
            "httpx.Client.send", "urllib.request.urlopen",
            "socket.socket.connect", "socket.socket.send",
            "socket.socket.recv", "ssl.SSLContext.wrap_socket",
            "ssl.SSLContext.do_handshake");
    } else Py_INCREF(paths);
    return paths;
}

PyObject *pyo_python_boundary_snapshot(PyObject *module, PyObject *args,
                                       PyObject *kwargs)
{
    PyObject *paths = NULL, *iterator = NULL, *item = NULL, *entries = NULL;
    PyObject *path_list = NULL;
    PyObject *result = NULL;
    unsigned long long missing = 0u;
    (void)module;
    paths = pyo_paths_from_args(args, kwargs);
    if (!paths) return NULL;
    iterator = PyObject_GetIter(paths);
    path_list = PySequence_List(paths);
    entries = PyList_New(0);
    Py_DECREF(paths);
    if (!iterator || !path_list || !entries) goto fail;
    while ((item = PyIter_Next(iterator)) != NULL) {
        const char *path = PyUnicode_Check(item) ? PyUnicode_AsUTF8(item) : NULL;
        PyObject *entry = path ? pyo_snapshot_one(path) : NULL;
        Py_DECREF(item);
        if (!entry) {
            PyErr_Clear();
            missing += 1u;
            continue;
        }
        if (PyList_Append(entries, entry) < 0) {
            Py_XDECREF(entry);
            goto fail;
        }
        Py_DECREF(entry);
    }
    if (PyErr_Occurred()) goto fail;
    result = PyDict_New();
    if (!result) goto fail;
    if (!pyo_dict_set_string(result, "schema", PYO_BOUNDARY_SCHEMA) ||
        !pyo_dict_set_u64(result, "missing", missing)) goto fail;
    if (PyDict_SetItemString(result, "paths", path_list) < 0) goto fail;
    if (PyDict_SetItemString(result, "entries", entries) < 0) goto fail;
    Py_DECREF(path_list);
    Py_DECREF(entries);
    Py_DECREF(iterator);
    return result;
fail:
    Py_XDECREF(entries);
    Py_XDECREF(iterator);
    Py_XDECREF(path_list);
    Py_XDECREF(result);
    PyErr_Clear();
    PyErr_SetString(PyExc_RuntimeError, "native Python boundary snapshot failed");
    return NULL;
}

PyObject *pyo_python_boundary_verify(PyObject *module, PyObject *args,
                                     PyObject *kwargs)
{
    PyObject *baseline = NULL;
    PyObject *current = NULL;
    PyObject *expected_entries = NULL;
    PyObject *actual_entries = NULL;
    PyObject *item = NULL;
    PyObject *iterator = NULL;
    PyObject *result = NULL;
    PyObject *expected_id = NULL;
    PyObject *expected_object = NULL;
    PyObject *expected_code = NULL;
    PyObject *actual_entry = NULL;
    PyObject *actual_object = NULL;
    PyObject *actual_code = NULL;
    PyObject *actual_id = NULL;
    PyObject *paths = NULL;
    PyObject *snapshot_args = NULL;
    Py_ssize_t position = 0;
    unsigned long long drifted = 0u;
    unsigned long long extra = 0u;
    Py_ssize_t expected_count;
    Py_ssize_t actual_count;
    (void)module;
    static char *keywords[] = {"baseline", "paths", NULL};
    if (!PyArg_ParseTupleAndKeywords(args, kwargs, "O|O:verify", keywords,
                                     &baseline, &paths)) return NULL;
    if (paths == Py_None) paths = NULL;
    if (!paths) {
        paths = PyMapping_GetItemString(baseline, "paths");
        if (!paths) {
            PyErr_Clear();
        }
    } else {
        Py_INCREF(paths);
    }
    snapshot_args = PyTuple_Pack(0);
    if (!snapshot_args) goto verify_fail;
    {
        PyObject *snapshot_kwargs = PyDict_New();
        if (!snapshot_kwargs || (paths && PyDict_SetItemString(snapshot_kwargs, "paths", paths) < 0)) {
            Py_XDECREF(snapshot_kwargs);
            goto verify_fail;
        }
        current = pyo_python_boundary_snapshot(NULL, snapshot_args, snapshot_kwargs);
        Py_DECREF(snapshot_kwargs);
    }
    Py_DECREF(snapshot_args);
    snapshot_args = NULL;
    Py_DECREF(paths);
    paths = NULL;
    if (!current) return NULL;
    expected_entries = PyMapping_GetItemString(baseline, "entries");
    actual_entries = PyMapping_GetItemString(current, "entries");
    if (!expected_entries || !actual_entries) goto verify_fail;
    if (!PyList_Check(expected_entries) || !PyList_Check(actual_entries)) goto verify_fail;
    expected_count = PyList_GET_SIZE(expected_entries);
    actual_count = PyList_GET_SIZE(actual_entries);
    iterator = PyObject_GetIter(expected_entries);
    if (!iterator) goto verify_fail;
    while ((item = PyIter_Next(iterator)) != NULL) {
        expected_id = PyMapping_GetItemString(item, "boundary_id");
        expected_object = PyMapping_GetItemString(item, "object_digest");
        expected_code = PyMapping_GetItemString(item, "code_digest");
        actual_entry = NULL;
        if (expected_id && PyList_Check(actual_entries)) {
            Py_ssize_t i;
            for (i = 0; i < PyList_GET_SIZE(actual_entries); ++i) {
                PyObject *candidate = PyList_GET_ITEM(actual_entries, i);
                actual_id = PyMapping_GetItemString(candidate, "boundary_id");
                if (actual_id && PyObject_RichCompareBool(actual_id, expected_id, Py_EQ) == 1) {
                    actual_entry = candidate;
                    Py_DECREF(actual_id);
                    actual_id = NULL;
                    break;
                }
                Py_XDECREF(actual_id);
                actual_id = NULL;
            }
        }
        if (!actual_entry) {
            drifted += 1u;
        } else {
            actual_object = PyMapping_GetItemString(actual_entry, "object_digest");
            actual_code = PyMapping_GetItemString(actual_entry, "code_digest");
            if (!actual_object || !actual_code ||
                !expected_object || !expected_code ||
                PyObject_RichCompareBool(expected_object, actual_object, Py_NE) == 1 ||
                PyObject_RichCompareBool(expected_code, actual_code, Py_NE) == 1) {
                drifted += 1u;
            }
        }
        Py_DECREF(item);
        Py_XDECREF(expected_id); Py_XDECREF(expected_object); Py_XDECREF(expected_code);
        Py_XDECREF(actual_object); Py_XDECREF(actual_code);
        expected_id = expected_object = expected_code = NULL;
        actual_object = actual_code = NULL;
        position += 1;
    }
    if (PyErr_Occurred()) goto verify_fail;
    if (actual_count > expected_count) {
        Py_ssize_t i;
        for (i = 0; i < actual_count; ++i) {
            PyObject *candidate = PyList_GET_ITEM(actual_entries, i);
            PyObject *candidate_id = PyMapping_GetItemString(candidate, "boundary_id");
            int found = 0;
            Py_ssize_t j;
            if (!candidate_id) { PyErr_Clear(); continue; }
            for (j = 0; j < expected_count; ++j) {
                PyObject *expected = PyList_GET_ITEM(expected_entries, j);
                PyObject *expected_key = PyMapping_GetItemString(expected, "boundary_id");
                if (expected_key) {
                    int equal = PyObject_RichCompareBool(expected_key, candidate_id, Py_EQ);
                    Py_DECREF(expected_key);
                    if (equal < 0) { Py_DECREF(candidate_id); goto verify_fail; }
                    if (equal == 1) { found = 1; break; }
                } else {
                    PyErr_Clear();
                }
            }
            Py_DECREF(candidate_id);
            if (!found) extra += 1u;
        }
    }
    drifted += extra;
    result = PyDict_New();
    if (!result) goto verify_fail;
    pyo_dict_set_string(result, "schema", PYO_BOUNDARY_SCHEMA);
    pyo_dict_set_u64(result, "checked", (unsigned long long)position);
    pyo_dict_set_u64(result, "drifted", drifted);
    pyo_dict_set_u64(result, "extra", extra);
    pyo_dict_set_u64(result, "ok", drifted == 0u ? 1u : 0u);
    Py_DECREF(expected_entries); Py_DECREF(actual_entries); Py_DECREF(iterator); Py_DECREF(current);
    return result;
verify_fail:
    Py_XDECREF(expected_entries); Py_XDECREF(actual_entries); Py_XDECREF(iterator);
    Py_XDECREF(current); Py_XDECREF(expected_id); Py_XDECREF(expected_object);
    Py_XDECREF(expected_code); Py_XDECREF(actual_id); Py_XDECREF(actual_object);
    Py_XDECREF(actual_code);
    Py_XDECREF(paths);
    Py_XDECREF(snapshot_args);
    PyErr_Clear();
    PyErr_SetString(PyExc_RuntimeError, "native Python boundary verification failed");
    return NULL;
}

static PyMethodDef pyo_methods[] = {
    {"snapshot", (PyCFunction)pyo_python_boundary_snapshot, METH_VARARGS | METH_KEYWORDS,
     "Create an anonymous CPython boundary snapshot."},
    {"verify", (PyCFunction)pyo_python_boundary_verify, METH_VARARGS | METH_KEYWORDS,
     "Verify a trusted boundary snapshot."},
    {NULL, NULL, 0, NULL}
};

static struct PyModuleDef pyo_module = {
    PyModuleDef_HEAD_INIT, "_pyo_pyboundary", NULL, -1, pyo_methods,
    NULL, NULL, NULL, NULL
};

PyMODINIT_FUNC PyInit__pyo_pyboundary(void)
{
    return PyModule_Create(&pyo_module);
}
