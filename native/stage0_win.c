#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include "stage0_core.h"
#include "pyo_variant.h"

static int get_bytes(PyObject *object, const char **data, Py_ssize_t *size)
{
    if (!PyBytes_Check(object) ||
        PyBytes_AsStringAndSize(object, (char **)data, size) != 0) {
        return 0;
    }
    return 1;
}

static int get_u32(PyObject *object, unsigned int *value)
{
    unsigned long parsed = PyLong_AsUnsignedLong(object);
    if (PyErr_Occurred() || parsed > 0xffffffffUL) return 0;
    *value = (unsigned int)parsed;
    return 1;
}

static int get_path(PyObject *object, const char **path, PyObject **holder)
{
    PyObject *encoded;
    char *encoded_path;
    Py_ssize_t encoded_size;
    if (!PyUnicode_Check(object)) return 0;
    encoded = PyUnicode_EncodeFSDefault(object);
    if (!encoded || !PyBytes_Check(encoded)) {
        Py_XDECREF(encoded);
        return 0;
    }
    if (PyBytes_AsStringAndSize(encoded, &encoded_path, &encoded_size) != 0 ||
        encoded_size <= 0 || memchr(encoded_path, '\0', (size_t)encoded_size)) {
        Py_DECREF(encoded);
        return 0;
    }
    *path = encoded_path;
    *holder = encoded;
    return 1;
}

static PyObject *stage0_unlock_file(PyObject *self, PyObject *args)
{
    PyObject *source_holder = NULL;
    PyObject *destination_holder = NULL;
    PyObject *source_object, *destination_object;
    const char *source_path, *destination_path;
    const char *nonce, *tag, *token, *marker, *digest;
    Py_ssize_t nonce_size, tag_size, token_size, marker_size, digest_size;
    unsigned long long offset, cipher_size;
    unsigned int target, profile, variant;
    int result;
    (void)self;
    if (PyTuple_Size(args) != 12 ||
        !(source_object = PyTuple_GetItem(args, 0)) ||
        !get_path(source_object, &source_path, &source_holder) ||
        !PyLong_Check(PyTuple_GetItem(args, 1)) ||
        !PyLong_Check(PyTuple_GetItem(args, 2)) ||
        (offset = PyLong_AsUnsignedLongLong(PyTuple_GetItem(args, 1)),
         cipher_size = PyLong_AsUnsignedLongLong(PyTuple_GetItem(args, 2)),
         PyErr_Occurred()) ||
        !(destination_object = PyTuple_GetItem(args, 3)) ||
        !get_path(destination_object, &destination_path, &destination_holder) ||
        !get_bytes(PyTuple_GetItem(args, 4), &nonce, &nonce_size) ||
        !get_bytes(PyTuple_GetItem(args, 5), &tag, &tag_size) ||
        !get_bytes(PyTuple_GetItem(args, 6), &token, &token_size) ||
        !get_bytes(PyTuple_GetItem(args, 7), &marker, &marker_size) ||
        !get_u32(PyTuple_GetItem(args, 8), &target) ||
        !get_u32(PyTuple_GetItem(args, 9), &profile) ||
        !get_u32(PyTuple_GetItem(args, 10), &variant) ||
        !get_bytes(PyTuple_GetItem(args, 11), &digest, &digest_size) ||
        nonce_size != 24 || tag_size != 16 || token_size != 32 ||
        marker_size != 16 || digest_size != 32 || target > 255u ||
        profile > 255u || offset > UINT64_MAX || cipher_size > UINT64_MAX) {
        PyErr_Clear();
        Py_XDECREF(source_holder);
        Py_XDECREF(destination_holder);
        PyErr_SetNone(PyExc_RuntimeError);
        return NULL;
    }
    result = pyo_stage0_unlock_file(
        source_path, (uint64_t)offset, (uint64_t)cipher_size,
        destination_path, (const uint8_t *)nonce, (const uint8_t *)tag,
        (const uint8_t *)token, (uint8_t)target, (uint8_t)profile,
        (const uint8_t *)marker, (uint32_t)variant,
        (const uint8_t *)digest
    );
    Py_XDECREF(source_holder);
    Py_XDECREF(destination_holder);
    if (result != 0) {
        PyErr_SetNone(PyExc_RuntimeError);
        return NULL;
    }
    Py_RETURN_NONE;
}

static PyObject *stage0_variant(PyObject *self, PyObject *ignored)
{
    (void)self;
    (void)ignored;
    return PyLong_FromUnsignedLong(pyo_stage0_variant_word());
}

static PyObject *stage0_abi(PyObject *self, PyObject *ignored)
{
    (void)self;
    (void)ignored;
    return PyLong_FromUnsignedLong(pyo_stage0_abi_version());
}

static PyMethodDef stage0_methods[] = {
    {"unlock_file", stage0_unlock_file, METH_VARARGS, NULL},
    {"variant", stage0_variant, METH_NOARGS, NULL},
    {"abi", stage0_abi, METH_NOARGS, NULL},
    {NULL, NULL, 0, NULL},
};

static struct PyModuleDef stage0_module = {
    PyModuleDef_HEAD_INIT, "pyo_gate", NULL, -1, stage0_methods,
    NULL, NULL, NULL, NULL,
};

PyMODINIT_FUNC PyInit_pyo_gate(void)
{
    return PyModule_Create(&stage0_module);
}
