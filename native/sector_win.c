#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include "sector_core.h"
#include "pyo_variant.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifndef PYO_VARIANT_WORD
#define PYO_VARIANT_WORD 0u
#endif

#define PYO_READER_CAPSULE "pyo.sector.reader.v3"
#define PYO_IR_MAX_ARGUMENTS 32u
#define PYO_IR_MAX_VALUE ((size_t)1024u * 1024u)
#define PYO_IR_MAX_BLOB ((size_t)8u * 1024u * 1024u)

struct pyo_encoded_argument {
    uint8_t tag;
    const char *data;
    size_t size;
    int64_t integer;
    PyObject *holder;
};

static int get_bytes(PyObject *object, const char **data, Py_ssize_t *size);

static void put_u16(uint8_t out[2], uint16_t value)
{
    out[0] = (uint8_t)(value >> 8);
    out[1] = (uint8_t)value;
}

static void put_u32(uint8_t out[4], uint32_t value)
{
    out[0] = (uint8_t)(value >> 24);
    out[1] = (uint8_t)(value >> 16);
    out[2] = (uint8_t)(value >> 8);
    out[3] = (uint8_t)value;
}

static void put_u64(uint8_t out[8], uint64_t value)
{
    unsigned int index;
    for (index = 0u; index < 8u; ++index) {
        out[index] = (uint8_t)(value >> (56u - index * 8u));
    }
}

static uint16_t get_be16(const uint8_t *data)
{
    return (uint16_t)((uint16_t)data[0] << 8 | data[1]);
}

static uint32_t get_be32(const uint8_t *data)
{
    return ((uint32_t)data[0] << 24) | ((uint32_t)data[1] << 16) |
           ((uint32_t)data[2] << 8) | (uint32_t)data[3];
}

static uint64_t get_be64(const uint8_t *data)
{
    uint64_t value = 0u;
    unsigned int index;
    for (index = 0u; index < 8u; ++index) {
        value = (value << 8) | data[index];
    }
    return value;
}

static PyObject *runtime_error(void)
{
    PyErr_Clear();
    PyErr_SetNone(PyExc_RuntimeError);
    return NULL;
}

static int exact_type(PyObject *object, PyTypeObject *expected)
{
    PyObject *actual;
    int equal;
    if (!object || !expected) return 0;
    actual = PyObject_Type(object);
    if (!actual) return 0;
    equal = actual == (PyObject *)expected;
    Py_DECREF(actual);
    return equal;
}

static void clear_encoded_arguments(
    struct pyo_encoded_argument *values, size_t count)
{
    size_t index;
    if (!values) return;
    for (index = 0u; index < count; ++index) {
        Py_XDECREF(values[index].holder);
    }
    memset(values, 0, count * sizeof(*values));
    free(values);
}

static int encode_arguments_v1(
    PyObject *tuple, uint8_t **output_out, size_t *output_size_out)
{
    struct pyo_encoded_argument *values = NULL;
    Py_ssize_t count;
    Py_ssize_t index;
    size_t total = 12u;
    uint8_t *output = NULL;
    uint8_t *cursor;
    int ok = 0;
    if (!tuple || !output_out || !output_size_out ||
        !exact_type(tuple, &PyTuple_Type)) return 0;
    *output_out = NULL;
    *output_size_out = 0u;
    count = PyTuple_Size(tuple);
    if (count < 0 || count > (Py_ssize_t)PYO_IR_MAX_ARGUMENTS) return 0;
    values = (struct pyo_encoded_argument *)calloc(
        count ? (size_t)count : 1u, sizeof(*values));
    if (!values) return 0;
    for (index = 0; index < count; ++index) {
        PyObject *value = PyTuple_GetItem(tuple, index);
        struct pyo_encoded_argument *encoded = &values[index];
        Py_ssize_t data_size = 0;
        if (!value) goto done;
        if (exact_type(value, &PyBool_Type)) {
            encoded->tag = 1u;
            encoded->integer = value == Py_True ? 1 : 0;
            encoded->size = 1u;
        } else if (exact_type(value, &PyLong_Type)) {
            long long integer = PyLong_AsLongLong(value);
            if (PyErr_Occurred()) goto done;
            encoded->tag = 2u;
            encoded->integer = (int64_t)integer;
            encoded->size = 8u;
        } else if (exact_type(value, &PyUnicode_Type)) {
            encoded->holder = PyUnicode_AsEncodedString(value, "utf-8", "strict");
            if (!encoded->holder || !get_bytes(
                    encoded->holder, &encoded->data, &data_size) ||
                data_size < 0 || (size_t)data_size > PYO_IR_MAX_VALUE) goto done;
            encoded->tag = 3u;
            encoded->size = (size_t)data_size;
        } else if (exact_type(value, &PyBytes_Type)) {
            if (!get_bytes(value, &encoded->data, &data_size) ||
                data_size < 0 || (size_t)data_size > PYO_IR_MAX_VALUE) goto done;
            encoded->tag = 4u;
            encoded->size = (size_t)data_size;
        } else {
            goto done;
        }
        if (encoded->size > SIZE_MAX - total - 8u) goto done;
        total += 8u + encoded->size;
        if (total > PYO_IR_MAX_BLOB) goto done;
    }
    output = (uint8_t *)calloc(total ? total : 1u, 1u);
    if (!output) goto done;
    memcpy(output, "PYOARG1\0", 8u);
    put_u16(output + 8u, 1u);
    put_u16(output + 10u, (uint16_t)count);
    cursor = output + 12u;
    for (index = 0; index < count; ++index) {
        const struct pyo_encoded_argument *encoded = &values[index];
        *cursor++ = encoded->tag;
        memset(cursor, 0, 3u);
        cursor += 3u;
        put_u32(cursor, (uint32_t)encoded->size);
        cursor += 4u;
        if (encoded->tag == 1u) {
            *cursor++ = encoded->integer ? 1u : 0u;
        } else if (encoded->tag == 2u) {
            put_u64(cursor, (uint64_t)encoded->integer);
            cursor += 8u;
        } else if (encoded->size) {
            memcpy(cursor, encoded->data, encoded->size);
            cursor += encoded->size;
        }
    }
    if ((size_t)(cursor - output) != total) goto done;
    *output_out = output;
    *output_size_out = total;
    output = NULL;
    ok = 1;

done:
    if (output) {
        memset(output, 0, total);
        free(output);
    }
    clear_encoded_arguments(values, count > 0 ? (size_t)count : 0u);
    return ok;
}

static int encode_bigint_payload(
    PyObject *value, const char **data_out, size_t *size_out,
    PyObject **holder_out)
{
    PyObject *zero = NULL;
    PyObject *negative = NULL;
    PyObject *magnitude = NULL;
    PyObject *bit_length = NULL;
    PyObject *magnitude_bytes = NULL;
    PyObject *payload = NULL;
    Py_ssize_t bit_count;
    Py_ssize_t magnitude_size;
    Py_ssize_t magnitude_bytes_size;
    int is_negative;
    int truth;
    char *payload_data;
    const char *magnitude_data;

    if (!value || !data_out || !size_out || !holder_out ||
        !exact_type(value, &PyLong_Type)) {
        return 0;
    }
    *data_out = NULL;
    *size_out = 0u;
    *holder_out = NULL;

    truth = PyObject_IsTrue(value);
    if (truth < 0) return 0;
    if (!truth) {
        /* v2 signed-magnitude always has a sign byte and one magnitude
           byte.  Keep zero canonical and byte-identical to the IR executor:
           sign=0, magnitude=0. */
        payload = PyBytes_FromStringAndSize("\0\0", 2);
        if (!payload) return 0;
        *holder_out = payload;
        *data_out = PyBytes_AsString(payload);
        if (!*data_out) {
            Py_DECREF(payload);
            *holder_out = NULL;
            return 0;
        }
        *size_out = 2u;
        return 1;
    }

    zero = PyLong_FromLong(0L);
    if (!zero) goto done;
    negative = PyObject_RichCompare(value, zero, Py_LT);
    if (!negative) goto done;
    is_negative = PyObject_IsTrue(negative);
    if (is_negative < 0) goto done;
    magnitude = PyNumber_Absolute(value);
    if (!magnitude) goto done;
    bit_length = PyObject_CallMethod(magnitude, "bit_length", NULL);
    if (!bit_length) goto done;
    bit_count = PyLong_AsSsize_t(bit_length);
    if (PyErr_Occurred() || bit_count <= 0) goto done;
    magnitude_size = (bit_count + 7) / 8;
    if (magnitude_size <= 0 || (size_t)magnitude_size > PYO_IR_MAX_VALUE - 1u) {
        goto done;
    }
    /* ``signed`` is keyword-only on supported CPython versions; its default
       is False, which is exactly what an absolute magnitude requires. */
    magnitude_bytes = PyObject_CallMethod(
        magnitude, "to_bytes", "ns", magnitude_size, "big");
    if (!magnitude_bytes ||
        !get_bytes(magnitude_bytes, &magnitude_data, &magnitude_bytes_size) ||
        magnitude_bytes_size != magnitude_size) {
        goto done;
    }
    payload = PyBytes_FromStringAndSize(NULL, magnitude_size + 1);
    if (!payload) goto done;
    payload_data = PyBytes_AsString(payload);
    if (!payload_data) goto done;
    payload_data[0] = (char)(is_negative ? 1u : 0u);
    memcpy(payload_data + 1, magnitude_data, (size_t)magnitude_size);
    *holder_out = payload;
    *data_out = payload_data;
    *size_out = (size_t)magnitude_size + 1u;
    payload = NULL;

done:
    Py_XDECREF(zero);
    Py_XDECREF(negative);
    Py_XDECREF(magnitude);
    Py_XDECREF(bit_length);
    Py_XDECREF(magnitude_bytes);
    Py_XDECREF(payload);
    return *holder_out != NULL;
}

static int encode_arguments_v2(
    PyObject *tuple, uint8_t **output_out, size_t *output_size_out)
{
    struct pyo_encoded_argument *values = NULL;
    Py_ssize_t count;
    Py_ssize_t index;
    size_t total = 12u;
    uint8_t *output = NULL;
    uint8_t *cursor;
    int ok = 0;
    if (!tuple || !output_out || !output_size_out ||
        !exact_type(tuple, &PyTuple_Type)) return 0;
    *output_out = NULL;
    *output_size_out = 0u;
    count = PyTuple_Size(tuple);
    if (count < 0 || count > (Py_ssize_t)PYO_IR_MAX_ARGUMENTS) return 0;
    values = (struct pyo_encoded_argument *)calloc(
        count ? (size_t)count : 1u, sizeof(*values));
    if (!values) return 0;
    for (index = 0; index < count; ++index) {
        PyObject *value = PyTuple_GetItem(tuple, index);
        struct pyo_encoded_argument *encoded = &values[index];
        Py_ssize_t data_size = 0;
        if (!value) goto done;
        if (exact_type(value, &PyBool_Type)) {
            encoded->tag = 1u;
            encoded->integer = value == Py_True ? 1 : 0;
            encoded->size = 1u;
        } else if (exact_type(value, &PyLong_Type)) {
            encoded->tag = 2u;
            if (!encode_bigint_payload(
                    value, &encoded->data, &encoded->size, &encoded->holder)) {
                goto done;
            }
        } else if (exact_type(value, &PyUnicode_Type)) {
            encoded->holder = PyUnicode_AsEncodedString(value, "utf-8", "strict");
            if (!encoded->holder || !get_bytes(
                    encoded->holder, &encoded->data, &data_size) ||
                data_size < 0 || (size_t)data_size > PYO_IR_MAX_VALUE) goto done;
            encoded->tag = 3u;
            encoded->size = (size_t)data_size;
        } else if (exact_type(value, &PyBytes_Type)) {
            if (!get_bytes(value, &encoded->data, &data_size) ||
                data_size < 0 || (size_t)data_size > PYO_IR_MAX_VALUE) goto done;
            encoded->tag = 4u;
            encoded->size = (size_t)data_size;
        } else {
            goto done;
        }
        if (encoded->size > SIZE_MAX - total - 8u) goto done;
        total += 8u + encoded->size;
        if (total > PYO_IR_MAX_BLOB) goto done;
    }
    output = (uint8_t *)calloc(total ? total : 1u, 1u);
    if (!output) goto done;
    memcpy(output, "PYOARG2\0", 8u);
    put_u16(output + 8u, 2u);
    put_u16(output + 10u, (uint16_t)count);
    cursor = output + 12u;
    for (index = 0; index < count; ++index) {
        const struct pyo_encoded_argument *encoded = &values[index];
        *cursor++ = encoded->tag;
        memset(cursor, 0, 3u);
        cursor += 3u;
        put_u32(cursor, (uint32_t)encoded->size);
        cursor += 4u;
        if (encoded->tag == 1u) {
            *cursor++ = encoded->integer ? 1u : 0u;
        } else if (encoded->size) {
            memcpy(cursor, encoded->data, encoded->size);
            cursor += encoded->size;
        }
    }
    if ((size_t)(cursor - output) != total) goto done;
    *output_out = output;
    *output_size_out = total;
    output = NULL;
    ok = 1;

done:
    if (output) {
        memset(output, 0, total);
        free(output);
    }
    clear_encoded_arguments(values, count > 0 ? (size_t)count : 0u);
    return ok;
}

static PyObject *decode_bigint_v2(const uint8_t *payload, size_t payload_size)
{
    PyObject *magnitude_bytes = NULL;
    PyObject *value = NULL;
    if (!payload || payload_size < 2u || payload[0] > 1u) return NULL;
    /* Signed-magnitude v2 has exactly one zero representation.  Do not
       accept the former one-byte bridge encoding, negative zero, or a
       magnitude with leading zero bytes. */
    if (payload_size == 2u && payload[0] == 0u && payload[1] == 0u) {
        return PyLong_FromLong(0L);
    }
    if (payload[1] == 0u) return NULL;
    magnitude_bytes = PyBytes_FromStringAndSize(
        (const char *)(payload + 1), (Py_ssize_t)(payload_size - 1u));
    if (!magnitude_bytes) return NULL;
    value = PyObject_CallMethod(
        (PyObject *)&PyLong_Type, "from_bytes", "Os", magnitude_bytes, "big");
    Py_DECREF(magnitude_bytes);
    if (!value) return NULL;
    if (payload[0]) {
        PyObject *negative = PyNumber_Negative(value);
        Py_DECREF(value);
        value = negative;
    }
    return value;
}

static PyObject *decode_result(const uint8_t *data, size_t size)
{
    uint8_t tag;
    uint32_t payload_size;
    const uint8_t *payload;
    int is_v2;
    if (!data || size < 20u ||
        (memcmp(data, "PYORES1\0", 8u) != 0 &&
         memcmp(data, "PYORES2\0", 8u) != 0)) return NULL;
    is_v2 = memcmp(data, "PYORES2\0", 8u) == 0;
    if (get_be16(data + 8u) != (uint16_t)(is_v2 ? 2u : 1u) ||
        get_be16(data + 10u) != 0u ||
        data[13] || data[14] || data[15]) return NULL;
    tag = data[12];
    payload_size = get_be32(data + 16u);
    if ((size_t)payload_size != size - 20u || payload_size > PYO_IR_MAX_VALUE) {
        return NULL;
    }
    payload = data + 20u;
    if (tag == 0u && payload_size == 0u) {
        Py_RETURN_NONE;
    }
    if (tag == 1u && payload_size == 1u && payload[0] <= 1u) {
        return PyBool_FromLong(payload[0] ? 1 : 0);
    }
    if (tag == 2u && is_v2) {
        return decode_bigint_v2(payload, payload_size);
    }
    if (tag == 2u && payload_size == 8u) {
        return PyLong_FromLongLong((long long)(int64_t)get_be64(payload));
    }
    if (tag == 3u) {
        return PyUnicode_DecodeUTF8(
            (const char *)payload, (Py_ssize_t)payload_size, "strict");
    }
    if (tag == 4u) {
        return PyBytes_FromStringAndSize(
            (const char *)payload, (Py_ssize_t)payload_size);
    }
    return NULL;
}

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

static pyo_sector_reader *reader_from(PyObject *object)
{
    pyo_sector_reader *reader = (pyo_sector_reader *)PyCapsule_GetPointer(
        object, PYO_READER_CAPSULE
    );
    if (!reader) {
        PyErr_Clear();
        PyErr_SetNone(PyExc_RuntimeError);
    }
    return reader;
}

static void reader_destructor(PyObject *capsule)
{
    pyo_sector_reader *reader = (pyo_sector_reader *)PyCapsule_GetPointer(
        capsule, PYO_READER_CAPSULE
    );
    if (reader) pyo_sector_close(reader);
    else PyErr_Clear();
}

static PyObject *sector_open_file(PyObject *self, PyObject *args)
{
    PyObject *path_holder = NULL;
    PyObject *path_object;
    const char *path, *token;
    Py_ssize_t token_size;
    unsigned long long offset, blob_size;
    unsigned int target, profile;
    pyo_sector_reader *reader;
    (void)self;
    if (PyTuple_Size(args) != 6 ||
        !(path_object = PyTuple_GetItem(args, 0)) ||
        !get_path(path_object, &path, &path_holder) ||
        !PyLong_Check(PyTuple_GetItem(args, 1)) ||
        !PyLong_Check(PyTuple_GetItem(args, 2)) ||
        (offset = PyLong_AsUnsignedLongLong(PyTuple_GetItem(args, 1)),
         blob_size = PyLong_AsUnsignedLongLong(PyTuple_GetItem(args, 2)),
         PyErr_Occurred()) ||
        !get_bytes(PyTuple_GetItem(args, 3), &token, &token_size) ||
        token_size != 32 ||
        !get_u32(PyTuple_GetItem(args, 4), &target) ||
        !get_u32(PyTuple_GetItem(args, 5), &profile) ||
        target > 255u || profile > 255u ||
        offset > UINT64_MAX || blob_size > UINT64_MAX) {
        PyErr_Clear();
        Py_XDECREF(path_holder);
        PyErr_SetNone(PyExc_RuntimeError);
        return NULL;
    }
    reader = pyo_sector_open_file(
        path, (uint64_t)offset, (uint64_t)blob_size,
        (const uint8_t *)token, (uint8_t)target, (uint8_t)profile
    );
    Py_XDECREF(path_holder);
    if (!reader) {
        PyErr_SetNone(PyExc_RuntimeError);
        return NULL;
    }
    return PyCapsule_New(reader, PYO_READER_CAPSULE, reader_destructor);
}

static PyObject *sector_read(PyObject *self, PyObject *args)
{
    PyObject *capsule;
    const char *name;
    Py_ssize_t name_size;
    unsigned int kind;
    uint8_t *plain = NULL;
    size_t plain_size = 0;
    uint8_t flags = 0;
    int result;
    PyObject *data, *answer, *flag_value;
    pyo_sector_reader *reader;
    (void)self;
    if (PyTuple_Size(args) != 3 ||
        !(capsule = PyTuple_GetItem(args, 0)) ||
        !get_u32(PyTuple_GetItem(args, 1), &kind) ||
        !get_bytes(PyTuple_GetItem(args, 2), &name, &name_size) ||
        kind > 255u || name_size <= 0 ||
        !(reader = reader_from(capsule))) {
        PyErr_Clear();
        PyErr_SetNone(PyExc_RuntimeError);
        return NULL;
    }
    result = pyo_sector_read_named(reader, (uint8_t)kind, (const uint8_t *)name,
                                   (size_t)name_size, &plain, &plain_size, &flags);
    if (result != 0) {
        PyErr_SetNone(result == 1 ? PyExc_KeyError : PyExc_RuntimeError);
        return NULL;
    }
    data = PyBytes_FromStringAndSize((const char *)plain, (Py_ssize_t)plain_size);
    pyo_sector_free_buffer(plain, plain_size);
    if (!data) return NULL;
    answer = PyTuple_New(2);
    if (!answer) {
        Py_DECREF(data);
        return NULL;
    }
    flag_value = PyLong_FromUnsignedLong(flags);
    if (!flag_value) {
        Py_DECREF(data);
        Py_DECREF(answer);
        return NULL;
    }

    if (PyTuple_SetItem(answer, 0, data) != 0 ||
        PyTuple_SetItem(answer, 1, flag_value) != 0 ||
        PyTuple_GetItem(answer, 1) == NULL) {
        Py_DECREF(answer);
        return NULL;
    }
    return answer;
}

static PyObject *sector_exists(PyObject *self, PyObject *args)
{
    PyObject *capsule;
    const char *name;
    Py_ssize_t name_size;
    unsigned int kind;
    uint8_t flags = 0;
    int result;
    pyo_sector_reader *reader;
    (void)self;
    if (PyTuple_Size(args) != 3 ||
        !(capsule = PyTuple_GetItem(args, 0)) ||
        !get_u32(PyTuple_GetItem(args, 1), &kind) ||
        !get_bytes(PyTuple_GetItem(args, 2), &name, &name_size) ||
        kind > 255u || name_size <= 0 ||
        !(reader = reader_from(capsule))) {
        PyErr_Clear();
        PyErr_SetNone(PyExc_RuntimeError);
        return NULL;
    }
    result = pyo_sector_record_exists(
        reader, (uint8_t)kind, (const uint8_t *)name,
        (size_t)name_size, &flags
    );
    if (result < 0) {
        PyErr_SetNone(PyExc_RuntimeError);
        return NULL;
    }
    if (result == 0) {
        Py_RETURN_NONE;
    }
    return PyLong_FromUnsignedLong(flags);
}

static PyObject *sector_children(PyObject *self, PyObject *args)
{
    PyObject *capsule;
    const char *prefix;
    Py_ssize_t prefix_size;
    unsigned int kind;
    uint8_t *children = NULL;
    size_t children_size = 0;
    pyo_sector_reader *reader;
    PyObject *result;
    (void)self;
    if (PyTuple_Size(args) != 3 ||
        !(capsule = PyTuple_GetItem(args, 0)) ||
        !get_u32(PyTuple_GetItem(args, 1), &kind) ||
        !get_bytes(PyTuple_GetItem(args, 2), &prefix, &prefix_size) ||
        kind > 255u || prefix_size < 0 ||
        !(reader = reader_from(capsule)) ||
        pyo_sector_children(reader, (uint8_t)kind,
                            (const uint8_t *)prefix, (size_t)prefix_size,
                            &children, &children_size) != 0) {
        PyErr_Clear();
        PyErr_SetNone(PyExc_RuntimeError);
        return NULL;
    }
    result = PyBytes_FromStringAndSize((const char *)children,
                                       (Py_ssize_t)children_size);
    pyo_sector_free_buffer(children, children_size);
    return result;
}

static PyObject *sector_execute_impl(
    PyObject *self, PyObject *args, int require_bound)
{
    PyObject *capsule;
    PyObject *route_object;
    PyObject *ticket_object = NULL;
    PyObject *argument_tuple;
    PyObject *answer = NULL;
    const char *route;
    Py_ssize_t route_size;
    const char *module_ticket = NULL;
    Py_ssize_t module_ticket_size = 0;
    uint8_t *argument_data = NULL;
    size_t argument_size = 0u;
    uint8_t *result_data = NULL;
    size_t result_size = 0u;
    pyo_sector_reader *reader;
    int result;
    (void)self;
    if ((!require_bound && PyTuple_Size(args) != 3) ||
        (require_bound && PyTuple_Size(args) != 4) ||
        !(capsule = PyTuple_GetItem(args, 0)) ||
        !(route_object = PyTuple_GetItem(args, 1)) ||
        (require_bound &&
         !(ticket_object = PyTuple_GetItem(args, 2))) ||
        !(argument_tuple = PyTuple_GetItem(args, require_bound ? 3 : 2)) ||
        !exact_type(route_object, &PyBytes_Type) ||
        !get_bytes(route_object, &route, &route_size) || route_size <= 0 ||
        (require_bound &&
         (!exact_type(ticket_object, &PyBytes_Type) ||
          !get_bytes(ticket_object, &module_ticket, &module_ticket_size) ||
          module_ticket_size != 32)) ||
        !(reader = reader_from(capsule)) ||
        !encode_arguments_v2(argument_tuple, &argument_data, &argument_size)) {
        return runtime_error();
    }
    if (require_bound) {
        result = pyo_sector_execute_bound(
            reader, (const uint8_t *)route, (size_t)route_size,
            (const uint8_t *)module_ticket, (size_t)module_ticket_size,
            argument_data, argument_size, &result_data, &result_size);
    } else {
        result = pyo_sector_execute_named(
            reader, (const uint8_t *)route, (size_t)route_size,
            argument_data, argument_size, &result_data, &result_size);
    }
    pyo_sector_free_buffer(argument_data, argument_size);
    argument_data = NULL;
    argument_size = 0u;
    /* Existing v1 records are still supported.  A v1 record rejects the
       v2 envelope before execution/ratcheting, so retrying with v1 is safe. */
    if (result != 0 && encode_arguments_v1(
            argument_tuple, &argument_data, &argument_size)) {
        pyo_sector_free_buffer(result_data, result_size);
        result_data = NULL;
        result_size = 0u;
        if (require_bound) {
            result = pyo_sector_execute_bound(
                reader, (const uint8_t *)route, (size_t)route_size,
                (const uint8_t *)module_ticket, (size_t)module_ticket_size,
                argument_data, argument_size, &result_data, &result_size);
        } else {
            result = pyo_sector_execute_named(
                reader, (const uint8_t *)route, (size_t)route_size,
                argument_data, argument_size, &result_data, &result_size);
        }
        pyo_sector_free_buffer(argument_data, argument_size);
        argument_data = NULL;
        argument_size = 0u;
    }
    if (result != 0) {
        pyo_sector_free_buffer(result_data, result_size);
        return runtime_error();
    }
    answer = decode_result(result_data, result_size);
    pyo_sector_free_buffer(result_data, result_size);
    if (!answer) return runtime_error();
    return answer;
}

static PyObject *sector_execute(PyObject *self, PyObject *args)
{
    return sector_execute_impl(self, args, 0);
}

static PyObject *sector_execute_bound(PyObject *self, PyObject *args)
{
    return sector_execute_impl(self, args, 1);
}

static PyObject *sector_variant(PyObject *self, PyObject *ignored)
{
    (void)self;
    (void)ignored;
    return PyLong_FromUnsignedLong((unsigned long)PYO_VARIANT_WORD);
}

static PyObject *sector_abi(PyObject *self, PyObject *ignored)
{
    (void)self;
    (void)ignored;
    return PyLong_FromUnsignedLong(pyo_sector_abi_version());
}

static PyMethodDef sector_methods[] = {
    {"open_file", sector_open_file, METH_VARARGS, NULL},
    {"read", sector_read, METH_VARARGS, NULL},
    {"exists", sector_exists, METH_VARARGS, NULL},
    {"children", sector_children, METH_VARARGS, NULL},
    {"execute", sector_execute, METH_VARARGS, NULL},
    {"execute_bound", sector_execute_bound, METH_VARARGS, NULL},
    {"variant", sector_variant, METH_NOARGS, NULL},
    {"abi", sector_abi, METH_NOARGS, NULL},
    {NULL, NULL, 0, NULL},
};

static struct PyModuleDef sector_module = {
    PyModuleDef_HEAD_INIT, "pyo_sector", NULL, -1, sector_methods,
    NULL, NULL, NULL, NULL,
};

PyMODINIT_FUNC PyInit_pyo_sector(void)
{
    return PyModule_Create(&sector_module);
}
