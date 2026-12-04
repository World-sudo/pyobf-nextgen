#ifndef PYO_PYTHON_BOUNDARY_H
#define PYO_PYTHON_BOUNDARY_H

/*
 * CPython-facing integrity helper.  This header is intentionally separate
 * from stage0: it must be compiled once per CPython ABI with that ABI's
 * Python.h and must never be linked into a generic gate without Python.
 */
#include <Python.h>

#ifdef __cplusplus
extern "C" {
#endif

PyObject *pyo_python_boundary_snapshot(PyObject *module, PyObject *args,
                                       PyObject *kwargs);
PyObject *pyo_python_boundary_verify(PyObject *module, PyObject *args,
                                     PyObject *kwargs);

#ifdef __cplusplus
}
#endif

#endif
